//! iRODS wire protocol authentication handlers (PAM, AUTHENTICATION_APN JSON, native).
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rods_core::SessionClaims;

use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_tag, IrodsStream};
use crate::AppState;

use super::*;

fn allow_native_auth(conn: &ConnState) -> bool {
    conn.pam_authenticated || std::env::var("RODS_ALLOW_NATIVE_DEV").as_deref() == Ok("1")
}

pub(super) async fn handle_pam_auth(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    api_num: i32,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (user, password) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        if api_num == PAM_AUTH_REQUEST_AN {
            let u = r.get_cstr().unwrap_or_else(|| conn.client_user.clone());
            let p = r.get_cstr().unwrap_or_default();
            (u, p)
        } else {
            let _scheme = r.get_cstr().unwrap_or_default();
            let ctx = r.get_cstr().unwrap_or_default();
            let mut u = conn.client_user.clone();
            let mut p = String::new();
            for part in ctx.split(';') {
                if let Some(v) = part.strip_prefix("a_user=") {
                    u = v.to_string();
                } else if let Some(v) = part.strip_prefix("a_pw=") {
                    p = v.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\");
                }
            }
            (u, p)
        }
    } else if api_num == PAM_AUTH_REQUEST_AN {
        (
            xml_tag(xml, "pamUser").unwrap_or_else(|| conn.client_user.clone()),
            xml_tag(xml, "pamPassword").unwrap_or_default(),
        )
    } else {
        let ctx = xml_tag(xml, "context_").unwrap_or_default();
        let mut u = conn.client_user.clone();
        let mut p = String::new();
        for part in ctx.split(';') {
            if let Some(v) = part.strip_prefix("a_user=") {
                u = v.to_string();
            } else if let Some(v) = part.strip_prefix("a_pw=") {
                p = v.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\");
            }
        }
        (u, p)
    };

    let Some(principal) = state
        .auth
        .lookup_principal(&state.pool, &user, &conn.client_zone)
        .await?
    else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    if !state.auth.verify_password(&principal, &password) {
        write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "authentication failed").await?;
        return Ok(());
    }

    conn.pam_authenticated = true;
    let mut tok = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut tok);
    let temp_pw = hex::encode(tok);

    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_cstr(&temp_pw);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let reply_xml = if api_num == PAM_AUTH_REQUEST_AN {
            format!("<pamAuthRequestOut_PI>\n<irodsPamPassword>{temp_pw}</irodsPamPassword>\n</pamAuthRequestOut_PI>\n")
        } else {
            format!("<authPlugReqOut_PI>\n<result_>{temp_pw}</result_>\n</authPlugReqOut_PI>\n")
        };
        write_msg(stream, "RODS_API_REPLY", 0, &reply_xml, "", &[]).await?;
    }
    Ok(())
}

pub(super) async fn handle_auth_plugin_json(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let raw = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let len = r.get_i32().unwrap_or(0).max(0) as usize;
        r.get_bytes(len).unwrap_or(&[]).to_vec()
    } else {
        let b64 = xml_tag(xml, "buf").unwrap_or_default();
        B64.decode(b64.trim()).unwrap_or_default()
    };
    let req_json: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|_| serde_json::json!({}));
    let scheme = req_json
        .get("scheme")
        .and_then(|v| v.as_str())
        .unwrap_or("pam_password");
    let next_op = req_json
        .get("next_operation")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let user = req_json
        .get("user_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&conn.client_user)
        .to_string();
    let zone = req_json
        .get("zone_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&conn.client_zone)
        .to_string();

    let Some(principal) = state.auth.lookup_principal(&state.pool, &user, &zone).await? else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    let resp_json = if next_op == "auth_agent_auth_response" || req_json.get("digest").is_some() {
        if !allow_native_auth(conn) {
            write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "native auth failed").await?;
            return Ok(());
        }
        conn.client_user = user.clone();
        conn.client_zone = zone.clone();
        conn.claims = Some(SessionClaims {
            principal_id: principal.principal_id,
            username: user.clone(),
            zone_name: zone.clone(),
            is_admin: principal.is_admin(),
            exp: Utc::now().timestamp() + 86400,
        });
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "next_operation": "auth_flow_complete",
        })
        .to_string()
    } else if scheme == "pam_interactive" {
        // iRODS 5.1 / python-irodsclient 3.2+ multi-step PAM Interactive protocol
        let supplied_pw = req_json
            .get("resp")
            .or_else(|| req_json.get("password"))
            .or_else(|| req_json.get("a_pw"))
            .and_then(|v| v.as_str());

        if let Some(password) = supplied_pw {
            if !state.auth.verify_password(&principal, password) {
                write_api_err(
                    stream,
                    conn,
                    CAT_INVALID_AUTHENTICATION,
                    "pam_interactive authentication failed",
                )
                .await?;
                return Ok(());
            }
            conn.pam_authenticated = true;
            conn.client_user = user.clone();
            conn.client_zone = zone.clone();
            conn.claims = Some(SessionClaims {
                principal_id: principal.principal_id,
                username: user.clone(),
                zone_name: zone.clone(),
                is_admin: principal.is_admin(),
                exp: Utc::now().timestamp() + 86400,
            });
            let mut tok = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut tok);
            let temp_pw = hex::encode(tok);
            serde_json::json!({
                "user_name": user,
                "zone_name": zone,
                "request_result": temp_pw,
                "next_operation": "auth_flow_complete",
                "state": "authenticated",
            })
            .to_string()
        } else {
            serde_json::json!({
                "user_name": user,
                "zone_name": zone,
                "next_operation": "pam_prompt_noecho",
                "msg": "Password: ",
                "state": "waiting_pw",
            })
            .to_string()
        }
    } else if scheme == "native" && next_op == "auth_agent_auth_request" {
        let mut ch = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut ch);
        let challenge_hex = hex::encode(ch);
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "request_result": challenge_hex,
        })
        .to_string()
    } else {
        let password = req_json
            .get("a_pw")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !state.auth.verify_password(&principal, &password) {
            write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "authentication failed").await?;
            return Ok(());
        }
        conn.pam_authenticated = true;
        let mut tok = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut tok);
        let temp_pw = hex::encode(tok);
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "request_result": temp_pw,
            "next_operation": "auth_flow_complete",
        })
        .to_string()
    };

    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(resp_json.len() as i32);
        b.put_bytes(resp_json.as_bytes());
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let resp_b64 = B64.encode(resp_json.as_bytes());
        let out = format!(
            "<BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{resp_b64}</buf>\n</BinBytesBuf_PI>\n",
            resp_json.len()
        );
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

pub(super) async fn handle_auth_response(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let raw_user = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let _resp = r.get_cstr();
        r.get_cstr()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| conn.client_user.clone())
    } else {
        xml_tag(xml, "username").unwrap_or_else(|| conn.client_user.clone())
    };
    let (user, zone) = match raw_user.split_once('#') {
        Some((u, z)) => (u.to_string(), z.to_string()),
        None => (raw_user, conn.client_zone.clone()),
    };

    let Some(principal) = state.auth.lookup_principal(&state.pool, &user, &zone).await? else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    if !allow_native_auth(conn) {
        write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "native auth failed").await?;
        return Ok(());
    }

    conn.client_user = user.clone();
    conn.client_zone = zone.clone();
    conn.claims = Some(SessionClaims {
        principal_id: principal.principal_id,
        username: user,
        zone_name: zone,
        is_admin: principal.is_admin(),
        exp: Utc::now().timestamp() + 86400,
    });
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

