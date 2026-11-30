//! iRODS wire protocol authentication handlers (PAM, AUTHENTICATION_APN JSON, native).
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rods_core::SessionClaims;

use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{
    write_reply, AuthPlugReqInp, AuthResponseInp, BinBytes, BinBytesOut, Decode, PamAuthRequestInp,
    TempPasswordOut,
};
use super::*;

/// Issue the temporary password returned to the client after a successful PAM login.
async fn issue_temp_password(
    state: &AppState,
    principal: &crate::auth::PrincipalRecord,
) -> Result<String> {
    crate::pam_temp::issue(
        &state.pool,
        &state.pam_temp_key,
        principal,
        state.pam_password_ttl_secs,
    )
    .await
}

/// Verify a native challenge response. The challenge is single-use: it is consumed here
/// whether or not the response matches.
async fn verify_native_response(
    state: &AppState,
    conn: &mut ConnState,
    principal: &crate::auth::PrincipalRecord,
    response: Option<Vec<u8>>,
) -> Result<bool> {
    let (Some(challenge), Some(response)) = (conn.challenge.take(), response) else {
        return Ok(false);
    };
    let mut matched = crate::pam_temp::verify(
        &state.pool,
        &state.pam_temp_key,
        principal,
        &challenge,
        &response,
    )
    .await?;
    if matched.is_none() {
        matched = verify_stored_password(state, principal, &challenge, &response).await?;
    }
    let ok = matched.is_some();
    conn.auth_passwords.extend(matched);
    // The client signature is the hex of the first 16 challenge bytes (clientLogin.cpp).
    conn.client_signature = hex::encode(&challenge[..16]);
    Ok(ok)
}

/// With `RODS_NATIVE_PASSWORDS`, check the response against the principal's stored password
/// secret. The secret must still match the Argon2 hash, so a stale one never logs in.
async fn verify_stored_password(
    state: &AppState,
    principal: &crate::auth::PrincipalRecord,
    challenge: &[u8],
    response: &[u8],
) -> Result<Option<String>> {
    let Some(key) = state.native_pw_key.as_deref() else {
        return Ok(None);
    };
    if principal.password_hash.is_none() {
        return Ok(None);
    }
    let Some(pw) = crate::native_pw::load(&state.pool, key, principal.principal_id).await? else {
        return Ok(None);
    };
    let expected = crate::pam_temp::native_response(challenge, &pw);
    if !rods_core::ct_eq(&expected, response) || !state.auth.verify_password(principal, &pw) {
        return Ok(None);
    }
    Ok(Some(pw.to_string()))
}

pub(super) async fn handle_pam_auth(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    api_num: i32,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (user, password) = if api_num == PAM_AUTH_REQUEST_AN {
        let inp = PamAuthRequestInp::decode(conn, xml, raw_bytes)?;
        (
            inp.user.unwrap_or_else(|| conn.client_user.clone()),
            inp.password,
        )
    } else {
        let ctx = AuthPlugReqInp::decode(conn, xml, raw_bytes)?.context;
        let mut u = conn.client_user.clone();
        let mut p = String::new();
        for part in ctx.split(';') {
            if let Some(v) = part.strip_prefix("a_user=") {
                u = v.to_string();
            } else if let Some(v) = part.strip_prefix("a_pw=") {
                p = v
                    .replace("\\;", ";")
                    .replace("\\=", "=")
                    .replace("\\\\", "\\");
            }
        }
        (u, p)
    };

    let Some(principal) = state
        .auth
        .lookup_principal(&state.pool, &user, &conn.client_zone)
        .await?
    else {
        return Err(IrodsError::new(CAT_INVALID_USER, "invalid user").into());
    };

    if !state.auth.verify_password(&principal, &password) {
        return Err(IrodsError::new(CAT_INVALID_AUTHENTICATION, "authentication failed").into());
    }

    conn.pam_authenticated = true;
    conn.auth_passwords.push(password.clone());
    let temp_pw = issue_temp_password(state, &principal).await?;

    let out = TempPasswordOut {
        password: &temp_pw,
        plugin: api_num != PAM_AUTH_REQUEST_AN,
    };
    write_reply(stream, conn, 0, &out).await?;
    Ok(())
}

pub(super) async fn handle_auth_plugin_json(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let BinBytes(raw) = BinBytes::decode(conn, xml, raw_bytes)?;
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

    let Some(principal) = state
        .auth
        .lookup_principal(&state.pool, &user, &zone)
        .await?
    else {
        return Err(IrodsError::new(CAT_INVALID_USER, "invalid user").into());
    };

    let resp_json = if next_op == "auth_agent_auth_response" || req_json.get("digest").is_some() {
        let response = req_json
            .get("digest")
            .and_then(|v| v.as_str())
            .and_then(|d| B64.decode(d.trim()).ok());
        if !verify_native_response(state, conn, &principal, response).await? {
            return Err(IrodsError::new(CAT_INVALID_AUTHENTICATION, "native auth failed").into());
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
        // Echo the client's request (as iRODS does): the 5.x client looks for its own
        // `record_auth_file` flag in this reply before writing .irodsA.
        let mut resp = req_json.clone();
        if let Some(m) = resp.as_object_mut() {
            m.remove("digest");
            m.insert("user_name".into(), user.clone().into());
            m.insert("zone_name".into(), zone.clone().into());
            m.insert("next_operation".into(), "auth_flow_complete".into());
        }
        resp.to_string()
    } else if scheme == "pam_interactive" {
        // iRODS 5.1 / python-irodsclient 3.2+ multi-step PAM Interactive protocol
        let supplied_pw = req_json
            .get("resp")
            .or_else(|| req_json.get("password"))
            .or_else(|| req_json.get("a_pw"))
            .and_then(|v| v.as_str());

        if let Some(password) = supplied_pw {
            if !state.auth.verify_password(&principal, password) {
                return Err(IrodsError::new(
                    CAT_INVALID_AUTHENTICATION,
                    "pam_interactive authentication failed",
                )
                .into());
            }
            conn.pam_authenticated = true;
            conn.auth_passwords.push(password.to_string());
            conn.client_user = user.clone();
            conn.client_zone = zone.clone();
            conn.claims = Some(SessionClaims {
                principal_id: principal.principal_id,
                username: user.clone(),
                zone_name: zone.clone(),
                is_admin: principal.is_admin(),
                exp: Utc::now().timestamp() + 86400,
            });
            let temp_pw = issue_temp_password(state, &principal).await?;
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
        let challenge = crate::pam_temp::new_challenge();
        conn.challenge = Some(challenge);
        let mut resp = req_json.clone();
        if let Some(m) = resp.as_object_mut() {
            m.insert("user_name".into(), user.clone().into());
            m.insert("zone_name".into(), zone.clone().into());
            m.insert(
                "request_result".into(),
                String::from_utf8_lossy(&challenge).into_owned().into(),
            );
        }
        resp.to_string()
    } else {
        let password = req_json
            .get("a_pw")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !state.auth.verify_password(&principal, &password) {
            return Err(
                IrodsError::new(CAT_INVALID_AUTHENTICATION, "authentication failed").into(),
            );
        }
        conn.pam_authenticated = true;
        conn.auth_passwords.push(password.clone());
        let temp_pw = issue_temp_password(state, &principal).await?;
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "request_result": temp_pw,
            "next_operation": "auth_flow_complete",
        })
        .to_string()
    };

    write_reply(stream, conn, 0, &BinBytesOut(resp_json.as_bytes())).await?;
    Ok(())
}

pub(super) async fn handle_auth_response(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    // authResponseInp_PI: `bin *response(RESPONSE_LEN); str *username;`
    let AuthResponseInp { response, username } = AuthResponseInp::decode(conn, xml, raw_bytes)?;
    let raw_user = username.unwrap_or_else(|| conn.client_user.clone());
    let (user, zone) = match raw_user.split_once('#') {
        Some((u, z)) => (u.to_string(), z.to_string()),
        None => (raw_user, conn.client_zone.clone()),
    };

    let Some(principal) = state
        .auth
        .lookup_principal(&state.pool, &user, &zone)
        .await?
    else {
        return Err(IrodsError::new(CAT_INVALID_USER, "invalid user").into());
    };

    if !verify_native_response(state, conn, &principal, response).await? {
        return Err(IrodsError::new(CAT_INVALID_AUTHENTICATION, "native auth failed").into());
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
    write_api_ok(stream, conn).await?;
    Ok(())
}
