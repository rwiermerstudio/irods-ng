//! GenQuery1, rule execution, AVU/ACL, and admin handlers.
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rods_core::sign_payload;
use tracing::warn;
use uuid::Uuid;

use crate::genquery1::{self, GenQuery1Req};
use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{
    build_rerror_xml, write_msg, write_msg_bytes, xml_escape, xml_inx_ival_pair, xml_inx_val_pair,
    xml_tag, IrodsStream,
};
use crate::AppState;

use super::*;

pub(super) async fn handle_gen_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };

    let (max_rows, continue_inx, row_offset, options, parsed_selects, parsed_conds) =
        if conn.native_prot {
            let mut r = NativeReader::new(raw_bytes);
            let mr = r.get_i32().unwrap_or(256);
            let ci = r.get_i32().unwrap_or(0);
            let ro = r.get_i32().unwrap_or(0);
            let op = r.get_i32().unwrap_or(0);
            let _kvp = r.get_kvp();
            let sels = r.get_inx_ival_pair();
            let conds = r.get_inx_val_pair();
            (mr, ci, ro, op, sels, conds)
        } else {
            let mr: i32 = xml_tag(xml, "maxRows")
                .and_then(|s| s.parse().ok())
                .unwrap_or(256);
            let ci: i32 = xml_tag(xml, "continueInx")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let ro: i32 = xml_tag(xml, "rowOffset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let op: i32 = xml_tag(xml, "options")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (mr, ci, ro, op, xml_inx_ival_pair(xml), xml_inx_val_pair(xml))
        };

    if continue_inx > 0 && max_rows == 0 {
        conn.cursors.remove(&continue_inx);
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
        return Ok(());
    }

    let (gq_req, active_cursor) = if continue_inx > 0 {
        if let Some(cur) = conn.cursors.get(&continue_inx) {
            let mut r = cur.req.clone();
            r.max_rows = max_rows;
            r.row_offset = cur.next_offset;
            (r, Some(continue_inx))
        } else {
            write_api_err(stream, conn, CAT_NO_ROWS_FOUND, "no more rows").await?;
            return Ok(());
        }
    } else {
        (
            GenQuery1Req {
                selects: parsed_selects,
                conditions: parsed_conds,
                max_rows,
                row_offset,
                options,
            },
            None,
        )
    };

    match genquery1::execute_genquery1(&state.pool, claims.principal_id, claims.is_admin, &gq_req)
        .await
    {
        Ok(resp) => {
            if resp.rows.is_empty() {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
                return Ok(());
            }

            let out_continue = if resp.has_more {
                let cid = active_cursor.unwrap_or_else(|| {
                    let c = conn.next_cursor;
                    conn.next_cursor += 1;
                    c
                });
                conn.cursors.insert(
                    cid,
                    QueryCursor {
                        req: gq_req.clone(),
                        next_offset: gq_req.row_offset + resp.rows.len() as i32,
                    },
                );
                cid
            } else {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                0
            };

            if conn.native_prot {
                let mut b = NativeBuf::new();
                b.put_i32(resp.rows.len() as i32);
                b.put_i32(resp.col_ids.len() as i32);
                b.put_i32(out_continue);
                b.put_i32(resp.total_row_count as i32);
                // MAX_SQL_ATTR = 50 in iRODS GenQueryOut_PI (fixed array in NATIVE_PROT)
                for (col_idx, col_id) in resp.col_ids.iter().enumerate() {
                    let max_len = resp
                        .rows
                        .iter()
                        .map(|r| r[col_idx].len())
                        .max()
                        .unwrap_or(0)
                        + 1;
                    b.put_i32(*col_id);
                    b.put_i32(max_len as i32);
                    for r in &resp.rows {
                        b.put_cstr(&r[col_idx]);
                    }
                }
                for _ in resp.col_ids.len()..50 {
                    b.put_i32(0);
                    b.put_i32(0);
                    b.put_null_ptr();
                }
                write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
            } else {
                let mut out = format!(
                    "<GenQueryOut_PI>\n<rowCnt>{}</rowCnt>\n<attriCnt>{}</attriCnt>\n<continueInx>{out_continue}</continueInx>\n<totalRowCount>{}</totalRowCount>\n",
                    resp.rows.len(),
                    resp.col_ids.len(),
                    resp.total_row_count
                );
                for (col_idx, col_id) in resp.col_ids.iter().enumerate() {
                    let max_len = resp
                        .rows
                        .iter()
                        .map(|r| r[col_idx].len())
                        .max()
                        .unwrap_or(0)
                        + 1;
                    out.push_str(&format!(
                        "<SqlResult_PI>\n<attriInx>{col_id}</attriInx>\n<reslen>{max_len}</reslen>\n"
                    ));
                    for r in &resp.rows {
                        out.push_str("<value>");
                        out.push_str(&xml_escape(&r[col_idx]));
                        out.push_str("</value>\n");
                    }
                    out.push_str("</SqlResult_PI>\n");
                }
                out.push_str("</GenQueryOut_PI>\n");
                write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
            }
        }
        Err(e) => {
            warn!(error = %e, "GenQuery1 failed");
            write_api_err(stream, conn, SYS_INTERNAL_ERR, &e.to_string()).await?;
        }
    }
    Ok(())
}

/// INPUT parameters sent by `irule` / python-irodsclient in the request's MsParamArray
/// (`<MsParam_PI><label>*x</label><type>STR_PI</type><STR_PI><myStr>..</myStr>..`).
fn exec_rule_input_params(xml: &str) -> Vec<(String, String)> {
    let Some(start) = xml.find("<MsParamArray_PI>") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in xml[start..].split("<MsParam_PI>").skip(1) {
        let Some(label) = xml_tag(chunk, "label") else { continue };
        if !label.starts_with('*') {
            continue;
        }
        let value = ["myStr", "myInt", "myDouble", "myStrEx"]
            .iter()
            .find_map(|t| xml_tag(chunk, t))
            .unwrap_or_default();
        out.push((label, value));
    }
    out
}

pub(super) async fn handle_exec_rule(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };

    let rule_text = xml_tag(xml, "myRule").unwrap_or_default();
    let params = exec_rule_input_params(xml);
    let session_token = sign_payload(&claims, &state.ctrl_sk).unwrap_or_default();

    let (engine_client, engine_base) = state.pep.engine_http();
    let Some(engine_base) = engine_base else {
        let err = build_rerror_xml(SYS_INTERNAL_ERR, "rule engine not configured");
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", &err, &[]).await?;
        return Ok(());
    };

    let payload = RuleEngineExecReq {
        rule_text,
        client_user: claims.username.clone(),
        client_zone: claims.zone_name.clone(),
        proxy_user: conn.proxy_user.clone(),
        proxy_zone: conn.proxy_zone.clone(),
        principal_id: claims.principal_id.to_string(),
        is_admin: claims.is_admin,
        session_token,
        params,
    };

    let resp = engine_client
        .post(format!("{engine_base}/v1/exec_rule"))
        .json(&payload)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let er: RuleEngineExecResp = r.json().await?;
            let stdout_b64 = if er.stdout.is_empty() {
                "AA==".to_string()
            } else {
                B64.encode(er.stdout.as_bytes())
            };
            let stderr_b64 = if er.stderr.is_empty() {
                "AA==".to_string()
            } else {
                B64.encode(er.stderr.as_bytes())
            };
            let out_xml = format!(
                "<MsParamArray_PI>\n<paramLen>1</paramLen>\n<oprType>0</oprType>\n\
                 <MsParam_PI>\n<label>ruleExecOut</label>\n<type>ExecCmdOut_PI</type>\n\
                 <ExecCmdOut_PI>\n\
                 <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{stdout_b64}</buf>\n</BinBytesBuf_PI>\n\
                 <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{stderr_b64}</buf>\n</BinBytesBuf_PI>\n\
                 <status>{}</status>\n\
                 </ExecCmdOut_PI>\n</MsParam_PI>\n</MsParamArray_PI>\n",
                er.stdout.len(),
                er.stderr.len(),
                er.status
            );
            let reply_status = if er.status == 0 {
                0
            } else {
                FAIL_ACTION_ENCOUNTERED_ERR
            };
            write_msg(stream, "RODS_API_REPLY", reply_status, &out_xml, "", &[]).await?;
        }
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            let err = build_rerror_xml(FAIL_ACTION_ENCOUNTERED_ERR, &txt);
            write_msg(
                stream,
                "RODS_API_REPLY",
                FAIL_ACTION_ENCOUNTERED_ERR,
                "",
                &err,
                &[],
            )
            .await?;
        }
        Err(e) => {
            let err = build_rerror_xml(SYS_INTERNAL_ERR, &format!("rule engine unreachable: {e}"));
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", &err, &[]).await?;
        }
    }
    Ok(())
}


pub(super) async fn handle_mod_avu(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    let op = xml_tag(xml, "arg0").unwrap_or_default();
    let obj_type = xml_tag(xml, "arg1").unwrap_or_default();
    let target = xml_tag(xml, "arg2").unwrap_or_default();
    let attr = xml_tag(xml, "arg3").unwrap_or_default();
    let val = xml_tag(xml, "arg4").unwrap_or_default();
    let unit = xml_tag(xml, "arg5").unwrap_or_default();

    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::AcPreProcForModifyAVUMetadata, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.option = op.clone();
            ctx.target_type = obj_type.clone();
            ctx.obj_path = target.clone();
            ctx.attr = attr.clone();
            ctx.val = val.clone();
            ctx.unit = unit.clone();
            ctx
        })
        .await
    {
        let err = build_rerror_xml(code, &reason);
        write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
        return Ok(());
    }

    let (tkind, tid) = match obj_type.as_str() {
        "-d" | "-D" => {
            let Some((cp, n)) = target.trim_end_matches('/').rsplit_once('/') else {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            };
            let id: Option<Uuid> = sqlx::query_scalar(
                "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id WHERE c.path = $1 AND d.name = $2",
            )
            .bind(cp)
            .bind(n)
            .fetch_optional(&state.pool)
            .await?;
            ("object", id)
        }
        "-C" | "-c" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(target.trim_end_matches('/'))
                .fetch_optional(&state.pool)
                .await?;
            ("collection", id)
        }
        "-u" | "-U" => {
            let uname = target.split('#').next().unwrap_or(&target);
            let id: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
                .bind(uname)
                .fetch_optional(&state.pool)
                .await?;
            ("principal", id)
        }
        "-R" | "-r" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT resource_id FROM resources WHERE name = $1")
                .bind(&target)
                .fetch_optional(&state.pool)
                .await?;
            ("resource", id)
        }
        _ => ("", None),
    };

    let Some(tid) = tid else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    match op.as_str() {
        "add" | "adda" => {
            sqlx::query(
                "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        "set" => {
            sqlx::query("DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3")
                .bind(tkind)
                .bind(tid)
                .bind(&attr)
                .execute(&state.pool)
                .await?;
            sqlx::query(
                "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        "rm" | "rmi" => {
            sqlx::query(
                "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND value = $4 AND ($5 = '' OR unit = $5)",
            )
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        _ => {}
    }

    if attr == "org_lock" {
        match op.as_str() {
            "add" | "adda" | "set" => state.pep.lock_cache.add_lock(&val),
            "rm" | "rmi" => {
                if !val.is_empty() {
                    state.pep.lock_cache.remove_lock(&val);
                } else {
                    let _ = state.pep.lock_cache.refresh_from_db(&state.pool).await;
                }
            }
            _ => {}
        }
    }

    state
        .pep
        .fire_post(crate::pep::PepId::AcPostProcForModifyAVUMetadata, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.option = op.clone();
            ctx.target_type = obj_type.clone();
            ctx.obj_path = target.clone();
            ctx.attr = attr.clone();
            ctx.val = val.clone();
            ctx.unit = unit.clone();
            ctx
        })
        .await;

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_mod_acl(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    let access_level = xml_tag(xml, "accessLevel").unwrap_or_default();
    let user_name = xml_tag(xml, "userName").unwrap_or_default();
    let zone = xml_tag(xml, "zone").unwrap_or_default();
    let recursive = xml_tag(xml, "recursiveFlag").as_deref() == Some("1");
    let path = xml_tag(xml, "path").unwrap_or_default();
    let path = path.trim_end_matches('/');

    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::ApiModAccessControlPre, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.access_level = access_level.clone();
            ctx.target_user = user_name.clone();
            ctx.target_zone = zone.clone();
            ctx.recursive = recursive;
            ctx.path = path.to_string();
            ctx.obj_path = path.to_string();
            ctx
        })
        .await
    {
        let err = build_rerror_xml(code, &reason);
        write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
        return Ok(());
    }

    // `admin:` (ichmod -M) acts with rodsadmin rights and is only open to admins.
    let (perm_str, admin_mode) = match access_level.strip_prefix("admin:") {
        Some(rest) => (rest.to_string(), true),
        None => (access_level.clone(), false),
    };
    if admin_mode && !claims.is_admin {
        write_msg(stream, "RODS_API_REPLY", CAT_INSUFFICIENT_PRIVILEGE_LEVEL, "", "", &[]).await?;
        return Ok(());
    }
    let principal = if zone.is_empty() || user_name.is_empty() {
        user_name.clone()
    } else {
        format!("{user_name}#{zone}")
    };
    let req = rods_core::SetAclRequest {
        path: path.to_string(),
        principal,
        permission: perm_str,
        recursive,
    };
    let status = match crate::acl::apply_set_acl(state, claims, &req).await {
        Ok(()) => 0,
        Err(e) => {
            use axum::http::StatusCode;
            match e.0 {
                StatusCode::NOT_FOUND if e.1.starts_with("principal") => CAT_INVALID_USER,
                StatusCode::NOT_FOUND => OBJ_PATH_DOES_NOT_EXIST,
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => CAT_NO_ACCESS_PERMISSION,
                StatusCode::BAD_REQUEST => -816000, // CAT_INVALID_ARGUMENT
                _ => SYS_INTERNAL_ERR,
            }
        }
    };
    write_msg(stream, "RODS_API_REPLY", status, "", "", &[]).await?;
    Ok(())
}

fn map_resc_api_err(err: &crate::ApiError) -> i32 {
    use axum::http::StatusCode;
    match err.0 {
        StatusCode::BAD_REQUEST => -816000, // CAT_INVALID_ARGUMENT
        StatusCode::NOT_FOUND => -78000,    // SYS_RESC_DOES_NOT_EXIST
        StatusCode::CONFLICT => -809000,    // CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME
        StatusCode::FORBIDDEN => CAT_NO_ACCESS_PERMISSION,
        _ => SYS_INTERNAL_ERR,
    }
}

/// Decode `generalAdminInp_PI` (`arg0..arg9`) from either binary NATIVE_PROT
/// (10 null-terminated C strings) or XML_PROT (`<arg0>...</arg0>`).
fn decode_general_admin_args(native_prot: bool, xml: &str, raw: &[u8]) -> [String; 6] {
    if native_prot {
        let mut out: [String; 6] = Default::default();
        for (idx, chunk) in raw.split(|&b| b == 0).take(6).enumerate() {
            out[idx] = String::from_utf8_lossy(chunk).into_owned();
        }
        out
    } else {
        [
            xml_tag(xml, "arg0").unwrap_or_default(),
            xml_tag(xml, "arg1").unwrap_or_default(),
            xml_tag(xml, "arg2").unwrap_or_default(),
            xml_tag(xml, "arg3").unwrap_or_default(),
            xml_tag(xml, "arg4").unwrap_or_default(),
            xml_tag(xml, "arg5").unwrap_or_default(),
        ]
    }
}

pub(super) async fn handle_general_admin(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    if !claims.is_admin {
        write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "admin required").await?;
        return Ok(());
    }
    let [action, target, a2, a3, a4, a5] = decode_general_admin_args(conn.native_prot, xml, raw);

    let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
        .bind(&state.zone_name)
        .fetch_one(&state.pool)
        .await?;

    match (action.as_str(), target.as_str()) {
        ("add", "resource") => {
            let (mover_url, vault_path) = rods_core::parse_resc_location(&a4, &a5);
            if let Err(e) =
                crate::resc::create_resource_inner(state, &a2, &a3, &mover_url, &vault_path).await
            {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("rm", "resource") => {
            if let Err(e) = crate::resc::delete_resource_inner(state, &a2).await {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("modify", "resource") => {
            if let Err(e) = crate::resc::modify_resource_inner(state, &a2, &a3, &a4).await {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("add", "childtoresc") => {
            if let Err(e) = crate::resc::add_child_inner(state, &a2, &a3).await {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("rm", "childfromresc") => {
            if let Err(e) = crate::resc::remove_child_inner(state, &a2, &a3).await {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("add", "user") => {
            let kind = match a3.as_str() {
                "rodsadmin" => "admin",
                "rodsgroup" => "group",
                _ => "user",
            };
            let uname = a2.split('#').next().unwrap_or(&a2);
            let uid = Uuid::new_v4();
            let inserted: Option<Uuid> = sqlx::query_scalar(
                "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq')) \
                 ON CONFLICT DO NOTHING RETURNING principal_id",
            )
            .bind(uid)
            .bind(zone_id)
            .bind(uname)
            .bind(kind)
            .fetch_optional(&state.pool)
            .await?;
            if kind != "group" {
                if let Some(pid) = inserted {
                    crate::acl::ensure_home_collection(&state.pool, &state.zone_name, pid, uname)
                        .await;
                }
            }
        }
        ("modify", "user") => {
            // iadmin / python-irodsclient obfuscate the new password with the session's
            // native password and signature; store the decoded password, never the wire value.
            let value = if a3 == "password" {
                let decoded = conn.auth_passwords.iter().find_map(|key| {
                    super::obf::decode_new_password_v2(&a4, key, &conn.client_signature)
                });
                match decoded {
                    Some(pw) if !pw.is_empty() => pw,
                    _ => {
                        write_api_err(
                            stream,
                            conn,
                            -816000, // CAT_INVALID_ARGUMENT
                            "cannot decode the obfuscated password (session not natively authenticated)",
                        )
                        .await?;
                        return Ok(());
                    }
                }
            } else {
                a4.clone()
            };
            if let Err(e) = crate::acl::modify_user_inner(state, &a2, &a3, &value).await {
                write_api_err(stream, conn, map_resc_api_err(&e), &e.1).await?;
                return Ok(());
            }
        }
        ("modify", "group") if a3 == "add" => {
            let g: Option<Uuid> = sqlx::query_scalar(
                "SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'",
            )
            .bind(&a2)
            .fetch_optional(&state.pool)
            .await?;
            let u: Option<Uuid> =
                sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1")
                    .bind(a4.split('#').next().unwrap_or(&a4))
                    .fetch_optional(&state.pool)
                    .await?;
            if let (Some(gid), Some(uid)) = (g, u) {
                sqlx::query(
                    "INSERT INTO principal_memberships (group_id, member_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(gid)
                .bind(uid)
                .execute(&state.pool)
                .await?;
            }
        }
        ("modify", "group") if a3 == "remove" => {
            let g: Option<Uuid> = sqlx::query_scalar(
                "SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'",
            )
            .bind(&a2)
            .fetch_optional(&state.pool)
            .await?;
            let u: Option<Uuid> =
                sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1")
                    .bind(a4.split('#').next().unwrap_or(&a4))
                    .fetch_optional(&state.pool)
                    .await?;
            if let (Some(gid), Some(uid)) = (g, u) {
                sqlx::query(
                    "DELETE FROM principal_memberships WHERE group_id = $1 AND member_id = $2",
                )
                .bind(gid)
                .bind(uid)
                .execute(&state.pool)
                .await?;
            }
        }
        ("rm", "user") | ("rm", "group") => {
            sqlx::query("DELETE FROM principals WHERE name = $1")
                .bind(a2.split('#').next().unwrap_or(&a2))
                .execute(&state.pool)
                .await?;
        }
        _ => {}
    }

    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &[], &[], &[]).await?;
    } else {
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_native_and_xml_general_admin_mkresc() {
        let native = b"add\0resource\0node2Resc\0unixfilesystem\0node2.cluster:/var/lib/irods-ng/vault\0\0\0\0\0\0";
        let args = decode_general_admin_args(true, "", native);
        assert_eq!(args[0], "add");
        assert_eq!(args[1], "resource");
        assert_eq!(args[2], "node2Resc");
        assert_eq!(args[3], "unixfilesystem");
        assert_eq!(args[4], "node2.cluster:/var/lib/irods-ng/vault");

        let xml = "<generalAdminInp_PI><arg0>add</arg0><arg1>resource</arg1><arg2>replResc</arg2><arg3>replication</arg3><arg4></arg4><arg5></arg5></generalAdminInp_PI>";
        let xml_args = decode_general_admin_args(false, xml, &[]);
        assert_eq!(xml_args[0], "add");
        assert_eq!(xml_args[1], "resource");
        assert_eq!(xml_args[2], "replResc");
        assert_eq!(xml_args[3], "replication");
    }
}

