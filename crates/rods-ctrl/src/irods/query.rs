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
    write_msg, write_msg_bytes, xml_escape, xml_inx_ival_pair, xml_inx_val_pair,
    xml_tag, IrodsStream,
};
use crate::acl;
use crate::AppState;
use rods_core::PermissionLevel;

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
            write_genquery_no_rows(stream, conn).await?;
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
                write_genquery_no_rows(stream, conn).await?;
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

/// `CAT_NO_ROWS_FOUND` with an empty `GenQueryOut_PI`, as iRODS sends it (rsGenQuery
/// always allocates the output struct). The 5.x iCommands free the struct they unpack from
/// the reply, so a reply without it crashes `imeta ls`, `iqstat` and friends.
async fn write_genquery_no_rows(stream: &mut IrodsStream, conn: &ConnState) -> Result<()> {
    if conn.native_prot {
        let mut b = NativeBuf::new();
        for _ in 0..4 {
            b.put_i32(0); // rowCnt, attriCnt, continueInx, totalRowCount
        }
        for _ in 0..50 {
            b.put_i32(0);
            b.put_i32(0);
            b.put_null_ptr();
        }
        write_msg_bytes(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, &b.into_bytes(), &[], &[]).await
    } else {
        let out = "<GenQueryOut_PI>\n<rowCnt>0</rowCnt>\n<attriCnt>0</attriCnt>\n<continueInx>0</continueInx>\n\
                   <totalRowCount>0</totalRowCount>\n</GenQueryOut_PI>\n";
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, out, "", &[]).await
    }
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

/// Decode `ExecMyRuleInp_PI` from NATIVE_PROT:
/// `str myRule[META_STR_LEN]; struct RHostAddr_PI; struct KeyValPair_PI; str outParamDesc[NAME_LEN];
/// struct *MsParamArray_PI;` and return the rule text and the `*name` input parameters.
fn parse_exec_my_rule_native(raw: &[u8]) -> (String, Vec<(String, String)>) {
    let mut r = NativeReader::new(raw);
    let rule = r.get_cstr().unwrap_or_default();
    // RHostAddr_PI: str hostAddr; str rodsZone; int port; int dummyInt;
    let _ = r.get_cstr();
    let _ = r.get_cstr();
    let _ = r.get_i32();
    let _ = r.get_i32();
    let _ = r.get_kvp();
    let _ = r.get_cstr(); // outParamDesc
    let mut params = Vec::new();
    if r.take_null_ptr() {
        return (rule, params);
    }
    // MsParamArray_PI: int paramLen; int oprType; struct *MsParam_PI(paramLen);
    let n = r.get_i32().unwrap_or(0).clamp(0, 1024);
    let _ = r.get_i32();
    for _ in 0..n {
        if r.take_null_ptr() {
            continue;
        }
        // MsParam_PI: str *label; piStr *type; ?type *inOutStruct; struct *BinBytesBuf_PI;
        let label = r.get_str_ptr();
        let ty = r.get_str_ptr();
        let value = if r.take_null_ptr() {
            String::new()
        } else {
            match ty.as_str() {
                "STR_PI" => r.get_cstr().unwrap_or_default(),
                "INT_PI" => r.get_i32().map(|v| v.to_string()).unwrap_or_default(),
                "DOUBLE_PI" => r.get_i64().map(|v| v.to_string()).unwrap_or_default(),
                // Other types are not irule inputs; stop rather than misread the rest.
                _ => break,
            }
        };
        if !r.take_null_ptr() {
            // BinBytesBuf_PI: int buflen; char *buf(buflen);
            let len = r.get_i32().unwrap_or(0).max(0) as usize;
            if !r.take_null_ptr() {
                let _ = r.get_bytes(len);
            }
        }
        if label.starts_with('*') {
            params.push((label, value));
        }
    }
    (rule, params)
}

/// `MsParamArray_PI` with one `ruleExecOut` parameter of type `ExecCmdOut_PI`
/// (`struct BinBytesBuf_PI; struct BinBytesBuf_PI; int status;`), NATIVE_PROT.
/// irule prints the buffers as C strings, so each carries its NUL terminator.
fn exec_cmd_out_native(stdout: &str, stderr: &str, status: i32) -> Vec<u8> {
    let mut b = NativeBuf::new();
    b.put_i32(1); // paramLen
    b.put_i32(0); // oprType
    b.put_cstr("ruleExecOut");
    b.put_cstr("ExecCmdOut_PI");
    for text in [stdout, stderr] {
        let mut buf = text.as_bytes().to_vec();
        buf.push(0);
        b.put_bin_bytes_buf(&buf);
    }
    b.put_i32(status);
    b.put_null_ptr(); // MsParam_PI.inpOutBuf
    b.into_bytes()
}

pub(super) async fn handle_exec_rule(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };

    let (rule_text, params) = if conn.native_prot {
        parse_exec_my_rule_native(raw)
    } else {
        (xml_tag(xml, "myRule").unwrap_or_default(), exec_rule_input_params(xml))
    };
    let session_token = sign_payload(&claims, &state.ctrl_sk).unwrap_or_default();

    let (engine_client, engine_base) = state.pep.engine_http();
    let Some(engine_base) = engine_base else {
        write_api_err(stream, conn, SYS_INTERNAL_ERR, "rule engine not configured").await?;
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
        .timeout(state.pep.rule_exec_timeout())
        .json(&payload)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let er: RuleEngineExecResp = r.json().await?;
            let reply_status = if er.status == 0 {
                0
            } else {
                FAIL_ACTION_ENCOUNTERED_ERR
            };
            if conn.native_prot {
                let out = exec_cmd_out_native(&er.stdout, &er.stderr, er.status);
                write_msg_bytes(stream, "RODS_API_REPLY", reply_status, &out, &[], &[]).await?;
                return Ok(());
            }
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
            write_msg(stream, "RODS_API_REPLY", reply_status, &out_xml, "", &[]).await?;
        }
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            write_api_err(stream, conn, FAIL_ACTION_ENCOUNTERED_ERR, &txt).await?;
        }
        Err(e) => {
            write_api_err(stream, conn, SYS_INTERNAL_ERR, &format!("rule engine unreachable: {e}")).await?;
        }
    }
    Ok(())
}


pub(super) async fn handle_mod_avu(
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
    let args = decode_mod_avu_args(conn.native_prot, xml, raw);
    let op = args[0].clone();
    let obj_type = args[1].clone();
    let target = args[2].clone();
    let attr = args[3].clone();
    let val = args[4].clone();
    // `imeta mod <type> <target> <attr> <value> [<unit>] [n:<attr>] [v:<value>] [u:<unit>]`:
    // the unit is optional, so arg5 may already be the first change.
    let is_change = |a: &str| a.starts_with("n:") || a.starts_with("v:") || a.starts_with("u:");
    let (unit, changes): (String, Vec<String>) = if op == "mod" && is_change(&args[5]) {
        (String::new(), args[5..].iter().filter(|a| !a.is_empty()).cloned().collect())
    } else {
        (args[5].clone(), args[6..].iter().filter(|a| !a.is_empty()).cloned().collect())
    };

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
        write_api_err(stream, conn, code, &reason).await?;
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
        write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "target does not exist").await?;
        return Ok(());
    };

    // iRODS: AVUs on data objects and collections need the matching metadata permission;
    // AVUs on users and resources are rodsadmin-only.
    if !claims.is_admin {
        let needed = match op.as_str() {
            "add" | "adda" => PermissionLevel::CreateMetadata,
            "rm" | "rmi" | "rmw" => PermissionLevel::DeleteMetadata,
            _ => PermissionLevel::ModifyMetadata,
        };
        let allowed = match tkind.parse::<rods_core::TargetKind>() {
            Ok(kind) => {
                acl::effective_permission(&state.pool, claims, kind, tid)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    >= needed
            }
            Err(_) => false,
        };
        if !allowed {
            write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no metadata permission").await?;
            return Ok(());
        }
    }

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
        "rmw" => {
            // `imeta rmw`: attribute, value and unit are SQL LIKE patterns.
            sqlx::query(
                "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute LIKE $3 AND value LIKE $4 AND ($5 = '' OR unit LIKE $5)",
            )
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        "mod" => {
            let mut new_attr = attr.clone();
            let mut new_val = val.clone();
            let mut new_unit = unit.clone();
            for c in &changes {
                if let Some(v) = c.strip_prefix("n:") {
                    new_attr = v.to_string();
                } else if let Some(v) = c.strip_prefix("v:") {
                    new_val = v.to_string();
                } else if let Some(v) = c.strip_prefix("u:") {
                    new_unit = v.to_string();
                }
            }
            if changes.is_empty() {
                write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "imeta mod needs n:, v: or u:").await?;
                return Ok(());
            }
            let updated = sqlx::query(
                "UPDATE avus SET attribute = $6, value = $7, unit = $8, modified_at = NOW()                  WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND value = $4 AND unit = $5",
            )
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .bind(&new_attr)
            .bind(&new_val)
            .bind(&new_unit)
            .execute(&state.pool)
            .await?
            .rows_affected();
            if updated == 0 {
                write_api_err(stream, conn, CAT_SUCCESS_BUT_WITH_NO_INFO, "no matching AVU").await?;
                return Ok(());
            }
        }
        other => {
            warn!(op = other, "unsupported imeta operation");
            write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "unsupported metadata operation").await?;
            return Ok(());
        }
    }

    if attr == "org_lock" {
        match op.as_str() {
            "add" | "adda" | "set" => state.pep.lock_cache.add_lock(&val),
            "rm" | "rmi" => {
                if !val.is_empty() {
                    state.pep.lock_cache.remove_lock(&val);
                } else {
                    crate::best_effort::log_and_continue(
                        state.pep.lock_cache.refresh_from_db(&state.pool).await,
                        "org_lock cache refresh",
                    );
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

    write_api_ok(stream, conn).await?;
    Ok(())
}

/// Decode `ModAVUMetadataInp_PI` (`str *arg0` .. `str *arg9`, then a KeyValPair_PI).
fn decode_mod_avu_args(native_prot: bool, xml: &str, raw: &[u8]) -> [String; 10] {
    if native_prot {
        let mut r = NativeReader::new(raw);
        std::array::from_fn(|_| r.get_str_ptr())
    } else {
        std::array::from_fn(|i| xml_tag(xml, &format!("arg{i}")).unwrap_or_default())
    }
}

pub(super) async fn handle_mod_acl(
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
    // modAccessControlInp_PI: int recursiveFlag; str *accessLevel; str *userName; str *zone; str *path;
    let (recursive, access_level, user_name, zone, path) = if conn.native_prot {
        let mut r = NativeReader::new(raw);
        let rec = r.get_i32().unwrap_or(0) != 0;
        (rec, r.get_str_ptr(), r.get_str_ptr(), r.get_str_ptr(), r.get_str_ptr())
    } else {
        (
            xml_tag(xml, "recursiveFlag").as_deref() == Some("1"),
            xml_tag(xml, "accessLevel").unwrap_or_default(),
            xml_tag(xml, "userName").unwrap_or_default(),
            xml_tag(xml, "zone").unwrap_or_default(),
            xml_tag(xml, "path").unwrap_or_default(),
        )
    };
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
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }

    // `admin:` (ichmod -M) acts with rodsadmin rights and is only open to admins.
    let (perm_str, admin_mode) = match access_level.strip_prefix("admin:") {
        Some(rest) => (rest.to_string(), true),
        None => (access_level.clone(), false),
    };
    if admin_mode && !claims.is_admin {
        write_api_err(stream, conn, CAT_INSUFFICIENT_PRIVILEGE_LEVEL, "admin mode needs rodsadmin").await?;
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
                StatusCode::BAD_REQUEST => CAT_INVALID_ARGUMENT,
                _ => SYS_INTERNAL_ERR,
            }
        }
    };
    if status == 0 {
        write_api_ok(stream, conn).await?;
    } else {
        write_api_err(stream, conn, status, "ACL change failed").await?;
    }
    Ok(())
}

fn map_resc_api_err(err: &crate::ApiError) -> i32 {
    use axum::http::StatusCode;
    match err.0 {
        StatusCode::BAD_REQUEST => CAT_INVALID_ARGUMENT,
        StatusCode::NOT_FOUND => -78000,    // SYS_RESC_DOES_NOT_EXIST
        StatusCode::CONFLICT => CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME,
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
                        .await?;
                }
            }
        }
        ("modify", "user") => {
            // iadmin / python-irodsclient obfuscate the new password with the session's
            // native password and signature; store the decoded password, never the wire value.
            let value = if a3 == "password" {
                // V2 (python-irodsclient, newer clients) first; the C iadmin sends V1.
                let decoded = conn
                    .auth_passwords
                    .iter()
                    .find_map(|key| super::obf::decode_new_password_v2(&a4, key, &conn.client_signature))
                    .or_else(|| {
                        conn.auth_passwords
                            .last()
                            .and_then(|key| super::obf::decode_new_password_v1(&a4, key))
                    });
                match decoded {
                    Some(pw) if !pw.is_empty() => pw,
                    _ => {
                        write_api_err(
                            stream,
                            conn,
                            CAT_INVALID_ARGUMENT,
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
            // Like iRODS: the user's (empty) home and trash home go with the user.
            let uname = a2.split('#').next().unwrap_or(&a2).to_string();
            let Some(pid) = sqlx::query_scalar::<_, Uuid>("SELECT principal_id FROM principals WHERE name = $1")
                .bind(&uname)
                .fetch_optional(&state.pool)
                .await?
            else {
                write_api_err(stream, conn, CAT_INVALID_USER, "no such user").await?;
                return Ok(());
            };
            let homes = [
                format!("/{}/home/{uname}", state.zone_name),
                super::trash::user_trash_home(&state.zone_name, &uname),
            ];
            let mut tx = state.pool.begin().await?;
            let mut blocked = false;
            for h in &homes {
                let nonempty = sqlx::query(
                    "SELECT 1 FROM collections p WHERE p.path = $1 AND (\
                       EXISTS (SELECT 1 FROM collections c WHERE c.parent_id = p.collection_id) OR \
                       EXISTS (SELECT 1 FROM data_objects d WHERE d.collection_id = p.collection_id))",
                )
                .bind(h)
                .fetch_optional(&mut *tx)
                .await?
                .is_some();
                blocked |= nonempty;
                sqlx::query("DELETE FROM collections WHERE path = $1 AND owner_id = $2")
                    .bind(h)
                    .bind(pid)
                    .execute(&mut *tx)
                    .await?;
            }
            let deleted = if blocked {
                false
            } else {
                sqlx::query("DELETE FROM principals WHERE principal_id = $1")
                    .bind(pid)
                    .execute(&mut *tx)
                    .await
                    .is_ok()
            };
            if !deleted {
                // Rolled back: the home is not empty, or the user still owns objects elsewhere.
                drop(tx);
                write_api_err(stream, conn, CAT_COLLECTION_NOT_EMPTY, "user still owns data").await?;
                return Ok(());
            }
            tx.commit().await?;
        }
        (op, what) => {
            // Report it instead of answering success for a change that never happened.
            warn!(op, what, "unsupported GENERAL_ADMIN operation");
            write_api_err(stream, conn, SYS_NOT_SUPPORTED, "unsupported admin operation").await?;
            return Ok(());
        }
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
    fn decodes_native_exec_my_rule_inp() {
        // What irule -F sends: rule text, RHostAddr, empty KeyValPair, outParamDesc,
        // and one STR_PI input parameter.
        let mut b = NativeBuf::new();
        b.put_cstr("@external rule { main() }");
        b.put_cstr("");
        b.put_cstr("");
        b.put_i32(0);
        b.put_i32(0);
        b.put_i32(0); // KeyValPair_PI.ssLen
        b.put_null_ptr();
        b.put_null_ptr();
        b.put_cstr("ruleExecOut");
        b.put_i32(1); // paramLen
        b.put_i32(0); // oprType
        b.put_cstr("*x");
        b.put_cstr("STR_PI");
        b.put_cstr("\"abc\"");
        b.put_null_ptr(); // inpOutBuf
        let (rule, params) = parse_exec_my_rule_native(&b.into_bytes());
        assert_eq!(rule, "@external rule { main() }");
        assert_eq!(params, vec![("*x".to_string(), "\"abc\"".to_string())]);
    }

    #[test]
    fn decodes_native_mod_avu_args_with_null_pointers() {
        let mut b = NativeBuf::new();
        for a in ["add", "-C", "/z/home/u", "a", "v"] {
            b.put_cstr(a);
        }
        for _ in 5..10 {
            b.put_null_ptr();
        }
        let args = decode_mod_avu_args(true, "", &b.into_bytes());
        assert_eq!(&args[..5], &["add", "-C", "/z/home/u", "a", "v"]);
        assert!(args[5..].iter().all(String::is_empty));
    }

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

