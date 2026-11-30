//! GenQuery1, rule execution, AVU/ACL, and admin handlers.
use anyhow::Result;
use rods_core::sign_payload;
use tracing::warn;

use crate::genquery1::{self, GenQuery1Req};
use crate::irods_wire::IrodsStream;
use crate::catalog::{self, principals};
use crate::{ops, AppState};
use rods_core::PermissionLevel;

use super::packed::{
    write_reply, write_status, Decode, ExecCmdOut, ExecMyRuleInp, GeneralAdminInp, GenQueryInp, GenQueryOut,
    ModAccessControlInp, ModAvuInp, NO_ROWS,
};
use super::*;

pub(super) async fn handle_gen_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();

    let GenQueryInp { max_rows, continue_inx, row_offset, options, selects: parsed_selects, conditions: parsed_conds } =
        GenQueryInp::decode(conn, xml, raw_bytes)?;

    if continue_inx > 0 && max_rows == 0 {
        conn.cursors.remove(&continue_inx);
        write_status(stream, 0).await?;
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

            let out = GenQueryOut {
                cols: &resp.col_ids,
                rows: &resp.rows,
                continue_inx: out_continue,
                total_row_count: resp.total_row_count as i32,
            };
            write_reply(stream, conn, 0, &out).await?;
        }
        Err(e) => {
            warn!(error = %e, "GenQuery1 failed");
            return Err(IrodsError::new(SYS_INTERNAL_ERR, e.to_string()).into());
        }
    }
    Ok(())
}

/// `CAT_NO_ROWS_FOUND` with an empty `GenQueryOut_PI`, as iRODS sends it (rsGenQuery
/// always allocates the output struct). The 5.x iCommands free the struct they unpack from
/// the reply, so a reply without it crashes `imeta ls`, `iqstat` and friends.
pub(super) async fn write_genquery_no_rows(stream: &mut IrodsStream, conn: &ConnState) -> Result<()> {
    write_reply(stream, conn, CAT_NO_ROWS_FOUND, &NO_ROWS).await
}

pub(super) async fn handle_exec_rule(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();

    let ExecMyRuleInp { rule: rule_text, params } = ExecMyRuleInp::decode(conn, xml, raw)?;
    let session_token = sign_payload(&claims, &state.ctrl_sk).unwrap_or_default();

    let (engine_client, engine_base) = state.pep.engine_http();
    let Some(engine_base) = engine_base else {
        return Err(IrodsError::new(SYS_INTERNAL_ERR, "rule engine not configured").into());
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
            let out = ExecCmdOut { stdout: &er.stdout, stderr: &er.stderr, status: er.status };
            write_reply(stream, conn, reply_status, &out).await?;
        }
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            return Err(IrodsError::new(FAIL_ACTION_ENCOUNTERED_ERR, txt).into());
        }
        Err(e) => {
            return Err(IrodsError::new(SYS_INTERNAL_ERR, format!("rule engine unreachable: {e}")).into());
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
    let ModAvuInp(args) = ModAvuInp::decode(conn, xml, raw)?;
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

    use crate::ops::metadata::{ApplyReq, AvuOp, AvuPepNames, AvuTarget};
    let ctx = conn.op_ctx(state)?;
    let path = || crate::path::LogicalPath::parse(&target).map_err(|_| IrodsError::new(USER_FILE_DOES_NOT_EXIST, "target does not exist"));
    let avu_target = match obj_type.as_str() {
        "-d" | "-D" => AvuTarget::Object(path()?),
        "-C" | "-c" => AvuTarget::Collection(path()?),
        "-u" | "-U" => AvuTarget::Principal { name: target.split('#').next().unwrap_or(&target).to_string(), zone: None },
        "-R" | "-r" => AvuTarget::Resource(target.clone()),
        _ => return Err(IrodsError::new(USER_FILE_DOES_NOT_EXIST, "target does not exist").into()),
    };
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
    let op_ = match op.as_str() {
        "add" | "adda" => AvuOp::Add { attr: attr.clone(), value: val.clone(), unit: unit.clone() },
        "set" => AvuOp::Set { attr: attr.clone(), value: val.clone(), unit: unit.clone() },
        "rm" | "rmi" => AvuOp::Remove { attr: attr.clone(), value: Some(val.clone()), unit: opt(&unit), like: false },
        // `imeta rmw`: attribute, value and unit are SQL LIKE patterns.
        "rmw" => AvuOp::Remove { attr: attr.clone(), value: Some(val.clone()), unit: opt(&unit), like: true },
        "mod" => {
            if changes.is_empty() {
                return Err(IrodsError::new(CAT_INVALID_ARGUMENT, "imeta mod needs n:, v: or u:").into());
            }
            let mut new = (attr.clone(), val.clone(), unit.clone());
            for c in &changes {
                if let Some(v) = c.strip_prefix("n:") {
                    new.0 = v.to_string();
                } else if let Some(v) = c.strip_prefix("v:") {
                    new.1 = v.to_string();
                } else if let Some(v) = c.strip_prefix("u:") {
                    new.2 = v.to_string();
                }
            }
            AvuOp::Modify { attr: attr.clone(), value: val.clone(), unit: unit.clone(), new }
        }
        other => {
            warn!(op = other, "unsupported imeta operation");
            return Err(IrodsError::new(CAT_INVALID_ARGUMENT, "unsupported metadata operation").into());
        }
    };
    let req = ApplyReq {
        target: avu_target,
        ops: vec![op_],
        pep: AvuPepNames { option: op.clone(), target_type: obj_type.clone(), target: target.clone() },
    };
    crate::ops::metadata::apply(&ctx, req).await?;
    write_api_ok(stream, conn).await?;
    Ok(())
}

pub(super) async fn handle_mod_acl(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?;
    let ModAccessControlInp { recursive, access_level, user_name, zone, path } = ModAccessControlInp::decode(conn, xml, raw)?;
    use crate::error::OpError;
    use crate::ops::acl::{AclChange, SetAclReq};
    let ctx = conn.op_ctx(state)?;
    // `admin:` (ichmod -M) acts with rodsadmin rights and is only open to admins.
    let (perm_str, admin_mode) = match access_level.strip_prefix("admin:") {
        Some(rest) => (rest.to_string(), true),
        None => (access_level.clone(), false),
    };
    if admin_mode && !claims.is_admin {
        return Err(IrodsError::new(CAT_INSUFFICIENT_PRIVILEGE_LEVEL, "admin mode needs rodsadmin").into());
    }
    let principal = if zone.is_empty() || user_name.is_empty() {
        user_name.clone()
    } else {
        format!("{user_name}#{zone}")
    };
    let change = match perm_str.trim().to_ascii_lowercase().as_str() {
        "inherit" => Some(AclChange::Inherit(true)),
        "noinherit" => Some(AclChange::Inherit(false)),
        _ => PermissionLevel::parse(&perm_str).ok().map(|level| AclChange::Level { principal, level }),
    };
    let result = match (change, crate::path::LogicalPath::parse(&path)) {
        (Some(change), Ok(path)) => {
            crate::ops::acl::set(&ctx, SetAclReq { path, change, recursive, access_level: access_level.clone() }).await
        }
        (None, _) => Err(OpError::Invalid(format!("unknown access level {perm_str:?}"))),
        (_, Err(e)) => Err(e),
    };
    match result {
        Ok(()) => write_api_ok(stream, conn).await,
        Err(OpError::Policy { code, reason }) => Err(IrodsError::new(code, &reason).into()),
        Err(e) => {
            e.log_if_server_side();
            Err(IrodsError::new(e.irods_code(), "ACL change failed").into())
        }
    }
}

/// A failed resource or user admin op as `iadmin` sees it; a missing resource is
/// `SYS_RESC_DOES_NOT_EXIST`, as on iRODS.
fn resc_err(e: crate::error::OpError) -> IrodsError {
    use crate::error::OpError;
    e.log_if_server_side();
    let code = match &e {
        OpError::Invalid(_) => CAT_INVALID_ARGUMENT,
        OpError::NotFound(_) => -78000, // SYS_RESC_DOES_NOT_EXIST
        OpError::AlreadyExists(_) | OpError::Conflict(_) => CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME,
        OpError::Denied(_) => CAT_NO_ACCESS_PERMISSION,
        _ => SYS_INTERNAL_ERR,
    };
    IrodsError::new(code, e.public_message())
}

pub(super) async fn handle_general_admin(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?;
    if !claims.is_admin {
        return Err(IrodsError::new(CAT_NO_ACCESS_PERMISSION, "admin required").into());
    }
    let GeneralAdminInp([action, target, a2, a3, a4, a5]) = GeneralAdminInp::decode(conn, xml, raw)?;

    let mut c = state.pool.acquire().await?;
    let zone_id = principals::zone_id(&mut c, &state.zone_name).await.map_err(IrodsError::from)?;

    match (action.as_str(), target.as_str()) {
        ("add", "resource") => {
            let (mover_url, vault_path) = rods_core::parse_resc_location(&a4, &a5);
            let req = ops::resource::CreateReq { name: &a2, kind: &a3, mover_url: &mover_url, vault_path: &vault_path };
            ops::resource::create(&conn.op_ctx(state)?, req).await.map_err(resc_err)?;
        }
        ("rm", "resource") => {
            ops::resource::delete(&conn.op_ctx(state)?, &a2).await.map_err(resc_err)?;
        }
        ("modify", "resource") => {
            ops::resource::modify(&conn.op_ctx(state)?, &a2, &a3, &a4).await.map_err(resc_err)?;
        }
        ("add", "childtoresc") => {
            ops::resource::add_child(&conn.op_ctx(state)?, &a2, &a3).await.map_err(resc_err)?;
        }
        ("rm", "childfromresc") => {
            ops::resource::remove_child(&conn.op_ctx(state)?, &a2, &a3).await.map_err(resc_err)?;
        }
        ("add", "user") => {
            let kind = match a3.as_str() {
                "rodsadmin" => "admin",
                "rodsgroup" => "group",
                _ => "user",
            };
            let uname = a2.split('#').next().unwrap_or(&a2);
            let inserted = principals::insert(&mut c, zone_id, uname, kind).await.map_err(IrodsError::from)?;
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
                        return Err(IrodsError::new(
                            CAT_INVALID_ARGUMENT,
                            "cannot decode the obfuscated password (session not natively authenticated)",
                        )
                        .into());
                    }
                }
            } else {
                a4.clone()
            };
            ops::user::modify(&conn.op_ctx(state)?, &a2, &a3, &value).await.map_err(resc_err)?;
        }
        ("modify", "group") if a3 == "add" => {
            let g = principals::find_group_id_any_zone(&mut c, &a2).await.map_err(IrodsError::from)?;
            let u = principals::find_id_any_zone(&mut c, a4.split('#').next().unwrap_or(&a4)).await.map_err(IrodsError::from)?;
            if let (Some(gid), Some(uid)) = (g, u) {
                principals::add_member(&mut c, gid, uid).await.map_err(IrodsError::from)?;
            }
        }
        ("modify", "group") if a3 == "remove" => {
            let g = principals::find_group_id_any_zone(&mut c, &a2).await.map_err(IrodsError::from)?;
            let u = principals::find_id_any_zone(&mut c, a4.split('#').next().unwrap_or(&a4)).await.map_err(IrodsError::from)?;
            if let (Some(gid), Some(uid)) = (g, u) {
                principals::remove_member(&mut c, gid, uid).await.map_err(IrodsError::from)?;
            }
        }
        ("rm", "user") | ("rm", "group") => {
            // Like iRODS: the user's (empty) home and trash home go with the user.
            let uname = a2.split('#').next().unwrap_or(&a2).to_string();
            let Some(pid) = principals::find_id_any_zone(&mut c, &uname).await.map_err(IrodsError::from)?
            else {
                return Err(IrodsError::new(CAT_INVALID_USER, "no such user").into());
            };
            let homes = [
                format!("/{}/home/{uname}", state.zone_name),
                crate::ops::unlink::user_trash_home(&state.zone_name, &uname).into_string(),
            ];
            let mut tx = state.pool.begin().await?;
            let mut blocked = false;
            for h in &homes {
                blocked |= catalog::collections::occupied_at(&mut tx, h).await.map_err(IrodsError::from)?;
                catalog::collections::delete_owned_at(&mut tx, h, pid).await.map_err(IrodsError::from)?;
            }
            let deleted = if blocked {
                false
            } else {
                principals::delete(&mut tx, pid).await.is_ok()
            };
            if !deleted {
                // Rolled back: the home is not empty, or the user still owns objects elsewhere.
                drop(tx);
                return Err(IrodsError::new(CAT_COLLECTION_NOT_EMPTY, "user still owns data").into());
            }
            tx.commit().await?;
        }
        (op, what) => {
            // Report it instead of answering success for a change that never happened.
            warn!(op, what, "unsupported GENERAL_ADMIN operation");
            return Err(IrodsError::new(SYS_NOT_SUPPORTED, "unsupported admin operation").into());
        }
    }

    write_status(stream, 0).await?;
    Ok(())
}
