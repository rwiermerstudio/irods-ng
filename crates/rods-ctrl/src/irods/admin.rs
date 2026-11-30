//! `GENERAL_ADMIN_AN` (`iadmin`): resources, users and groups.

use anyhow::Result;
use tracing::warn;

use crate::catalog::{self, principals};
use crate::irods_wire::IrodsStream;
use crate::{ops, AppState};

use super::packed::{write_status, Decode, GeneralAdminInp};
use super::*;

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
    let GeneralAdminInp([action, target, a2, a3, a4, a5]) =
        GeneralAdminInp::decode(conn, xml, raw)?;

    let mut c = state.pool.acquire().await?;
    let zone_id = principals::zone_id(&mut c, &state.zone_name)
        .await
        .map_err(IrodsError::from)?;

    match (action.as_str(), target.as_str()) {
        ("add", "resource") => {
            let (mover_url, vault_path) = rods_core::parse_resc_location(&a4, &a5);
            let req = ops::resource::CreateReq {
                name: &a2,
                kind: &a3,
                mover_url: &mover_url,
                vault_path: &vault_path,
            };
            ops::resource::create(&conn.op_ctx(state)?, req)
                .await
                .map_err(resc_err)?;
        }
        ("rm", "resource") => {
            ops::resource::delete(&conn.op_ctx(state)?, &a2)
                .await
                .map_err(resc_err)?;
        }
        ("modify", "resource") => {
            ops::resource::modify(&conn.op_ctx(state)?, &a2, &a3, &a4)
                .await
                .map_err(resc_err)?;
        }
        ("add", "childtoresc") => {
            ops::resource::add_child(&conn.op_ctx(state)?, &a2, &a3)
                .await
                .map_err(resc_err)?;
        }
        ("rm", "childfromresc") => {
            ops::resource::remove_child(&conn.op_ctx(state)?, &a2, &a3)
                .await
                .map_err(resc_err)?;
        }
        ("add", "user") => {
            let kind = match a3.as_str() {
                "rodsadmin" => "admin",
                "rodsgroup" => "group",
                _ => "user",
            };
            let uname = a2.split('#').next().unwrap_or(&a2);
            let inserted = principals::insert(&mut c, zone_id, uname, kind)
                .await
                .map_err(IrodsError::from)?;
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
                    .find_map(|key| {
                        super::obf::decode_new_password_v2(&a4, key, &conn.client_signature)
                    })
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
            ops::user::modify(&conn.op_ctx(state)?, &a2, &a3, &value)
                .await
                .map_err(resc_err)?;
        }
        ("modify", "group") if a3 == "add" => {
            let g = principals::find_group_id_any_zone(&mut c, &a2)
                .await
                .map_err(IrodsError::from)?;
            let u = principals::find_id_any_zone(&mut c, a4.split('#').next().unwrap_or(&a4))
                .await
                .map_err(IrodsError::from)?;
            if let (Some(gid), Some(uid)) = (g, u) {
                principals::add_member(&mut c, gid, uid)
                    .await
                    .map_err(IrodsError::from)?;
            }
        }
        ("modify", "group") if a3 == "remove" => {
            let g = principals::find_group_id_any_zone(&mut c, &a2)
                .await
                .map_err(IrodsError::from)?;
            let u = principals::find_id_any_zone(&mut c, a4.split('#').next().unwrap_or(&a4))
                .await
                .map_err(IrodsError::from)?;
            if let (Some(gid), Some(uid)) = (g, u) {
                principals::remove_member(&mut c, gid, uid)
                    .await
                    .map_err(IrodsError::from)?;
            }
        }
        ("rm", "user") | ("rm", "group") => {
            // Like iRODS: the user's (empty) home and trash home go with the user.
            let uname = a2.split('#').next().unwrap_or(&a2).to_string();
            let Some(pid) = principals::find_id_any_zone(&mut c, &uname)
                .await
                .map_err(IrodsError::from)?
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
                blocked |= catalog::collections::occupied_at(&mut tx, h)
                    .await
                    .map_err(IrodsError::from)?;
                catalog::collections::delete_owned_at(&mut tx, h, pid)
                    .await
                    .map_err(IrodsError::from)?;
            }
            let deleted = if blocked {
                false
            } else {
                principals::delete(&mut tx, pid).await.is_ok()
            };
            if !deleted {
                // Rolled back: the home is not empty, or the user still owns objects elsewhere.
                drop(tx);
                return Err(
                    IrodsError::new(CAT_COLLECTION_NOT_EMPTY, "user still owns data").into(),
                );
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
