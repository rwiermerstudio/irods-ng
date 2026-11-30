//! `MOD_ACCESS_CONTROL_AN` (`ichmod`).

use anyhow::Result;

use crate::irods_wire::IrodsStream;
use crate::AppState;
use rods_core::PermissionLevel;

use super::packed::{Decode, ModAccessControlInp};
use super::*;

pub(super) async fn handle_mod_acl(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?;
    let ModAccessControlInp {
        recursive,
        access_level,
        user_name,
        zone,
        path,
    } = ModAccessControlInp::decode(conn, xml, raw)?;
    use crate::error::OpError;
    use crate::ops::acl::{AclChange, SetAclReq};
    let ctx = conn.op_ctx(state)?;
    // `admin:` (ichmod -M) acts with rodsadmin rights and is only open to admins.
    let (perm_str, admin_mode) = match access_level.strip_prefix("admin:") {
        Some(rest) => (rest.to_string(), true),
        None => (access_level.clone(), false),
    };
    if admin_mode && !claims.is_admin {
        return Err(IrodsError::new(
            CAT_INSUFFICIENT_PRIVILEGE_LEVEL,
            "admin mode needs rodsadmin",
        )
        .into());
    }
    let principal = if zone.is_empty() || user_name.is_empty() {
        user_name.clone()
    } else {
        format!("{user_name}#{zone}")
    };
    let change = match perm_str.trim().to_ascii_lowercase().as_str() {
        "inherit" => Some(AclChange::Inherit(true)),
        "noinherit" => Some(AclChange::Inherit(false)),
        _ => PermissionLevel::parse(&perm_str)
            .ok()
            .map(|level| AclChange::Level { principal, level }),
    };
    let result = match (change, crate::path::LogicalPath::parse(&path)) {
        (Some(change), Ok(path)) => {
            crate::ops::acl::set(
                &ctx,
                SetAclReq {
                    path,
                    change,
                    recursive,
                    access_level: access_level.clone(),
                },
            )
            .await
        }
        (None, _) => Err(OpError::Invalid(format!(
            "unknown access level {perm_str:?}"
        ))),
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
