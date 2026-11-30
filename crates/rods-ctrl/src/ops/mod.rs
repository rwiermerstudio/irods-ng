//! The service layer: one implementation per catalog operation (design section 6).
//!
//! Each op takes an `OpCtx` and a typed request and returns `Result<_, OpError>`. The
//! front ends (HTTP, iRODS wire, internal RPC) only decode, call the op and encode. Ops
//! never see transport types; front-end differences that still exist are switches in
//! `ctx::Profile`.

pub(crate) mod acl;
pub(crate) mod checksum;
pub(crate) mod collection;
pub(crate) mod copy;
pub(crate) mod metadata;
pub(crate) mod read;
pub(crate) mod replica;
pub(crate) mod resource;
pub(crate) mod rename;
pub(crate) mod stat;
pub(crate) mod truncate;
pub(crate) mod unlink;
pub(crate) mod user;
pub(crate) mod write;

use rods_core::{PermissionLevel, TargetKind};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::ctx::OpCtx;
use crate::error::OpError;

/// Require `need` on a collection or data object, unless the profile skips ACL checks.
/// Admins hold `own` on everything.
pub(crate) async fn require_permission(
    ctx: &OpCtx<'_>,
    c: &mut PgConnection,
    kind: TargetKind,
    id: Uuid,
    need: PermissionLevel,
) -> Result<(), OpError> {
    if !ctx.profile.acl {
        return Ok(());
    }
    let have = crate::acl::effective_permission_conn(c, ctx.claims, kind, id).await?;
    if have < need {
        return Err(OpError::Denied(format!(
            "requires '{}' (have '{}')",
            need.canonical_name(),
            have.canonical_name()
        )));
    }
    Ok(())
}

#[cfg(all(test, feature = "db-tests"))]
mod tests;
