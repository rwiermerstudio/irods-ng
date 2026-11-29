//! `rename::rename` (imv, msiDataObjRename, `POST /v1/objects/move`).

use rods_core::{PermissionLevel, TargetKind};

use super::require_permission;
use crate::catalog::{self, collections, objects, replicas, Target};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;
use crate::pep::PepId;

pub(crate) struct RenameReq {
    pub src: LogicalPath,
    pub dst: LogicalPath,
}

/// `opr_type` of `AcPreProcForObjRename` in iRODS (`RENAME_DATA_OBJ`, `RENAME_COLL`).
const RENAME_DATA_OBJ: i32 = 11;
const RENAME_COLL: i32 = 12;

/// Move a data object or a collection (with everything below it). As in iRODS: needs
/// `ModifyObject` on the source and `CreateObject` on the destination's parent, and a
/// collection cannot move into itself.
pub(crate) async fn rename(ctx: &OpCtx<'_>, req: RenameReq) -> Result<(), OpError> {
    let RenameReq { src, mut dst } = req;
    if src == dst && !ctx.profile.rename_checks_dst {
        return Ok(());
    }
    let mut c = ctx.state.pool.acquire().await?;
    let src_coll = collections::find_id(&mut c, &src).await?;
    ctx.pre(PepId::AcPreProcForObjRename, |p| {
        p.obj_path = src.to_string();
        p.dst_path = dst.to_string();
        p.opr_type = if src_coll.is_some() { RENAME_COLL } else { RENAME_DATA_OBJ };
    })
    .await?;

    let target = catalog::resolve::require(&mut c, &src).await?;
    if let Target::Object(_) = &target {
        if ctx.profile.rename_into_existing_coll && collections::find_id(&mut c, &dst).await?.is_some() {
            dst = dst.join(src.name());
        }
    }
    let (dst_parent, dst_name) = dst
        .split()
        .ok_or_else(|| OpError::Invalid("cannot move onto /".into()))?;
    let dst_parent = collections::find(&mut c, &dst_parent)
        .await?
        .ok_or_else(|| OpError::NotFound(format!("destination collection {dst_parent}")))?;
    if ctx.profile.rename_checks_dst && collections::name_taken(&mut c, &dst_parent, dst_name).await? {
        return Err(OpError::AlreadyExists(dst.to_string()));
    }
    if matches!(target, Target::Collection(_)) && dst.is_under(&src) {
        return Err(OpError::Invalid("cannot move a collection into itself".into()));
    }

    let (kind, id) = match &target {
        Target::Collection(col) => (TargetKind::Collection, col.id),
        Target::Object(o) => (TargetKind::Object, o.id),
    };
    require_permission(ctx, &mut c, kind, id, PermissionLevel::ModifyObject).await?;
    require_permission(ctx, &mut c, TargetKind::Collection, dst_parent.id, PermissionLevel::CreateObject).await?;
    if kind == TargetKind::Object && ctx.profile.locks && replicas::is_locked(&mut c, id).await? {
        return Err(OpError::Locked);
    }
    drop(c);

    let mut tx = ctx.state.pool.begin().await?;
    match target {
        Target::Collection(col) => collections::move_subtree(&mut tx, col.id, &src, &dst, dst_parent.id).await?,
        Target::Object(o) => objects::move_to(&mut tx, o.id, dst_parent.id, dst_name).await?,
    }
    tx.commit().await?;
    Ok(())
}
