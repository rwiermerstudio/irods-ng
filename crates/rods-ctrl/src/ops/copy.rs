//! `copy::copy` (icp, msiDataObjCopy, `POST /v1/objects/copy`): a data object's bytes
//! streamed from one replica to another by the movers, never through rods-ctrl's memory.

use rods_core::{PermissionLevel, TargetKind};

use super::write::{self, Purpose, WriteOut, WriteReq};
use super::{read, require_permission};
use crate::catalog::collections;
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;
use crate::pep::PepId;

pub(crate) struct CopyReq {
    pub src: LogicalPath,
    pub dst: LogicalPath,
    /// Resource for a new destination replica.
    pub resource: Option<String>,
    /// Replace an existing destination (`Overwrite::NewReplica` only, as for a write).
    pub force: bool,
    /// Create missing collections above the destination (the internal RPC).
    pub parents: bool,
}

/// Copy `src` to `dst`: `ReadObject` on the source, the destination as for a write
/// (`write::begin` with `Purpose::Copy`), the bytes by `Mover::copy`, then `write::commit`,
/// or `write::abandon` if the copy fails.
pub(crate) async fn copy(ctx: &OpCtx<'_>, req: CopyReq) -> Result<WriteOut, OpError> {
    ctx.pre(PepId::ApiDataObjCopyPre, |p| {
        p.obj_path = req.src.to_string();
        p.dst_path = req.dst.to_string();
    })
    .await?;
    if req.src == req.dst {
        return Err(OpError::Invalid("source and destination are the same object".into()));
    }
    let src = read::open(ctx, read::ReadReq { path: req.src.clone(), resource: None }).await?;

    if ctx.profile.copy_checks_dst_coll {
        let coll = req.dst.parent().ok_or_else(|| OpError::Invalid("cannot copy to the root collection".into()))?;
        let mut c = ctx.state.pool.acquire().await?;
        let coll_id = collections::find_id(&mut c, &coll).await?.ok_or_else(|| OpError::NotFound(coll.to_string()))?;
        require_permission(ctx, &mut c, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
    }
    let h = write::begin(
        ctx,
        WriteReq {
            path: req.dst.clone(),
            purpose: Purpose::Copy,
            resource: req.resource,
            create: true,
            truncate: false,
            parents: req.parents,
            open_flags: 0,
            force: req.force,
            size_hint: src.size,
        },
    )
    .await?;
    let written = match ctx.state.mover.copy(&src.replica, &h.replica).await {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(src = %req.src, dst = %req.dst, error = %format!("{e:#}"), "copy failed");
            write::abandon(ctx, &h).await;
            return Err(OpError::Mover(e));
        }
    };
    write::commit(ctx, &h, &written, None).await
}
