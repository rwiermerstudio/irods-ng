//! `copy::copy` (icp, msiDataObjCopy, `POST /v1/objects/copy`): a data object's bytes
//! streamed from one replica to another by the movers, never through rods-ctrl's memory.

use super::read;
use super::write::{self, Purpose, WriteOut, WriteReq};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;
use crate::pep::PepId;

pub(crate) struct CopyReq {
    pub src: LogicalPath,
    pub dst: LogicalPath,
    /// Resource for a new destination replica.
    pub resource: Option<String>,
    /// Replace an existing destination (`icp -f`), as for a write.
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
        return Err(OpError::Invalid(
            "source and destination are the same object".into(),
        ));
    }
    let src = read::open(
        ctx,
        read::ReadReq {
            path: req.src.clone(),
            resource: None,
        },
    )
    .await?;

    // As in iRODS, the destination is authorised as for any write: `CreateObject` on the
    // collection for a new object, `ModifyObject` on an existing one.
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
