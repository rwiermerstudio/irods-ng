//! `checksum::checksum` (DATA_OBJ_CHKSUM / ichksum, msiDataObjChksum).

use super::read::{self, ReadReq};
use crate::catalog::replicas;
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;

pub(crate) struct ChecksumReq {
    pub path: LogicalPath,
    /// Recompute even if the catalog has one (`ichksum -f`, `force`).
    pub force: bool,
    /// Compare the stored checksum with the bytes and record nothing (`ichksum -K`).
    pub verify: bool,
}

/// The checksum of the replica `read::open` picks, in iRODS `sha2:` form. When the
/// catalog has none, or on `force`, the mover computes it and it is recorded. On `verify`
/// it is computed and compared: `ChecksumMismatch` if it differs from a stored one.
pub(crate) async fn checksum(ctx: &OpCtx<'_>, req: ChecksumReq) -> Result<String, OpError> {
    let src = read::open(
        ctx,
        ReadReq {
            path: req.path,
            resource: None,
        },
    )
    .await?;
    let stored = src.irods_checksum.unwrap_or_default();
    if !stored.is_empty() && !req.force && !req.verify {
        return Ok(stored);
    }
    let actual = ctx
        .state
        .mover
        .checksum(&src.replica)
        .await
        .map_err(OpError::Mover)?;
    if req.verify {
        if !stored.is_empty() && stored != actual {
            return Err(OpError::ChecksumMismatch);
        }
        return Ok(stored);
    }
    let mut c = ctx.state.pool.acquire().await?;
    replicas::set_checksum(&mut c, src.replica.replica_id, &actual).await?;
    Ok(actual)
}
