//! `truncate::truncate` (DATA_OBJ_TRUNCATE): set a data object's size in place.

use rods_core::{PermissionLevel, TargetKind};

use super::require_permission;
use crate::catalog::{objects, replicas};
use crate::ctx::OpCtx;
use crate::error::{code, OpError};
use crate::mover::ReplicaLoc;
use crate::path::LogicalPath;
use crate::pep::PepId;

/// Truncate (or extend) the object's first replica to `size` bytes, then record the size.
///
/// A missing object is `CAT_NO_ROWS_FOUND`, before the pre-PEP runs: Yoda's
/// `pep_api_data_obj_truncate_pre` only looks at locks on the object itself, and the
/// portal relies on a missing object failing this way even inside a locked folder.
/// Truncating needs `ModifyObject`, as every write does.
pub(crate) async fn truncate(
    ctx: &OpCtx<'_>,
    path: &LogicalPath,
    size: u64,
) -> Result<(), OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    let obj = objects::find_by_path(&mut c, path)
        .await?
        .ok_or_else(|| OpError::irods(code::CAT_NO_ROWS_FOUND, format!("data object {path}")))?;
    ctx.pre(PepId::ApiDataObjTruncatePre, |p| {
        p.obj_path = path.to_string();
        p.data_size = size as i64;
    })
    .await?;
    require_permission(
        ctx,
        &mut c,
        TargetKind::Object,
        obj.id,
        PermissionLevel::ModifyObject,
    )
    .await?;
    let r = replicas::first_for_read(&mut c, obj.id)
        .await?
        .ok_or_else(|| OpError::irods(code::CAT_NO_ROWS_FOUND, format!("replica of {path}")))?;
    let loc = ReplicaLoc {
        replica_id: r.replica_id,
        physical_path: r.physical_path,
        mover_url: r.mover_url,
    };
    // The catalog size follows the stored bytes, so it only changes if the mover's did.
    if let Err(e) = ctx.state.mover.truncate(&loc, size).await {
        tracing::warn!(path = %path, error = %format!("{e:#}"), "truncate failed on the mover");
        return Err(OpError::irods(
            code::UNIX_FILE_TRUNCATE_ERR,
            "truncate failed on the storage resource",
        ));
    }
    replicas::set_size(&mut c, loc.replica_id, size as i64).await
}
