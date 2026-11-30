//! `stat::stat` (OBJ_STAT, msiObjStat): what a client sees of a collection or data object.

use rods_core::{PermissionLevel, TargetKind};

use super::require_permission;
use crate::catalog::stat::{self as cat, StatRow};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;

#[derive(Clone, Debug)]
pub(crate) struct Stat {
    pub kind: TargetKind,
    pub row: StatRow,
}

/// The collection or data object at `path` (a collection wins). `NotFound` if there is
/// neither, and `Denied` without `ReadMetadata` on it (msiObjStat too, as in iRODS); front
/// ends that hide existence report `Denied` as not found.
pub(crate) async fn stat(ctx: &OpCtx<'_>, path: &LogicalPath) -> Result<Stat, OpError> {
    let s = lookup(ctx, path)
        .await?
        .ok_or_else(|| OpError::NotFound(path.to_string()))?;
    let mut c = ctx.state.pool.acquire().await?;
    require_permission(ctx, &mut c, s.kind, s.row.id, PermissionLevel::ReadMetadata).await?;
    Ok(s)
}

/// The same without the permission check: for a front end that grants access another
/// way (wire session tickets), after `stat` said `Denied`.
pub(crate) async fn lookup(ctx: &OpCtx<'_>, path: &LogicalPath) -> Result<Option<Stat>, OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    if let Some(row) = cat::collection(&mut c, path).await? {
        return Ok(Some(Stat {
            kind: TargetKind::Collection,
            row,
        }));
    }
    Ok(cat::object(&mut c, path).await?.map(|row| Stat {
        kind: TargetKind::Object,
        row,
    }))
}
