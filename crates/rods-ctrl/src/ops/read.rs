//! `read::open`: the replica a reader gets (HTTP download, rule reads, the source of a copy).
//!
//! The wire protocol's DATA_OBJ_OPEN for reading still opens its replica itself, because it
//! also accepts session tickets (`iget -t`).

use rods_core::{PermissionLevel, TargetKind};

use super::require_permission;
use crate::catalog::{objects, replicas};
use crate::ctx::{OpCtx, ReadPick};
use crate::error::OpError;
use crate::mover::ReplicaLoc;
use crate::path::LogicalPath;

pub(crate) struct ReadReq {
    pub path: LogicalPath,
    /// Read from this resource (or the leaves below it); `ReadPick::GoodOnUp` only.
    pub resource: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ReadHandle {
    pub replica: ReplicaLoc,
    pub size: u64,
    /// As stored in the catalog.
    pub checksum: Option<String>,
    /// In iRODS `sha2:<base64>` form.
    pub irods_checksum: Option<String>,
}

/// The object at `req.path` (`NotFound` if missing), `ReadObject` on it, and the replica
/// `Profile::read_pick` chooses (`NotFound` if there is none).
pub(crate) async fn open(ctx: &OpCtx<'_>, req: ReadReq) -> Result<ReadHandle, OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    let obj = objects::find_by_path(&mut c, &req.path)
        .await?
        .ok_or_else(|| OpError::NotFound(format!("data object {}", req.path)))?;
    require_permission(ctx, &mut c, TargetKind::Object, obj.id, PermissionLevel::ReadObject).await?;
    let row = match ctx.profile.read_pick {
        ReadPick::FirstPreferGood => replicas::first_for_read(&mut c, obj.id).await?,
        ReadPick::GoodOnUp => {
            let (random, among) = match req.resource.as_deref() {
                Some(name) => {
                    let (kind, leaves) = crate::resc::resolve_descendant_leaves(ctx.state, name).await?;
                    (kind == "random", Some(leaves))
                }
                None => (false, None),
            };
            let mut rows = replicas::good_on_up(&mut c, obj.id, among.as_deref()).await?;
            let row = if random && !rows.is_empty() {
                use rand::Rng;
                let i = rand::thread_rng().gen_range(0..rows.len());
                Some(rows.swap_remove(i))
            } else {
                rows.into_iter().next()
            };
            if let Some(r) = &row {
                // The access time is informational: a failure must not block the read.
                crate::best_effort::log_and_continue(
                    replicas::touch_access(&mut c, r.replica_id).await,
                    "replica access time update",
                );
            }
            row
        }
    };
    let r = row.ok_or_else(|| OpError::NotFound(format!("good replica of {}", req.path)))?;
    Ok(ReadHandle {
        replica: ReplicaLoc { replica_id: r.replica_id, physical_path: r.physical_path, mover_url: r.mover_url },
        size: r.size_bytes.max(0) as u64,
        checksum: r.checksum,
        irods_checksum: r.irods_checksum,
    })
}
