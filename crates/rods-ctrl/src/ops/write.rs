//! The write lifecycle. Only `abandon` so far; `begin` and `commit` follow with PR 5.

use rods_core::ReplicaStatus;
use uuid::Uuid;

use crate::catalog;
use crate::mover::{self, ReplicaLoc};
use crate::AppState;

/// Undo the catalog side of a failed write. A destination created for this write is removed
/// (catalog rows and any partial file); an existing replica whose old contents were already
/// truncated is marked stale so nobody reads it as good data. Best effort: failures are
/// logged, because the caller is already reporting the write's own error.
pub(crate) async fn abandon(state: &AppState, object_id: Uuid, loc: &ReplicaLoc, created: bool) {
    let mut c = match state.pool.acquire().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(object = %object_id, error = %e, "could not clean up after a failed write");
            return;
        }
    };
    if created {
        if let Err(e) = catalog::objects::delete(&mut c, object_id).await {
            tracing::warn!(object = %object_id, error = %e, "could not remove the catalog entry of a failed write");
        }
        mover::delete_quietly(&*state.mover, loc).await;
    } else if let Err(e) = catalog::replicas::set_status(&mut c, loc.replica_id, ReplicaStatus::Stale).await {
        tracing::warn!(replica = %loc.replica_id, error = %e, "could not mark the replica of a failed write stale");
    }
}
