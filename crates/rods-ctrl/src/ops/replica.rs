//! Replicate and trim: `irepl` / `itrim` (`DATA_OBJ_REPL_AN`, `DATA_OBJ_TRIM_AN`) and
//! `POST /v1/objects/replicate|trim`, plus the copy to one leaf that replication fan-out
//! and rebalancing share.

use std::collections::HashSet;

use rand::seq::SliceRandom;
use rods_core::{
    PermissionLevel, ReplicaStatus, ReplicateRequest, ReplicateResponse, TargetKind, TrimRequest,
    TrimResponse,
};
use uuid::Uuid;

use crate::catalog::{self, objects, replicas};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::mover::{self, ReplicaLoc, Written};
use crate::resc::{self, RescNode};
use crate::AppState;

async fn object_id(ctx: &OpCtx<'_>, logical_path: &str) -> Result<Uuid, OpError> {
    let (coll, name) = crate::split_logical_path(logical_path)?;
    objects::find_id_raw(&mut *ctx.state.pool.acquire().await?, &coll, &name)
        .await?
        .ok_or_else(|| OpError::NotFound(format!("data object {logical_path}")))
}

/// Replicate to `target_resource` (a leaf, or a leaf under a coordinating resource), or to
/// the first `up` leaf by name that has no good replica yet. Needs `modify_object`.
pub(crate) async fn replicate(
    ctx: &OpCtx<'_>,
    req: &ReplicateRequest,
) -> Result<ReplicateResponse, OpError> {
    let state = ctx.state;
    let oid = object_id(ctx, &req.logical_path).await?;
    let mut c = state.pool.acquire().await?;
    super::require_permission(
        ctx,
        &mut c,
        TargetKind::Object,
        oid,
        PermissionLevel::ModifyObject,
    )
    .await?;
    let existing = replicas::good_resource_ids(&mut c, oid).await?;
    drop(c);
    let nodes = state.resc_cache.get_or_load(&state.pool).await?;

    let target = if let Some(ref name) = req.target_resource {
        let root = nodes
            .values()
            .find(|n| n.name == *name)
            .ok_or_else(|| OpError::NotFound(format!("resource {name}")))?;
        if resc::is_coordinating_kind(&root.kind) {
            let mut leaves = Vec::new();
            resc::collect_descendant_leaves(
                &nodes,
                root.resource_id,
                &mut HashSet::new(),
                &mut leaves,
            );
            if leaves.is_empty() {
                return Err(OpError::Invalid(format!(
                    "no active leaf storage resource under '{name}'"
                )));
            }
            let available: Vec<RescNode> = leaves
                .into_iter()
                .filter(|l| !existing.contains(&l.resource_id))
                .collect();
            if available.is_empty() {
                return Err(OpError::Conflict(format!(
                    "a good replica already exists on all active leaf resources under '{name}'"
                )));
            }
            if root.kind == "random" {
                available
                    .choose(&mut rand::thread_rng())
                    .cloned()
                    .expect("not empty")
            } else {
                available.into_iter().next().expect("not empty")
            }
        } else {
            resc::resolve_upload_leaf_in_tree(&nodes, root.resource_id, &mut HashSet::new())
                .ok_or_else(|| {
                    OpError::Invalid(format!("no active leaf storage resource under '{name}'"))
                })?
        }
    } else {
        let mut candidates: Vec<RescNode> = nodes
            .into_values()
            .filter(|n| {
                resc::is_leaf_kind(&n.kind)
                    && n.status == "up"
                    && !existing.contains(&n.resource_id)
            })
            .collect();
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        candidates.into_iter().next().ok_or_else(|| {
            OpError::Conflict("no other active leaf resource available for replication".into())
        })?
    };

    replicate_to_leaf(state, oid, &target, &ctx.claims.username, true)
        .await?
        .ok_or_else(|| OpError::Conflict("replica already exists on target resource".into()))
}

/// Copy the object's first good replica (on an `up` resource) to `leaf` through the mover,
/// check size and checksum, and record the replica as good: a stale one already on `leaf`
/// is updated in place, otherwise a new one is added. `None` if `leaf` already
/// holds a good replica, or `Conflict` with `conflict_if_exists`.
pub(crate) async fn replicate_to_leaf(
    state: &AppState,
    object_id: Uuid,
    leaf: &RescNode,
    actor: &str,
    conflict_if_exists: bool,
) -> Result<Option<ReplicateResponse>, OpError> {
    let mut c = state.pool.acquire().await?;
    if replicas::has_good_on(&mut c, object_id, leaf.resource_id).await? {
        if conflict_if_exists {
            return Err(OpError::Conflict(format!(
                "a good replica already exists on resource '{}'",
                leaf.name
            )));
        }
        return Ok(None);
    }
    let src = replicas::replication_source(&mut c, object_id)
        .await?
        .ok_or_else(|| {
            OpError::NotFound("no good source replica available for replication".into())
        })?;
    // A stale replica on the leaf (an overwrite left it behind) is brought up to date in
    // its own file, as iRODS does; otherwise a new replica is added.
    let (dst_id, num, dst_path, updating) = match replicas::claim_stale_on(
        &mut c,
        object_id,
        leaf.resource_id,
    )
    .await?
    {
        Some((id, num, path)) => (id, num, path, true),
        None => {
            if replicas::shares_file(&mut c, object_id, &src.physical_path, &leaf.mover_url).await?
            {
                return Err(OpError::Invalid(format!(
                    "resource '{}' uses the same mover as an existing replica, so the copy would overwrite it",
                    leaf.name
                )));
            }
            let num = replicas::next_num(&mut c, object_id).await?;
            let id = Uuid::new_v4();
            replicas::insert(
                &mut c,
                id,
                object_id,
                leaf.resource_id,
                num,
                &src.physical_path,
                ReplicaStatus::Intermediate,
            )
            .await?;
            (id, num, src.physical_path.clone(), false)
        }
    };
    drop(c);

    let src_loc = ReplicaLoc {
        replica_id: src.replica_id,
        physical_path: src.physical_path.clone(),
        mover_url: src.mover_url,
    };
    let dst_loc = ReplicaLoc {
        replica_id: dst_id,
        physical_path: dst_path,
        mover_url: leaf.mover_url.clone(),
    };
    let written = match copy_and_verify(
        state,
        &src_loc,
        &dst_loc,
        src.size_bytes as u64,
        src.checksum.as_deref(),
    )
    .await
    {
        Ok(w) => w,
        Err(e) if updating => {
            // The replica stays, stale as before.
            let cleanup = async {
                replicas::set_status(
                    &mut *state.pool.acquire().await?,
                    dst_id,
                    ReplicaStatus::Stale,
                )
                .await
            };
            crate::best_effort::log_and_continue(
                cleanup.await,
                "replication cleanup: mark the replica stale again",
            );
            return Err(e);
        }
        Err(e) => {
            // Drop the partial file and the intermediate row.
            mover::delete_quietly(&*state.mover, &dst_loc).await;
            let cleanup = async {
                replicas::delete_intermediate(&mut *state.pool.acquire().await?, dst_id).await
            };
            crate::best_effort::log_and_continue(
                cleanup.await,
                "replication cleanup: drop intermediate replica",
            );
            return Err(e);
        }
    };

    let mut tx = state.pool.begin().await?;
    replicas::commit_intermediate(&mut tx, dst_id, written.bytes as i64, &written.sha256_hex)
        .await?;
    let event = serde_json::json!({
        "object_id": object_id,
        "replica_id": dst_id,
        "replica_num": num,
        "resource_name": leaf.name,
        "bytes_written": written.bytes,
        "sha256": written.sha256_hex,
        "actor": actor,
    });
    catalog::outbox(&mut tx, "object.replicate", event).await?;
    tx.commit().await?;

    Ok(Some(ReplicateResponse {
        replica_id: dst_id,
        replica_num: num,
        resource_name: leaf.name.clone(),
        size_bytes: written.bytes as i64,
        sha256: written.sha256_hex,
    }))
}

/// Copy `src` to `dst` through the mover client and check the result against the catalog:
/// the size, and the checksum when the source has one.
async fn copy_and_verify(
    state: &AppState,
    src: &ReplicaLoc,
    dst: &ReplicaLoc,
    size_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<Written, OpError> {
    let written = state
        .mover
        .copy(src, dst)
        .await
        .map_err(|e| OpError::Mover(e.context("replication failed")))?;
    if written.bytes != size_bytes {
        return Err(OpError::Mover(anyhow::anyhow!(
            "replicated byte count mismatch: expected {size_bytes}, got {}",
            written.bytes
        )));
    }
    if let Some(expected) = expected_sha256 {
        if !same_sha256(&written.sha256_hex, expected) {
            return Err(OpError::Mover(anyhow::anyhow!(
                "replicated SHA-256 mismatch: expected {expected}, got {}",
                written.sha256_hex
            )));
        }
    }
    Ok(written)
}

/// Trim good replicas, highest number first, down to `min_copies` (default 2, at least 1),
/// only on leaves under `resource_name` if given, and only replica `replica_num` (`itrim
/// -n`) if given. Needs `delete_object`. Concurrent trims of one object are serialised on
/// its row; a replica whose file cannot be deleted fails the trim and stays.
pub(crate) async fn trim(
    ctx: &OpCtx<'_>,
    req: &TrimRequest,
    replica_num: Option<i32>,
) -> Result<TrimResponse, OpError> {
    let state = ctx.state;
    let oid = object_id(ctx, &req.logical_path).await?;
    super::require_permission(
        ctx,
        &mut *state.pool.acquire().await?,
        TargetKind::Object,
        oid,
        PermissionLevel::DeleteObject,
    )
    .await?;
    let min_copies = req.min_copies.unwrap_or(2).max(1);
    let only_leaves = match req.resource_name {
        Some(ref name) => Some(resc::resolve_descendant_leaves(state, name).await?.1),
        None => None,
    };

    let mut tx = state.pool.begin().await?;
    if !objects::lock(&mut tx, oid).await? {
        return Err(OpError::NotFound(format!(
            "data object {}",
            req.logical_path
        )));
    }
    let candidates = replicas::trim_candidates(&mut tx, oid).await?;
    let mut remaining = candidates.len();
    let mut trimmed = Vec::new();
    for r in candidates {
        if remaining <= min_copies {
            break;
        }
        if only_leaves
            .as_ref()
            .is_some_and(|l| !l.contains(&r.resource_id))
        {
            continue;
        }
        if replica_num.is_some_and(|n| n != r.replica_num) {
            continue;
        }
        let loc = ReplicaLoc {
            replica_id: r.replica_id,
            physical_path: r.physical_path,
            mover_url: r.mover_url,
        };
        state.mover.delete(&loc).await.map_err(OpError::Mover)?;
        replicas::delete(&mut tx, r.replica_id).await?;
        let event = serde_json::json!({
            "object_id": oid,
            "replica_id": r.replica_id,
            "replica_num": r.replica_num,
            "resource_name": r.resource_name,
            "actor": ctx.claims.username,
        });
        catalog::outbox(&mut tx, "object.trim", event).await?;
        trimmed.push(r.replica_num);
        remaining -= 1;
    }
    tx.commit().await?;
    Ok(TrimResponse {
        trimmed_replicas: trimmed,
        remaining_good_replicas: remaining,
    })
}

/// Replica checksums are stored as iRODS `sha2:<base64>`, older HTTP API ones as hex;
/// compare them as digests.
fn same_sha256(a: &str, b: &str) -> bool {
    fn digest(s: &str) -> Option<Vec<u8>> {
        use base64::Engine;
        match s.trim().strip_prefix("sha2:") {
            Some(b64) => base64::engine::general_purpose::STANDARD.decode(b64).ok(),
            None => hex::decode(s.trim().to_ascii_lowercase()).ok(),
        }
    }
    matches!((digest(a), digest(b)), (Some(x), Some(y)) if x == y)
}

#[cfg(test)]
mod sha_tests {
    #[test]
    fn hex_and_irods_sha2_compare_equal() {
        let hex = "4c799b92b730ed3f452738b3de3d5120e3eb26174ecd5ced686801a18ed728d7";
        assert!(super::same_sha256(
            hex,
            "sha2:THmbkrcw7T9FJziz3j1RIOPrJhdOzVztaGgBoY7XKNc="
        ));
        assert!(super::same_sha256(hex, &hex.to_uppercase()));
        assert!(!super::same_sha256(hex, "sha2:AAAA"));
    }
}
