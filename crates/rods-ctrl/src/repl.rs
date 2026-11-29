use axum::extract::State;
use rods_core::{ReplicaStatus, TargetKind};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{PermissionLevel, ReplicateRequest, ReplicateResponse, TrimRequest, TrimResponse};
use sqlx::Row;
use uuid::Uuid;

use crate::mover::{self, ReplicaLoc, Written};
use crate::resc::RescNode;
use crate::{acl, authenticate, resc, split_logical_path, ApiError, AppState};

/// Remove a replica's file on its mover (`itrim`); a failure fails the trim.
async fn delete_mover_replica(state: &AppState, loc: &ReplicaLoc) -> Result<(), ApiError> {
    state
        .mover
        .delete(loc)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))
}

/// Core verified server-side replication helper shared by `irepl` and `replication` tree fan-out.
pub(crate) async fn replicate_object_to_leaf(
    state: &AppState,
    object_id: Uuid,
    target_leaf: &RescNode,
    actor: &str,
    conflict_if_exists: bool,
) -> Result<Option<ReplicateResponse>, ApiError> {
    // Check whether target_leaf already holds a good replica of this object
    let already_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas \
         WHERE object_id = $1 AND resource_id = $2 AND status = 'good')",
    )
    .bind(object_id)
    .bind(target_leaf.resource_id)
    .fetch_one(&state.pool)
    .await?;

    if already_exists {
        if conflict_if_exists {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!(
                    "a good replica already exists on resource '{}'",
                    target_leaf.name
                ),
            ));
        }
        return Ok(None);
    }

    // Select a good source replica on an 'up' leaf resource
    let src_row = sqlx::query(
        "SELECT r.replica_id, r.physical_path, r.size_bytes, r.checksum, res.mover_url \
         FROM replicas r \
         JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' AND res.status = 'up' \
         ORDER BY r.replica_num ASC LIMIT 1",
    )
    .bind(object_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "no good source replica available for replication".into(),
        )
    })?;

    let src_replica_id: Uuid = src_row.get("replica_id");
    let physical_path: String = src_row.get("physical_path");
    let src_size_bytes: i64 = src_row.get("size_bytes");
    let src_checksum: Option<String> = src_row.get("checksum");
    let src_mover_url: String = src_row.get("mover_url");

    // Replicas keep their physical path on every resource, so a target served by the same
    // mover as an existing replica would write onto that replica's file.
    let shares_file: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         WHERE r.object_id = $1 AND r.physical_path = $2 AND rtrim(res.mover_url, '/') = rtrim($3, '/'))",
    )
    .bind(object_id)
    .bind(&physical_path)
    .bind(&target_leaf.mover_url)
    .fetch_one(&state.pool)
    .await?;
    if shares_file {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "resource '{}' uses the same mover as an existing replica, so the copy would overwrite it",
                target_leaf.name
            ),
        ));
    }

    // Allocate next replica_num and insert intermediate row
    let next_num: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(replica_num), -1) + 1 FROM replicas WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_one(&state.pool)
    .await?;

    let dst_replica_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
    )
    .bind(dst_replica_id)
    .bind(object_id)
    .bind(target_leaf.resource_id)
    .bind(next_num)
    .bind(&physical_path)
    .bind(ReplicaStatus::Intermediate)
    .execute(&state.pool)
    .await?;

    let src_loc = ReplicaLoc { replica_id: src_replica_id, physical_path: physical_path.clone(), mover_url: src_mover_url };
    let dst_loc = ReplicaLoc {
        replica_id: dst_replica_id,
        physical_path: physical_path.clone(),
        mover_url: target_leaf.mover_url.clone(),
    };
    let transfer_result =
        copy_and_verify(state, &src_loc, &dst_loc, src_size_bytes as u64, src_checksum.as_deref()).await;

    let written = match transfer_result {
        Ok(w) => w,
        Err(e) => {
            // Clean up partial target mover file and intermediate replica row on any failure
            mover::delete_quietly(&*state.mover, &dst_loc).await;
            crate::best_effort::log_and_continue(
                sqlx::query("DELETE FROM replicas WHERE replica_id = $1 AND status = $2")
                    .bind(dst_replica_id)
                    .bind(ReplicaStatus::Intermediate)
                    .execute(&state.pool)
                    .await,
                "replication cleanup: drop intermediate replica",
            );
            return Err(e);
        }
    };

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = $4, modified_at = NOW() \
         WHERE replica_id = $3 AND status = $5",
    )
    .bind(written.bytes as i64)
    .bind(&written.sha256_hex)
    .bind(dst_replica_id)
    .bind(ReplicaStatus::Good)
    .bind(ReplicaStatus::Intermediate)
    .execute(&mut *tx)
    .await?;

    let event_payload = serde_json::json!({
        "object_id": object_id,
        "replica_id": dst_replica_id,
        "replica_num": next_num,
        "resource_name": target_leaf.name,
        "bytes_written": written.bytes,
        "sha256": written.sha256_hex,
        "actor": actor,
    });
    sqlx::query("INSERT INTO outbox_events (topic, payload) VALUES ('object.replicate', $1)")
        .bind(event_payload)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(Some(ReplicateResponse {
        replica_id: dst_replica_id,
        replica_num: next_num,
        resource_name: target_leaf.name.clone(),
        size_bytes: written.bytes as i64,
        sha256: written.sha256_hex,
    }))
}

/// Copy `src` to `dst` through the mover client and check the result against the
/// catalog: the size, and the checksum when the source has one.
async fn copy_and_verify(
    state: &AppState,
    src: &ReplicaLoc,
    dst: &ReplicaLoc,
    size_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<Written, ApiError> {
    let written = state
        .mover
        .copy(src, dst)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("replication failed: {e:#}")))?;
    if written.bytes != size_bytes {
        return Err(ApiError(
            StatusCode::BAD_GATEWAY,
            format!("replicated byte count mismatch: expected {size_bytes}, got {}", written.bytes),
        ));
    }
    if let Some(expected) = expected_sha256 {
        if !same_sha256(&written.sha256_hex, expected) {
            return Err(ApiError(
                StatusCode::BAD_GATEWAY,
                format!("replicated SHA-256 mismatch: expected {expected}, got {}", written.sha256_hex),
            ));
        }
    }
    Ok(written)
}

async fn resolve_object_id(pool: &sqlx::PgPool, logical_path: &str) -> Result<Uuid, ApiError> {
    let (coll_path, obj_name) = split_logical_path(logical_path)?;
    crate::catalog::objects::find_id_raw(&mut *pool.acquire().await?, &coll_path, &obj_name)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {logical_path}"),
        )
    })
}

/// `POST /v1/objects/replicate` (`irepl`) — replicate a data object to another storage leaf.
pub(crate) async fn replicate_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ReplicateRequest>,
) -> Result<Json<ReplicateResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    replicate_inner(&state, &claims, &req).await.map(Json)
}

/// `irepl` for the HTTP API and the wire protocol (`DATA_OBJ_REPL_AN`).
pub(crate) async fn replicate_inner(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    req: &ReplicateRequest,
) -> Result<ReplicateResponse, ApiError> {
    let object_id = resolve_object_id(&state.pool, &req.logical_path).await?;
    acl::require_permission(
        &state.pool,
        claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ModifyObject,
    )
    .await?;

    let existing_rescs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT resource_id FROM replicas WHERE object_id = $1 AND status = 'good'",
    )
    .bind(object_id)
    .fetch_all(&state.pool)
    .await?;

    let nodes = state.resc_cache.get_or_load(&state.pool).await?;

    let target_leaf = if let Some(ref target_name) = req.target_resource {
        let root = nodes
            .values()
            .find(|n| n.name == *target_name)
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("resource not found: {target_name}"),
                )
            })?;

        if resc::is_coordinating_kind(&root.kind) {
            let mut visited = std::collections::HashSet::new();
            let mut leaves = Vec::new();
            resc::collect_descendant_leaves(&nodes, root.resource_id, &mut visited, &mut leaves);
            if leaves.is_empty() {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    format!("no active leaf storage resource under '{target_name}'"),
                ));
            }
            let available: Vec<RescNode> = leaves
                .into_iter()
                .filter(|l| !existing_rescs.contains(&l.resource_id))
                .collect();
            if available.is_empty() {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    format!(
                        "a good replica already exists on all active leaf resources under '{target_name}'"
                    ),
                ));
            }
            if root.kind == "random" {
                use rand::seq::SliceRandom;
                let mut rng = rand::thread_rng();
                available.choose(&mut rng).cloned().unwrap()
            } else {
                available.into_iter().next().unwrap()
            }
        } else {
            let mut visited = std::collections::HashSet::new();
            resc::resolve_upload_leaf_in_tree(&nodes, root.resource_id, &mut visited).ok_or_else(
                || {
                    ApiError(
                        StatusCode::BAD_REQUEST,
                        format!("no active leaf storage resource under '{target_name}'"),
                    )
                },
            )?
        }
    } else {
        // Pick an 'up' leaf resource not already holding a good replica of this object
        let mut candidates: Vec<RescNode> = nodes
            .into_values()
            .filter(|n| {
                resc::is_leaf_kind(&n.kind)
                    && n.status == "up"
                    && !existing_rescs.contains(&n.resource_id)
            })
            .collect();
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        candidates.into_iter().next().ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "no other active leaf resource available for replication".into(),
            )
        })?
    };

    replicate_object_to_leaf(state, object_id, &target_leaf, &claims.username, true)
        .await?
        .ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "replica already exists on target resource".into(),
            )
        })
}

/// `POST /v1/objects/trim` (`itrim`) — safely trim redundant replicas while preserving `min_copies`.
pub(crate) async fn trim_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TrimRequest>,
) -> Result<Json<TrimResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    trim_inner(&state, &claims, &req, None).await.map(Json)
}

/// `itrim` for the HTTP API and the wire protocol (`DATA_OBJ_TRIM_AN`). `replica_num`
/// (`itrim -n`) limits the trim to that replica.
pub(crate) async fn trim_inner(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    req: &TrimRequest,
    replica_num: Option<i32>,
) -> Result<TrimResponse, ApiError> {
    let object_id = resolve_object_id(&state.pool, &req.logical_path).await?;
    acl::require_permission(
        &state.pool,
        claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::DeleteObject,
    )
    .await?;

    let min_copies = req.min_copies.unwrap_or(2).max(1);

    let filter_leaves: Option<Vec<Uuid>> = if let Some(ref rname) = req.resource_name {
        let (_kind, leaves) = resc::resolve_descendant_leaves(state, rname).await?;
        Some(leaves)
    } else {
        None
    };

    // Serialize concurrent trims on the same object via a row-level lock
    let mut tx = state.pool.begin().await?;
    let locked: Option<Uuid> =
        sqlx::query_scalar("SELECT object_id FROM data_objects WHERE object_id = $1 FOR UPDATE")
            .bind(object_id)
            .fetch_optional(&mut *tx)
            .await?;
    if locked.is_none() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", req.logical_path),
        ));
    }

    let rows = sqlx::query(
        "SELECT r.replica_id, r.replica_num, r.resource_id, r.physical_path, res.mover_url, res.name AS resource_name \
         FROM replicas r \
         JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' \
         ORDER BY r.replica_num DESC",
    )
    .bind(object_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut remaining_good = rows.len();
    let mut trimmed_replicas = Vec::new();
    for row in rows {
        if remaining_good <= min_copies {
            break;
        }
        let resource_id: Uuid = row.get("resource_id");
        if let Some(ref allowed) = filter_leaves {
            if !allowed.contains(&resource_id) {
                continue;
            }
        }

        let replica_id: Uuid = row.get("replica_id");
        let this_num: i32 = row.get("replica_num");
        if replica_num.is_some_and(|n| n != this_num) {
            continue;
        }
        let replica_num = this_num;
        let physical_path: String = row.get("physical_path");
        let mover_url: String = row.get("mover_url");
        let resource_name: String = row.get("resource_name");

        delete_mover_replica(state, &ReplicaLoc { replica_id, physical_path, mover_url }).await?;

        sqlx::query("DELETE FROM replicas WHERE replica_id = $1")
            .bind(replica_id)
            .execute(&mut *tx)
            .await?;

        let event_payload = serde_json::json!({
            "object_id": object_id,
            "replica_id": replica_id,
            "replica_num": replica_num,
            "resource_name": resource_name,
            "actor": claims.username,
        });
        sqlx::query("INSERT INTO outbox_events (topic, payload) VALUES ('object.trim', $1)")
            .bind(event_payload)
            .execute(&mut *tx)
            .await?;

        trimmed_replicas.push(replica_num);
        remaining_good -= 1;
    }

    tx.commit().await?;

    Ok(TrimResponse {
        trimmed_replicas,
        remaining_good_replicas: remaining_good,
    })
}

/// Replica checksums are stored as hex (HTTP API) or as iRODS `sha2:<base64>` (wire
/// protocol); compare them as digests.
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
        assert!(super::same_sha256(hex, "sha2:THmbkrcw7T9FJziz3j1RIOPrJhdOzVztaGgBoY7XKNc="));
        assert!(super::same_sha256(hex, &hex.to_uppercase()));
        assert!(!super::same_sha256(hex, "sha2:AAAA"));
    }
}
