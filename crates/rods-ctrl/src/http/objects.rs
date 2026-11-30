//! `/v1/objects`: delete, register, system metadata, move and restore.

use anyhow::Result;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use rods_core::{ModifySysMetaRequest, MovePathRequest, PermissionLevel, RegisterObjectRequest, SessionClaims, SysMetaInfo};
use rods_core::{ReplicaStatus, TargetKind};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{acl, ctx, mover, ops, path, quota, resc};

use crate::{authenticate, normalize_path, split_logical_path, ApiError, AppState, PathQuery};

#[derive(Deserialize)]
pub(crate) struct DeleteObjectQuery {
    pub path: String,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub unregister: bool,
}

pub(crate) async fn require_object_unlocked(pool: &PgPool, object_id: Uuid) -> Result<(), ApiError> {
    let locked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas WHERE object_id = $1 AND status IN ('intermediate', 'write_locked'))",
    )
    .bind(object_id)
    .fetch_one(pool)
    .await?;
    if locked {
        return Err(ApiError(
            StatusCode::LOCKED,
            "data object is logically locked by an active write".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn delete_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeleteObjectQuery>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, name) = split_logical_path(&q.path)?;
    let path = path::LogicalPath::parse(&coll_path)?.join(&name);
    use ops::unlink::{unlink, UnlinkMode, UnlinkReq};
    let mode = if q.unregister {
        UnlinkMode::Unregister
    } else if q.force {
        UnlinkMode::Purge
    } else {
        UnlinkMode::Trash
    };
    unlink(&ctx::OpCtx::from_http(&state, &claims), UnlinkReq { path, mode }).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/objects/register` (admin-only, `ireg`) — register an existing physical vault file
/// into the catalog without copying bytes (honoring logical locking and parent ACL inheritance).
pub(crate) async fn register_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterObjectRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;
    let coll_id: Uuid =
        crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, &coll_path)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("collection not found: {coll_path}"),
                )
            })?;

    let leaf = resc::resolve_upload_leaf(&state, req.resource_name.as_deref()).await?;

    let existing_obj: Option<Uuid> = crate::catalog::objects::find_id(&mut *state.pool.acquire().await?, coll_id, &obj_name)
    .await?;

    let is_new = existing_obj.is_none();
    if let Some(oid) = existing_obj {
        require_object_unlocked(&state.pool, oid).await?;
    }

    quota::check_logical_quota_for_write(
        &state.pool,
        &coll_path,
        if is_new { 1 } else { 0 },
        req.size_bytes.max(0),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let object_id = match existing_obj {
        Some(id) => id,
        None => {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO data_objects (object_id, collection_id, name, owner_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(coll_id)
            .bind(&obj_name)
            .bind(claims.principal_id)
            .execute(&mut *tx)
            .await?;
            id
        }
    };

    let replica_num: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(replica_num) + 1, 0) FROM replicas WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO replicas \
         (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, checksum, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(object_id)
    .bind(leaf.resource_id)
    .bind(replica_num)
    .bind(req.physical_path.trim())
    .bind(req.size_bytes.max(0))
    .bind(req.checksum.as_deref())
    .bind(ReplicaStatus::Good)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if is_new {
        acl::inherit_parent_acls(&state.pool, coll_id, TargetKind::Object, object_id).await?;
    }
    crate::best_effort::log_and_continue(
        quota::record_logical_quota_delta(
            &state.pool,
            &coll_path,
            if is_new { 1 } else { 0 },
            req.size_bytes.max(0),
        )
        .await,
        "logical quota counter update",
    );

    Ok(StatusCode::CREATED)
}

/// `GET /v1/objects/sysmeta?path=...` (`isysmeta ls`) — inspect system metadata for a data object.
pub(crate) async fn get_sysmeta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<SysMetaInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&q.path)?;
    let row = sqlx::query(
        "SELECT d.object_id, d.data_type_name, d.comment, d.created_at, d.modified_at, \
                COALESCE((SELECT r.expiry_ts FROM replicas r WHERE r.object_id = d.object_id ORDER BY r.replica_num LIMIT 1), '') AS expiry_ts \
         FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(&coll_path)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", q.path),
        )
    })?;

    let object_id: Uuid = row.get("object_id");
    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    Ok(Json(SysMetaInfo {
        logical_path: format!("{coll_path}/{obj_name}"),
        object_id,
        data_type_name: row.get("data_type_name"),
        comment: row.get("comment"),
        expiry_ts: row.get("expiry_ts"),
        created_at: row.get("created_at"),
        modified_at: row.get("modified_at"),
    }))
}

/// `PATCH /v1/objects/sysmeta` (`isysmeta mod`) — modify data_type_name, comment, or expiry_ts.
pub(crate) async fn modify_sysmeta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ModifySysMetaRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;
    let object_id: Uuid = crate::catalog::objects::find_id_raw(&mut *state.pool.acquire().await?, &coll_path, &obj_name)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", req.logical_path),
        )
    })?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ModifyMetadata,
    )
    .await?;

    match req.field.trim().to_ascii_lowercase().as_str() {
        "datatype" | "data_type_name" => {
            sqlx::query(
                "UPDATE data_objects SET data_type_name = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(req.value.trim())
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        "comment" => {
            sqlx::query(
                "UPDATE data_objects SET comment = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(&req.value)
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        "expiry" | "expiry_ts" => {
            sqlx::query(
                "UPDATE replicas SET expiry_ts = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(req.value.trim())
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported sysmeta field '{other}' (expected datatype|comment|expiry)"),
            ));
        }
    }

    Ok(StatusCode::OK)
}

pub(crate) async fn move_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MovePathRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let src = path::LogicalPath::parse(&normalize_path(&req.src)?)?;
    let dst = path::LogicalPath::parse(&normalize_path(&req.dst)?)?;
    ops::rename::rename(&ctx::OpCtx::from_http(&state, &claims), ops::rename::RenameReq { src, dst }).await?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
pub(crate) struct RestoreObjectQuery {
    pub path: String,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub tier: Option<String>,
}

pub(crate) async fn resolve_replica_for_restore(
    state: &AppState,
    claims: &SessionClaims,
    logical_path: &str,
    resource: Option<&str>,
) -> Result<(Uuid, String, String), ApiError> {
    let (coll_path, name) = split_logical_path(logical_path)?;
    let object_id: Uuid = crate::catalog::objects::find_id_raw(&mut *state.pool.acquire().await?, &coll_path, &name)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {logical_path}"),
        )
    })?;

    acl::require_permission(
        &state.pool,
        claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ReadObject,
    )
    .await?;

    let row = if let Some(resc_name) = resource {
        sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND res.name = $2 AND r.status = 'good' \
             ORDER BY r.replica_num ASC LIMIT 1",
        )
        .bind(object_id)
        .bind(resc_name)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND r.status = 'good' \
             ORDER BY (res.kind = 's3') DESC, r.replica_num ASC LIMIT 1",
        )
        .bind(object_id)
        .fetch_optional(&state.pool)
        .await?
    }
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("no good replica found for {logical_path}"),
        )
    })?;

    Ok((
        row.get("replica_id"),
        row.get("physical_path"),
        row.get("mover_url"),
    ))
}

pub(crate) async fn restore_object_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RestoreObjectQuery>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (replica_id, physical_path, mover_url) =
        resolve_replica_for_restore(&state, &claims, &q.path, q.resource.as_deref()).await?;
    let loc = mover::ReplicaLoc { replica_id, physical_path, mover_url };
    let reply = state
        .mover
        .restore(&loc, q.days, q.tier.as_deref())
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("mover restore failed: {e:#}")))?;
    Ok(mover_passthrough(reply, serde_json::json!({ "status": "unknown" })))
}

pub(crate) async fn restore_status_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RestoreObjectQuery>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (replica_id, physical_path, mover_url) =
        resolve_replica_for_restore(&state, &claims, &q.path, q.resource.as_deref()).await?;
    let loc = mover::ReplicaLoc { replica_id, physical_path, mover_url };
    let reply = state
        .mover
        .restore_status(&loc)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("mover restore status failed: {e:#}")))?;
    Ok(mover_passthrough(reply, serde_json::json!({ "error": "invalid mover response" })))
}

/// A mover reply as the HTTP response, with `fallback` for a body that is not JSON.
pub(crate) fn mover_passthrough(reply: mover::MoverReply, fallback: serde_json::Value) -> (StatusCode, Json<serde_json::Value>) {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::BAD_GATEWAY);
    (status, Json(reply.body.unwrap_or(fallback)))
}

/// `POST /v1/objects/replicate` (`irepl`): replicate a data object to another storage leaf.
pub(crate) async fn replicate_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<rods_core::ReplicateRequest>,
) -> Result<Json<rods_core::ReplicateResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    Ok(Json(ops::replica::replicate(&ctx::OpCtx::from_http(&state, &claims), &req).await?))
}

/// `POST /v1/objects/trim` (`itrim`): trim redundant replicas while keeping `min_copies`.
pub(crate) async fn trim_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<rods_core::TrimRequest>,
) -> Result<Json<rods_core::TrimResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    Ok(Json(ops::replica::trim(&ctx::OpCtx::from_http(&state, &claims), &req, None).await?))
}
