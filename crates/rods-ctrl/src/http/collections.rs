//! `/v1/collections`: create and list collections.

use anyhow::Result;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use rods_core::TargetKind;
use rods_core::{CreateCollectionRequest, DataObjectInfo, ListCollectionResponse, PermissionLevel, ReplicaInfo};
use sqlx::Row;
use uuid::Uuid;

use crate::{acl, ctx, ops, path};

use crate::{authenticate, normalize_path, ApiError, AppState, PathQuery};

pub(crate) async fn create_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCollectionRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target = normalize_path(&req.path)?;
    let segments: Vec<&str> = target.trim_start_matches('/').split('/').collect();
    if segments.len() < 2 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "cannot create zone root".into(),
        ));
    }

    let ctx = ctx::OpCtx::from_http(&state, &claims);
    let path = path::LogicalPath::parse(&target)?;
    ops::collection::create(&ctx, ops::collection::CreateReq { path, parents: req.parents }).await?;
    Ok(StatusCode::CREATED)
}

pub(crate) async fn list_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListCollectionResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let path = normalize_path(&q.path)?;

    let coll_id: Uuid = crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, &path)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("collection not found: {path}")))?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Collection,
        coll_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    let min_read_meta = PermissionLevel::ReadMetadata.as_i16();
    let subcollections: Vec<String> = if claims.is_admin {
        sqlx::query_scalar("SELECT path FROM collections WHERE parent_id = $1 ORDER BY path")
            .bind(coll_id)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT c.path FROM collections c \
             WHERE c.parent_id = $1 \
               AND (c.owner_id = $2 \
                    OR EXISTS (SELECT 1 FROM acls a \
                               WHERE a.target_kind = 'collection' \
                                 AND a.target_id = c.collection_id \
                                 AND a.permission_level >= $3 \
                                 AND (a.principal_id = $2 \
                                      OR a.principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $2)))) \
             ORDER BY c.path",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .bind(min_read_meta)
        .fetch_all(&state.pool)
        .await?
    };

    let obj_rows = if claims.is_admin {
        sqlx::query(
            "SELECT o.object_id, o.name, p.name AS owner \
             FROM data_objects o JOIN principals p ON o.owner_id = p.principal_id \
             WHERE o.collection_id = $1 ORDER BY o.name",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT o.object_id, o.name, p.name AS owner \
             FROM data_objects o JOIN principals p ON o.owner_id = p.principal_id \
             WHERE o.collection_id = $1 \
               AND (o.owner_id = $2 \
                    OR EXISTS (SELECT 1 FROM acls a \
                               WHERE a.target_kind = 'object' \
                                 AND a.target_id = o.object_id \
                                 AND a.permission_level >= $3 \
                                 AND (a.principal_id = $2 \
                                      OR a.principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $2)))) \
             ORDER BY o.name",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .bind(min_read_meta)
        .fetch_all(&state.pool)
        .await?
    };

    let mut objects = Vec::with_capacity(obj_rows.len());
    for row in obj_rows {
        let object_id: Uuid = row.get("object_id");
        let rep_rows = sqlx::query(
            "SELECT r.replica_id, r.replica_num, res.name AS resource_name, \
                    r.physical_path, r.size_bytes, r.checksum, r.status, r.modified_at \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 ORDER BY r.replica_num",
        )
        .bind(object_id)
        .fetch_all(&state.pool)
        .await?;

        let replicas = rep_rows
            .into_iter()
            .map(|rr| ReplicaInfo {
                replica_id: rr.get("replica_id"),
                replica_num: rr.get("replica_num"),
                resource_name: rr.get("resource_name"),
                physical_path: rr.get("physical_path"),
                size_bytes: rr.get("size_bytes"),
                checksum: rr.get("checksum"),
                status: rr.get("status"),
                modified_at: rr.get("modified_at"),
            })
            .collect();

        objects.push(DataObjectInfo {
            object_id,
            name: row.get("name"),
            owner: row.get("owner"),
            replicas,
        });
    }

    Ok(Json(ListCollectionResponse {
        path,
        subcollections,
        objects,
    }))
}
