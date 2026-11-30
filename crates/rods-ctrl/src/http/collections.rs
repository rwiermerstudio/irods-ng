//! `/v1/collections`: create and list collections.

use anyhow::Result;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::TargetKind;
use rods_core::{
    CreateCollectionRequest, DataObjectInfo, ListCollectionResponse, PermissionLevel, ReplicaInfo,
};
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
    ops::collection::create(
        &ctx,
        ops::collection::CreateReq {
            path,
            parents: req.parents,
        },
    )
    .await?;
    Ok(StatusCode::CREATED)
}

pub(crate) async fn list_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListCollectionResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let path = normalize_path(&q.path)?;

    let coll_id: Uuid =
        crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, &path)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("collection not found: {path}"),
                )
            })?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Collection,
        coll_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    use crate::catalog::listing;
    let viewer = (!claims.is_admin).then(|| listing::Viewer {
        principal: claims.principal_id,
        min: PermissionLevel::ReadMetadata.as_i16(),
    });
    let mut c = state.pool.acquire().await?;
    let subcollections = listing::subcollections(&mut c, coll_id, viewer.as_ref()).await?;
    let entries = listing::objects(&mut c, coll_id, viewer.as_ref()).await?;
    let ids: Vec<Uuid> = entries.iter().map(|o| o.object_id).collect();
    let mut by_object: std::collections::HashMap<Uuid, Vec<ReplicaInfo>> =
        std::collections::HashMap::new();
    for r in listing::replicas_of(&mut c, &ids).await? {
        by_object.entry(r.object_id).or_default().push(ReplicaInfo {
            replica_id: r.replica_id,
            replica_num: r.replica_num,
            resource_name: r.resource_name,
            physical_path: r.physical_path,
            size_bytes: r.size_bytes,
            checksum: r.checksum,
            status: r.status,
            modified_at: r.modified_at,
        });
    }
    let objects = entries
        .into_iter()
        .map(|o| DataObjectInfo {
            replicas: by_object.remove(&o.object_id).unwrap_or_default(),
            object_id: o.object_id,
            name: o.name,
            owner: o.owner,
        })
        .collect();

    Ok(Json(ListCollectionResponse {
        path,
        subcollections,
        objects,
    }))
}
