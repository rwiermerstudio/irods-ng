//! `/v1/resources`: list resources and administer the hierarchy (admin only).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{
    CreateResourceRequest, ModifyResourceRequest, RebalanceResponse, ResourceChildRequest,
    ResourceInfo, SessionClaims,
};

use crate::ctx::OpCtx;
use crate::ops::resource;
use crate::{authenticate, ApiError, AppState};

fn admin(headers: &HeaderMap, state: &AppState) -> Result<SessionClaims, ApiError> {
    let claims = authenticate(headers, state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    Ok(claims)
}

pub(crate) async fn create_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceRequest>,
) -> Result<Json<ResourceInfo>, ApiError> {
    let claims = admin(&headers, &state)?;
    let req = resource::CreateReq {
        name: &req.name,
        kind: &req.kind,
        mover_url: &req.mover_url,
        vault_path: &req.vault_path,
    };
    Ok(Json(
        resource::create(&OpCtx::from_http(&state, &claims), req).await?,
    ))
}

pub(crate) async fn list_resources(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceInfo>>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    Ok(Json(
        resource::list(&OpCtx::from_http(&state, &claims)).await?,
    ))
}

/// `POST /v1/resources/{name}/rebalance`: rebalance replicas under a resource hierarchy.
pub(crate) async fn rebalance_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<RebalanceResponse>, ApiError> {
    let claims = admin(&headers, &state)?;
    Ok(Json(
        resource::rebalance(&OpCtx::from_http(&state, &claims), &name, &claims.username).await?,
    ))
}

/// `PATCH /v1/resources/{name}`: modify a resource property.
pub(crate) async fn modify_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<ModifyResourceRequest>,
) -> Result<Json<ResourceInfo>, ApiError> {
    let claims = admin(&headers, &state)?;
    Ok(Json(
        resource::modify(
            &OpCtx::from_http(&state, &claims),
            &name,
            &req.field,
            &req.value,
        )
        .await?,
    ))
}

/// `DELETE /v1/resources/{name}`: remove an empty, childless resource.
pub(crate) async fn delete_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let claims = admin(&headers, &state)?;
    resource::delete(&OpCtx::from_http(&state, &claims), &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/resources/children`: attach a child resource to a coordinating parent.
pub(crate) async fn add_child_to_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResourceChildRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = admin(&headers, &state)?;
    resource::add_child(
        &OpCtx::from_http(&state, &claims),
        &req.parent_name,
        &req.child_name,
    )
    .await?;
    Ok(StatusCode::OK)
}

/// `DELETE /v1/resources/children`: detach a child resource from its parent.
pub(crate) async fn remove_child_from_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResourceChildRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = admin(&headers, &state)?;
    resource::remove_child(
        &OpCtx::from_http(&state, &claims),
        &req.parent_name,
        &req.child_name,
    )
    .await?;
    Ok(StatusCode::OK)
}
