//! `/v1/resources`: create and list resources.

use anyhow::Result;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use rods_core::{CreateResourceRequest, ResourceInfo};
use sqlx::Row;

use crate::resc;

use crate::{authenticate, ApiError, AppState};

pub(crate) async fn create_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceRequest>,
) -> Result<Json<ResourceInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let created = resc::create_resource_inner(
        &state,
        &req.name,
        &req.kind,
        &req.mover_url,
        &req.vault_path,
    )
    .await?;
    Ok(Json(created))
}

pub(crate) async fn list_resources(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let rows = sqlx::query(
        "SELECT r.resource_id, r.name, r.kind, r.mover_url, r.vault_path, r.status, \
                r.parent_id, p.name AS parent_name \
         FROM resources r \
         LEFT JOIN resources p ON r.parent_id = p.resource_id \
         ORDER BY r.name",
    )
    .fetch_all(&state.pool)
    .await?;

    let list = rows
        .into_iter()
        .map(|r| ResourceInfo {
            resource_id: r.get("resource_id"),
            name: r.get("name"),
            kind: r.get("kind"),
            mover_url: r.get("mover_url"),
            vault_path: r.get("vault_path"),
            status: r.get("status"),
            parent_id: r.get("parent_id"),
            parent_name: r.get("parent_name"),
        })
        .collect();
    Ok(Json(list))
}
