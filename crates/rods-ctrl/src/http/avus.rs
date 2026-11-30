//! `/v1/avus`: list, add and remove AVUs.

use anyhow::Result;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{AvuItem, AvuMutationRequest, ListAvusResponse, PermissionLevel, SessionClaims};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{acl, ctx, ops, path};

use crate::{authenticate, normalize_path, split_logical_path, ApiError, AppState};

pub(crate) async fn resolve_avu_target(
    pool: &PgPool,
    target_kind: &str,
    logical_path: &str,
    default_zone: &str,
) -> Result<Uuid, ApiError> {
    match target_kind {
        "collection" => {
            let p = normalize_path(logical_path)?;
            crate::catalog::collections::find_id_raw(&mut *pool.acquire().await?, &p)
                .await?
                .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "collection not found".into()))
        }
        "object" => {
            let (coll, name) = split_logical_path(logical_path)?;
            crate::catalog::objects::find_id_raw(&mut *pool.acquire().await?, &coll, &name)
                .await?
                .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "data object not found".into()))
        }
        "resource" => {
            crate::catalog::resources::find_id(&mut *pool.acquire().await?, logical_path.trim())
                .await?
                .ok_or_else(|| {
                    ApiError(
                        StatusCode::NOT_FOUND,
                        format!("resource not found: {logical_path}"),
                    )
                })
        }
        "principal" => acl::resolve_principal(pool, logical_path, default_zone).await,
        _ => Err(ApiError(
            StatusCode::BAD_REQUEST,
            "target_kind must be object, collection, resource, or principal".into(),
        )),
    }
}

pub(crate) async fn check_avu_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: &str,
    target_id: Uuid,
    required: PermissionLevel,
    is_read: bool,
) -> Result<(), ApiError> {
    match target_kind {
        "object" | "collection" => {
            let kind = target_kind.parse().map_err(|e: rods_core::UnknownValue| {
                ApiError(StatusCode::BAD_REQUEST, e.to_string())
            })?;
            acl::require_permission(pool, claims, kind, target_id, required).await
        }
        "resource" | "principal" => {
            if is_read || claims.is_admin {
                Ok(())
            } else {
                Err(ApiError(
                    StatusCode::FORBIDDEN,
                    format!("admin required to modify AVUs on {target_kind}"),
                ))
            }
        }
        _ => Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("unsupported target_kind: {target_kind}"),
        )),
    }
}

pub(crate) async fn add_avu(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AvuMutationRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let a = req.avu;
    let op = ops::metadata::AvuOp::Add {
        attr: a.attribute,
        value: a.value,
        unit: a.unit,
    };
    http_apply_metadata(&state, &claims, &req.target_kind, &req.logical_path, op).await?;
    Ok(StatusCode::CREATED)
}

/// `POST`/`DELETE /v1/avus`: `target_kind` is `object`, `collection`, `resource` or
/// `principal` (`name` or `name#zone`).
pub(crate) async fn http_apply_metadata(
    state: &AppState,
    claims: &SessionClaims,
    target_kind: &str,
    target: &str,
    op: ops::metadata::AvuOp,
) -> Result<(), ApiError> {
    use ops::metadata::{ApplyReq, AvuTarget};
    let target = match target_kind {
        "collection" => AvuTarget::Collection(path::LogicalPath::parse(target)?),
        "object" => AvuTarget::Object(path::LogicalPath::parse(target)?),
        "resource" => AvuTarget::Resource(target.trim().to_string()),
        "principal" => {
            let (name, zone) = match target.split_once('#') {
                Some((n, z)) if !n.is_empty() && !z.is_empty() => (n.trim(), z.trim()),
                _ => (target.trim(), claims.zone_name.as_str()),
            };
            AvuTarget::Principal {
                name: name.to_string(),
                zone: Some(zone.to_string()),
            }
        }
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "target_kind must be object, collection, resource, or principal".into(),
            ))
        }
    };
    let ctx = ctx::OpCtx::from_http(state, claims);
    Ok(ops::metadata::apply(
        &ctx,
        ApplyReq {
            target,
            ops: vec![op],
            pep: Default::default(),
        },
    )
    .await?)
}

#[derive(Deserialize)]
pub(crate) struct AvuListQuery {
    pub target_kind: String,
    pub path: String,
}

pub(crate) async fn list_avus(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AvuListQuery>,
) -> Result<Json<ListAvusResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target_id =
        resolve_avu_target(&state.pool, &q.target_kind, &q.path, &claims.zone_name).await?;
    check_avu_permission(
        &state.pool,
        &claims,
        &q.target_kind,
        target_id,
        PermissionLevel::ReadMetadata,
        true,
    )
    .await?;
    let rows =
        crate::catalog::avus::list(&mut *state.pool.acquire().await?, &q.target_kind, target_id)
            .await?;
    let avus = rows
        .into_iter()
        .map(|(attribute, value, unit)| AvuItem {
            attribute,
            value,
            unit,
        })
        .collect();

    Ok(Json(ListAvusResponse {
        logical_path: q.path,
        avus,
    }))
}

pub(crate) async fn delete_avu(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AvuMutationRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let a = req.avu;
    let op = ops::metadata::AvuOp::Remove {
        attr: a.attribute,
        value: Some(a.value),
        unit: Some(a.unit),
        like: false,
    };
    http_apply_metadata(&state, &claims, &req.target_kind, &req.logical_path, op).await?;
    Ok(StatusCode::NO_CONTENT)
}
