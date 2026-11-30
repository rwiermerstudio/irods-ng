//! Built-in iRODS 5.1-style Logical Quotas (`iquota` / `POST|GET|DELETE /v1/quotas`).
//!
//! Tracks `current_objects` and `current_bytes` for monitored collections (and all
//! descendant collections/objects) and enforces `max_objects` / `max_bytes` limits on writes.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{LogicalQuotaInfo, SetLogicalQuotaRequest};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::catalog::quotas;
use crate::{authenticate, normalize_path, ApiError, AppState};

#[derive(Deserialize)]
pub(crate) struct QuotaPathQuery {
    #[serde(default)]
    pub path: Option<String>,
}

/// The error for `qpath` when `cur + delta` goes over `limit` (only growth is refused).
fn over_limit(
    qpath: &str,
    what: &str,
    cur: i64,
    delta: i64,
    limit: Option<i64>,
) -> Result<(), ApiError> {
    match limit {
        Some(limit) if delta > 0 && cur.saturating_add(delta) > limit => Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("logical quota exceeded on '{qpath}': {what} {cur} + {delta} > limit {limit}"),
        )),
        _ => Ok(()),
    }
}

/// Check all ancestor collections of `target_collection_path` for logical quota limits
/// before allowing a write of `delta_objects` / `delta_bytes`. An early refusal only:
/// `apply_logical_quota_delta` is the check that holds.
pub(crate) async fn check_logical_quota_for_write(
    pool: &PgPool,
    target_collection_path: &str,
    delta_objects: i64,
    delta_bytes: i64,
) -> Result<(), ApiError> {
    let rows = quotas::covering(&mut *pool.acquire().await?, target_collection_path, false).await?;
    for r in rows {
        over_limit(
            &r.path,
            "objects",
            r.current_objects,
            delta_objects,
            r.max_objects,
        )?;
        over_limit(&r.path, "bytes", r.current_bytes, delta_bytes, r.max_bytes)?;
    }
    Ok(())
}

/// Check and record a write's delta on every monitored ancestor of `coll_path`, in the
/// caller's transaction. The quota rows stay locked until it ends, so two writes cannot
/// both fit under a limit that only one of them fits under.
pub(crate) async fn apply_logical_quota_delta(
    conn: &mut sqlx::PgConnection,
    coll_path: &str,
    delta_objects: i64,
    delta_bytes: i64,
) -> Result<(), ApiError> {
    let rows = quotas::covering(&mut *conn, coll_path, true).await?;
    if rows.is_empty() {
        return Ok(());
    }
    for r in &rows {
        over_limit(
            &r.path,
            "objects",
            r.current_objects,
            delta_objects,
            r.max_objects,
        )?;
        over_limit(&r.path, "bytes", r.current_bytes, delta_bytes, r.max_bytes)?;
    }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.collection_id).collect();
    quotas::add_delta(conn, &ids, delta_objects, delta_bytes).await?;
    Ok(())
}

/// Update tracked logical quota counters on all monitored ancestor collections of `coll_path`.
pub(crate) async fn record_logical_quota_delta(
    pool: &PgPool,
    coll_path: &str,
    delta_objects: i64,
    delta_bytes: i64,
) -> Result<(), crate::error::OpError> {
    quotas::add_delta_under(
        &mut *pool.acquire().await?,
        coll_path,
        delta_objects,
        delta_bytes,
    )
    .await
}

/// `POST /v1/quotas` (admin-only) — start monitoring or update logical quota on a collection.
pub(crate) async fn set_logical_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetLogicalQuotaRequest>,
) -> Result<Json<LogicalQuotaInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let coll_path = normalize_path(&req.collection_path)?;
    let coll_id: Uuid =
        crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, &coll_path)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("collection not found: {coll_path}"),
                )
            })?;

    let mut c = state.pool.acquire().await?;
    let (cur_objects, cur_bytes) = quotas::usage(&mut c, &coll_path).await?;
    quotas::upsert(
        &mut c,
        coll_id,
        req.max_objects,
        req.max_bytes,
        (cur_objects, cur_bytes),
    )
    .await?;

    Ok(Json(LogicalQuotaInfo {
        collection_path: coll_path,
        max_objects: req.max_objects,
        max_bytes: req.max_bytes,
        current_objects: cur_objects,
        current_bytes: cur_bytes,
    }))
}

/// `GET /v1/quotas[?path=...]` — list monitored logical quotas (`iquota`).
pub(crate) async fn list_logical_quotas(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<QuotaPathQuery>,
) -> Result<Json<Vec<LogicalQuotaInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let path = q.path.as_deref().map(normalize_path).transpose()?;
    let rows = quotas::list(&mut *state.pool.acquire().await?, path.as_deref()).await?;
    let list = rows
        .into_iter()
        .map(|r| LogicalQuotaInfo {
            collection_path: r.path,
            max_objects: r.max_objects,
            max_bytes: r.max_bytes,
            current_objects: r.current_objects,
            current_bytes: r.current_bytes,
        })
        .collect();
    Ok(Json(list))
}

/// `DELETE /v1/quotas?path=...` (admin-only) — stop monitoring a collection's logical quota.
pub(crate) async fn delete_logical_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<QuotaPathQuery>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let raw = q.path.ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "path query parameter required".into(),
        )
    })?;
    let norm = normalize_path(&raw)?;
    if !quotas::delete_at(&mut *state.pool.acquire().await?, &norm).await? {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no logical quota set on '{norm}'"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
