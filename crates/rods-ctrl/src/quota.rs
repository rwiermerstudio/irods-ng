//! Built-in iRODS 5.1-style Logical Quotas (`iquota` / `POST|GET|DELETE /v1/quotas`).
//!
//! Tracks `current_objects` and `current_bytes` for monitored collections (and all
//! descendant collections/objects) and enforces `max_objects` / `max_bytes` limits on writes.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{LogicalQuotaInfo, SetLogicalQuotaRequest};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{authenticate, normalize_path, ApiError, AppState};

#[derive(Deserialize)]
pub(crate) struct QuotaPathQuery {
    #[serde(default)]
    pub path: Option<String>,
}

/// Recompute exact current object count and byte total under `coll_path` (including subcollections).
async fn compute_collection_usage(pool: &PgPool, coll_path: &str) -> Result<(i64, i64), ApiError> {
    let prefix = format!("{}/%", crate::like_escape(coll_path));
    let row = sqlx::query(
        "SELECT COUNT(DISTINCT d.object_id)::BIGINT AS obj_cnt, \
                COALESCE(SUM(sub.max_size), 0)::BIGINT AS byte_cnt \
         FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         LEFT JOIN LATERAL ( \
             SELECT COALESCE(MAX(r.size_bytes), 0) AS max_size \
             FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' \
         ) sub ON TRUE \
         WHERE c.path = $1 OR c.path LIKE $2",
    )
    .bind(coll_path)
    .bind(&prefix)
    .fetch_one(pool)
    .await?;
    Ok((row.get("obj_cnt"), row.get("byte_cnt")))
}

/// The error for `qpath` when `cur + delta` goes over `limit` (only growth is refused).
fn over_limit(qpath: &str, what: &str, cur: i64, delta: i64, limit: Option<i64>) -> Result<(), ApiError> {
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
    let rows = sqlx::query(
        "SELECT c.path, q.max_objects, q.max_bytes, q.current_objects, q.current_bytes \
         FROM logical_quotas q \
         JOIN collections c ON c.collection_id = q.collection_id \
         WHERE $1 = c.path OR starts_with($1, c.path || '/')",
    )
    .bind(target_collection_path)
    .fetch_all(pool)
    .await?;

    for r in rows {
        let qpath: String = r.get("path");
        over_limit(&qpath, "objects", r.get("current_objects"), delta_objects, r.get("max_objects"))?;
        over_limit(&qpath, "bytes", r.get("current_bytes"), delta_bytes, r.get("max_bytes"))?;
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
    let rows = sqlx::query(
        "SELECT q.collection_id, c.path, q.max_objects, q.max_bytes, q.current_objects, q.current_bytes \
         FROM logical_quotas q \
         JOIN collections c ON c.collection_id = q.collection_id \
         WHERE $1 = c.path OR starts_with($1, c.path || '/') \
         ORDER BY q.collection_id \
         FOR UPDATE OF q",
    )
    .bind(coll_path)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut ids = Vec::with_capacity(rows.len());
    for r in &rows {
        let qpath: String = r.get("path");
        over_limit(&qpath, "objects", r.get("current_objects"), delta_objects, r.get("max_objects"))?;
        over_limit(&qpath, "bytes", r.get("current_bytes"), delta_bytes, r.get("max_bytes"))?;
        ids.push(r.get::<Uuid, _>("collection_id"));
    }
    sqlx::query(
        "UPDATE logical_quotas \
         SET current_objects = GREATEST(0, current_objects + $1), \
             current_bytes = GREATEST(0, current_bytes + $2), \
             updated_at = NOW() \
         WHERE collection_id = ANY($3)",
    )
    .bind(delta_objects)
    .bind(delta_bytes)
    .bind(&ids)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Update tracked logical quota counters on all monitored ancestor collections of `coll_path`.
pub(crate) async fn record_logical_quota_delta(
    pool: &PgPool,
    coll_path: &str,
    delta_objects: i64,
    delta_bytes: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE logical_quotas q \
         SET current_objects = GREATEST(0, q.current_objects + $1), \
             current_bytes = GREATEST(0, q.current_bytes + $2), \
             updated_at = NOW() \
         FROM collections c \
         WHERE q.collection_id = c.collection_id \
           AND ($3 = c.path OR starts_with($3, c.path || '/'))",
    )
    .bind(delta_objects)
    .bind(delta_bytes)
    .bind(coll_path)
    .execute(pool)
    .await?;
    Ok(())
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

    let (cur_objects, cur_bytes) = compute_collection_usage(&state.pool, &coll_path).await?;
    sqlx::query(
        "INSERT INTO logical_quotas (collection_id, max_objects, max_bytes, current_objects, current_bytes, updated_at) \
         VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (collection_id) DO UPDATE \
         SET max_objects = EXCLUDED.max_objects, \
             max_bytes = EXCLUDED.max_bytes, \
             current_objects = EXCLUDED.current_objects, \
             current_bytes = EXCLUDED.current_bytes, \
             updated_at = NOW()",
    )
    .bind(coll_id)
    .bind(req.max_objects)
    .bind(req.max_bytes)
    .bind(cur_objects)
    .bind(cur_bytes)
    .execute(&state.pool)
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
    let rows = if let Some(p) = q.path {
        let norm = normalize_path(&p)?;
        sqlx::query(
            "SELECT c.path, q.max_objects, q.max_bytes, q.current_objects, q.current_bytes \
             FROM logical_quotas q \
             JOIN collections c ON c.collection_id = q.collection_id \
             WHERE c.path = $1 \
             ORDER BY c.path",
        )
        .bind(&norm)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT c.path, q.max_objects, q.max_bytes, q.current_objects, q.current_bytes \
             FROM logical_quotas q \
             JOIN collections c ON c.collection_id = q.collection_id \
             ORDER BY c.path",
        )
        .fetch_all(&state.pool)
        .await?
    };

    let list = rows
        .into_iter()
        .map(|r| LogicalQuotaInfo {
            collection_path: r.get("path"),
            max_objects: r.get("max_objects"),
            max_bytes: r.get("max_bytes"),
            current_objects: r.get("current_objects"),
            current_bytes: r.get("current_bytes"),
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
    let raw = q
        .path
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "path query parameter required".into()))?;
    let norm = normalize_path(&raw)?;
    let res = sqlx::query(
        "DELETE FROM logical_quotas q USING collections c \
         WHERE q.collection_id = c.collection_id AND c.path = $1",
    )
    .bind(&norm)
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no logical quota set on '{norm}'"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
