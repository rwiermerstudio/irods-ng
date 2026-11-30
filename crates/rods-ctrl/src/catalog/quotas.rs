//! Logical quotas: rows of `logical_quotas`, keyed by the monitored collection.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// A monitored collection with its limits and counters.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct QuotaRow {
    pub collection_id: Uuid,
    pub path: String,
    pub max_objects: Option<i64>,
    pub max_bytes: Option<i64>,
    pub current_objects: i64,
    pub current_bytes: i64,
}

const SELECT: &str = "SELECT q.collection_id, c.path, q.max_objects, q.max_bytes, q.current_objects, q.current_bytes \
     FROM logical_quotas q JOIN collections c ON c.collection_id = q.collection_id";

/// The object count and byte total (largest good replica per object) at and below `coll_path`.
pub(crate) async fn usage(c: &mut PgConnection, coll_path: &str) -> Result<(i64, i64), OpError> {
    let prefix = format!("{}/%", crate::like_escape(coll_path));
    Ok(sqlx::query_as(
        "SELECT COUNT(DISTINCT d.object_id)::BIGINT, COALESCE(SUM(sub.max_size), 0)::BIGINT \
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
    .fetch_one(c)
    .await?)
}

/// The quotas on `coll_path` and its ancestors; with `lock`, locked until the transaction
/// ends (in a fixed order, so concurrent writers do not deadlock).
pub(crate) async fn covering(
    c: &mut PgConnection,
    coll_path: &str,
    lock: bool,
) -> Result<Vec<QuotaRow>, OpError> {
    let sql = format!(
        "{SELECT} WHERE $1 = c.path OR starts_with($1, c.path || '/') ORDER BY q.collection_id{}",
        if lock { " FOR UPDATE OF q" } else { "" }
    );
    Ok(sqlx::query_as(&sql).bind(coll_path).fetch_all(c).await?)
}

/// Add a delta to the counters of the quotas `ids` (never below 0).
pub(crate) async fn add_delta(
    c: &mut PgConnection,
    ids: &[Uuid],
    d_objects: i64,
    d_bytes: i64,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE logical_quotas \
         SET current_objects = GREATEST(0, current_objects + $1), \
             current_bytes = GREATEST(0, current_bytes + $2), \
             updated_at = NOW() \
         WHERE collection_id = ANY($3)",
    )
    .bind(d_objects)
    .bind(d_bytes)
    .bind(ids)
    .execute(c)
    .await?;
    Ok(())
}

/// Add a delta to the counters of every quota on `coll_path` or its ancestors.
pub(crate) async fn add_delta_under(
    c: &mut PgConnection,
    coll_path: &str,
    d_objects: i64,
    d_bytes: i64,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE logical_quotas q \
         SET current_objects = GREATEST(0, q.current_objects + $1), \
             current_bytes = GREATEST(0, q.current_bytes + $2), \
             updated_at = NOW() \
         FROM collections c \
         WHERE q.collection_id = c.collection_id \
           AND ($3 = c.path OR starts_with($3, c.path || '/'))",
    )
    .bind(d_objects)
    .bind(d_bytes)
    .bind(coll_path)
    .execute(c)
    .await?;
    Ok(())
}

/// Set (or replace) the quota on the collection `id`, with its counters.
pub(crate) async fn upsert(
    c: &mut PgConnection,
    id: Uuid,
    max_objects: Option<i64>,
    max_bytes: Option<i64>,
    current: (i64, i64),
) -> Result<(), OpError> {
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
    .bind(id)
    .bind(max_objects)
    .bind(max_bytes)
    .bind(current.0)
    .bind(current.1)
    .execute(c)
    .await?;
    Ok(())
}

/// Every quota by path, or only the one on `path`.
pub(crate) async fn list(
    c: &mut PgConnection,
    path: Option<&str>,
) -> Result<Vec<QuotaRow>, OpError> {
    let sql = format!("{SELECT} WHERE $1::text IS NULL OR c.path = $1 ORDER BY c.path");
    Ok(sqlx::query_as(&sql).bind(path).fetch_all(c).await?)
}

/// Drop the quota on `path`; whether there was one.
pub(crate) async fn delete_at(c: &mut PgConnection, path: &str) -> Result<bool, OpError> {
    let res = sqlx::query(
        "DELETE FROM logical_quotas q USING collections c \
         WHERE q.collection_id = c.collection_id AND c.path = $1",
    )
    .bind(path)
    .execute(c)
    .await?;
    Ok(res.rows_affected() > 0)
}
