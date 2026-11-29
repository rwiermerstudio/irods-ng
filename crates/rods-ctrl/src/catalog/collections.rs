//! Collections: read side.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;
use crate::path::LogicalPath;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct CollRow {
    #[sqlx(rename = "collection_id")]
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    #[sqlx(try_from = "String")]
    pub path: LogicalPath,
    pub owner_id: Uuid,
    pub legacy_id: Option<i64>,
    /// `coll_inheritance = '1'`: new children copy this collection's ACLs.
    pub inherit: bool,
}

const COLS: &str = "collection_id, parent_id, path, owner_id, legacy_id, coll_inheritance = '1' AS inherit";

/// The collection at `path`, if any.
pub(crate) async fn find(c: &mut PgConnection, path: &LogicalPath) -> Result<Option<CollRow>, OpError> {
    Ok(sqlx::query_as(&format!("SELECT {COLS} FROM collections WHERE path = $1"))
        .bind(path.as_str())
        .fetch_optional(c)
        .await?)
}

/// The collection at `path`, or `NotFound`.
pub(crate) async fn require(c: &mut PgConnection, path: &LogicalPath) -> Result<CollRow, OpError> {
    find(c, path)
        .await?
        .ok_or_else(|| OpError::NotFound(path.to_string()))
}

/// Only the id of the collection at `path`: the most common lookup.
pub(crate) async fn find_id(c: &mut PgConnection, path: &LogicalPath) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
        .bind(path.as_str())
        .fetch_optional(c)
        .await?)
}

/// Like `find_id` for a path that is not (yet) a `LogicalPath`, as the call sites that
/// still carry `String` paths need during the migration. The string is matched as is.
pub(crate) async fn find_id_raw(c: &mut PgConnection, path: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
        .bind(path)
        .fetch_optional(c)
        .await?)
}

pub(crate) async fn by_id(c: &mut PgConnection, id: Uuid) -> Result<Option<CollRow>, OpError> {
    Ok(sqlx::query_as(&format!("SELECT {COLS} FROM collections WHERE collection_id = $1"))
        .bind(id)
        .fetch_optional(c)
        .await?)
}

/// Whether the collection has a sub-collection or a data object.
pub(crate) async fn has_children(c: &mut PgConnection, id: Uuid) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM collections WHERE parent_id = $1) \
             OR EXISTS(SELECT 1 FROM data_objects WHERE collection_id = $1)",
    )
    .bind(id)
    .fetch_one(c)
    .await?)
}

/// Ids of every collection strictly below `path` (escaped `LIKE`).
pub(crate) async fn descendant_ids(c: &mut PgConnection, path: &LogicalPath) -> Result<Vec<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT collection_id FROM collections WHERE path LIKE $1")
        .bind(path.like_prefix())
        .fetch_all(c)
        .await?)
}
