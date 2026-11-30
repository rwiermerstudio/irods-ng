//! Data objects: read side.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;
use crate::path::LogicalPath;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ObjRow {
    #[sqlx(rename = "object_id")]
    pub id: Uuid,
    #[sqlx(rename = "collection_id")]
    pub coll_id: Uuid,
    pub name: String,
    pub owner_id: Uuid,
    pub legacy_id: Option<i64>,
    pub data_type_name: String,
}

const COLS: &str =
    "d.object_id, d.collection_id, d.name, d.owner_id, d.legacy_id, d.data_type_name";

/// The object `name` in collection `coll_id`, if any.
pub(crate) async fn find(
    c: &mut PgConnection,
    coll_id: Uuid,
    name: &str,
) -> Result<Option<ObjRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLS} FROM data_objects d WHERE d.collection_id = $1 AND d.name = $2"
    ))
    .bind(coll_id)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Only the id of object `name` in collection `coll_id`.
pub(crate) async fn find_id(
    c: &mut PgConnection,
    coll_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT object_id FROM data_objects WHERE collection_id = $1 AND name = $2",
    )
    .bind(coll_id)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Only the id of object `name` in the collection at `coll_path`, for call sites that
/// still carry `String` paths during the migration. The strings are matched as is.
pub(crate) async fn find_id_raw(
    c: &mut PgConnection,
    coll_path: &str,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll_path)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// The object at `path`, if any. `/` is never an object.
pub(crate) async fn find_by_path(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<ObjRow>, OpError> {
    let Some((coll, name)) = path.split() else {
        return Ok(None);
    };
    Ok(sqlx::query_as(&format!(
        "SELECT {COLS} FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2"
    ))
    .bind(coll.as_str())
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// The object at `path`, or `NotFound`.
pub(crate) async fn require_by_path(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<ObjRow, OpError> {
    find_by_path(c, path)
        .await?
        .ok_or_else(|| OpError::NotFound(path.to_string()))
}

pub(crate) async fn by_id(c: &mut PgConnection, id: Uuid) -> Result<Option<ObjRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLS} FROM data_objects d WHERE d.object_id = $1"
    ))
    .bind(id)
    .fetch_optional(c)
    .await?)
}

// ---- write side ----

/// Move the data object `id` to collection `coll_id` under `name`.
pub(crate) async fn move_to(
    c: &mut PgConnection,
    id: Uuid,
    coll_id: Uuid,
    name: &str,
) -> Result<(), OpError> {
    sqlx::query("UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() WHERE object_id = $3")
        .bind(coll_id)
        .bind(name)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// Delete the data object `id` with its AVU rows. Replicas cascade and ACL rows go by
/// trigger.
pub(crate) async fn delete(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM avus WHERE target_kind = 'object' AND target_id = $1")
        .bind(id)
        .execute(&mut *c)
        .await?;
    sqlx::query("DELETE FROM data_objects WHERE object_id = $1")
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Insert a new data object row (with a fresh legacy id).
pub(crate) async fn insert(
    c: &mut PgConnection,
    id: Uuid,
    coll_id: Uuid,
    name: &str,
    owner_id: Uuid,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
         VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
    )
    .bind(id)
    .bind(coll_id)
    .bind(name)
    .bind(owner_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Set the object's modification time to now.
pub(crate) async fn touch(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// Lock the object's row for the rest of the transaction; `false` if it is gone.
pub(crate) async fn lock(c: &mut PgConnection, id: Uuid) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar::<_, Uuid>(
        "SELECT object_id FROM data_objects WHERE object_id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(c)
    .await?
    .is_some())
}

/// Set the modification time of the object and of its replica `replica` (all when `None`).
pub(crate) async fn set_mtime(
    c: &mut PgConnection,
    id: Uuid,
    secs: i64,
    replica: Option<i64>,
) -> Result<(), OpError> {
    sqlx::query("UPDATE data_objects SET modified_at = to_timestamp($1) WHERE object_id = $2")
        .bind(secs as f64)
        .bind(id)
        .execute(&mut *c)
        .await?;
    sqlx::query(
        "UPDATE replicas SET modified_at = to_timestamp($1) WHERE object_id = $2 AND ($3::int IS NULL OR replica_num = $3)",
    )
    .bind(secs as f64)
    .bind(id)
    .bind(replica.map(|r| r as i32))
    .execute(c)
    .await?;
    Ok(())
}

/// The object's modification time in seconds since the epoch.
pub(crate) async fn mtime(c: &mut PgConnection, id: Uuid) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM modified_at)::bigint FROM data_objects WHERE object_id = $1",
    )
    .bind(id)
    .fetch_one(c)
    .await?)
}

/// A system attribute `imod` / `MOD_DATA_OBJ_META` may set.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SysAttr {
    /// `data_objects.data_type_name`.
    DataType,
    /// `data_objects.comment`.
    Comment,
    /// `replicas.expiry_ts`, on every replica.
    Expiry,
}

/// Set `attr`; with `touch`, also the modification time of the rows it changes.
pub(crate) async fn set_sys_attr(
    c: &mut PgConnection,
    id: Uuid,
    attr: SysAttr,
    value: &str,
    touch: bool,
) -> Result<(), OpError> {
    let (table, col) = match attr {
        SysAttr::DataType => ("data_objects", "data_type_name"),
        SysAttr::Comment => ("data_objects", "comment"),
        SysAttr::Expiry => ("replicas", "expiry_ts"),
    };
    let touch = if touch { ", modified_at = NOW()" } else { "" };
    sqlx::query(&format!(
        "UPDATE {table} SET {col} = $1{touch} WHERE object_id = $2"
    ))
    .bind(value)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

/// What `isysmeta ls` shows; the expiry is the lowest-numbered replica's.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct SysMetaRow {
    pub object_id: Uuid,
    pub data_type_name: String,
    pub comment: String,
    pub expiry_ts: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub modified_at: chrono::DateTime<chrono::Utc>,
}

pub(crate) async fn sysmeta(
    c: &mut PgConnection,
    coll_path: &str,
    name: &str,
) -> Result<Option<SysMetaRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT d.object_id, d.data_type_name, d.comment, d.created_at, d.modified_at, \
                COALESCE((SELECT r.expiry_ts FROM replicas r WHERE r.object_id = d.object_id ORDER BY r.replica_num LIMIT 1), '') AS expiry_ts \
         FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll_path)
    .bind(name)
    .fetch_optional(c)
    .await?)
}
