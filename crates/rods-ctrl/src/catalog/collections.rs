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

const COLS: &str =
    "collection_id, parent_id, path, owner_id, legacy_id, coll_inheritance = '1' AS inherit";

/// The collection at `path`, if any.
pub(crate) async fn find(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<CollRow>, OpError> {
    Ok(
        sqlx::query_as(&format!("SELECT {COLS} FROM collections WHERE path = $1"))
            .bind(path.as_str())
            .fetch_optional(c)
            .await?,
    )
}

/// The collection at `path`, or `NotFound`.
pub(crate) async fn require(c: &mut PgConnection, path: &LogicalPath) -> Result<CollRow, OpError> {
    find(c, path)
        .await?
        .ok_or_else(|| OpError::NotFound(path.to_string()))
}

/// Only the id of the collection at `path`: the most common lookup.
pub(crate) async fn find_id(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(path.as_str())
            .fetch_optional(c)
            .await?,
    )
}

/// Like `find_id` for a path that is not (yet) a `LogicalPath`, as the call sites that
/// still carry `String` paths need during the migration. The string is matched as is.
pub(crate) async fn find_id_raw(c: &mut PgConnection, path: &str) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(path)
            .fetch_optional(c)
            .await?,
    )
}

pub(crate) async fn by_id(c: &mut PgConnection, id: Uuid) -> Result<Option<CollRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLS} FROM collections WHERE collection_id = $1"
    ))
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
pub(crate) async fn descendant_ids(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Vec<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path LIKE $1")
            .bind(path.like_prefix())
            .fetch_all(c)
            .await?,
    )
}

// ---- write side ----

/// Insert one collection. An existing path is `AlreadyExists`. `legacy_id` comes from the
/// column default (the `rods_legacy_id_seq` sequence); the owner's `own` ACL row comes from
/// the `rods_owner_acl_coll` trigger.
pub(crate) async fn insert(
    c: &mut PgConnection,
    path: &LogicalPath,
    parent: Option<Uuid>,
    owner: Uuid,
) -> Result<Uuid, OpError> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO collections (collection_id, parent_id, path, owner_id) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(parent)
        .bind(path.as_str())
        .bind(owner)
        .execute(c)
        .await
        .map_err(|e| match OpError::from(e) {
            OpError::AlreadyExists(_) => OpError::AlreadyExists(path.to_string()),
            other => other,
        })?;
    Ok(id)
}

/// The id of the collection at `path`, inserting it under `parent` if it does not exist
/// (concurrent creators are fine: `ON CONFLICT (path) DO NOTHING`).
pub(crate) async fn insert_if_absent(
    c: &mut PgConnection,
    path: &LogicalPath,
    parent: Option<Uuid>,
    owner: Uuid,
) -> Result<Uuid, OpError> {
    sqlx::query(
        "INSERT INTO collections (collection_id, parent_id, path, owner_id) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (path) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(parent)
    .bind(path.as_str())
    .bind(owner)
    .execute(&mut *c)
    .await?;
    find_id(c, path).await?.ok_or_else(|| {
        OpError::Internal(anyhow::anyhow!("collection {path} vanished after insert"))
    })
}

/// Create the missing collections from the top down to `path`, owned by `owner`, and
/// return the id of `path`. For collections the server itself needs (zone, home and
/// trash collections): no permission check and no ACL inheritance.
pub(crate) async fn ensure_chain(
    c: &mut PgConnection,
    path: &LogicalPath,
    owner: Uuid,
) -> Result<Uuid, OpError> {
    let mut parent: Option<Uuid> = None;
    for cur in path.ancestors_and_self() {
        let id = match find_id(c, &cur).await? {
            Some(id) => id,
            None => insert_if_absent(c, &cur, parent, owner).await?,
        };
        parent = Some(id);
    }
    parent.ok_or_else(|| OpError::Invalid("cannot create the root collection".into()))
}

/// Move the collection `id` from `from` to `to` (under `new_parent`), with everything
/// below it. Character offsets and an escaped prefix, so names with `_`, `%` and
/// multi-byte characters move correctly.
pub(crate) async fn move_subtree(
    c: &mut PgConnection,
    id: Uuid,
    from: &LogicalPath,
    to: &LogicalPath,
    new_parent: Uuid,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE collections SET path = $1 || substring(path FROM char_length($2) + 1), modified_at = NOW() \
         WHERE path LIKE $3",
    )
    .bind(to.as_str())
    .bind(from.as_str())
    .bind(from.like_prefix())
    .execute(&mut *c)
    .await?;
    sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
        .bind(to.as_str())
        .bind(new_parent)
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Delete the data objects and collections below `path` (the collection `id`), and with
/// `keep_root == false` the collection itself, with their AVU rows. Replica files are the
/// caller's business.
pub(crate) async fn delete_subtree(
    c: &mut PgConnection,
    id: Uuid,
    path: &LogicalPath,
    keep_root: bool,
) -> Result<(), OpError> {
    let below = path.like_prefix();
    // AVU rows have no foreign key to their target.
    sqlx::query(
        "DELETE FROM avus WHERE (target_kind = 'object' AND target_id IN \
             (SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
              WHERE c.collection_id = $1 OR c.path LIKE $2)) \
            OR (target_kind = 'collection' AND target_id IN \
             (SELECT collection_id FROM collections WHERE path LIKE $2 OR (collection_id = $1 AND NOT $3)))",
    )
    .bind(id)
    .bind(&below)
    .bind(keep_root)
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "DELETE FROM data_objects WHERE collection_id IN \
         (SELECT collection_id FROM collections WHERE collection_id = $1 OR path LIKE $2)",
    )
    .bind(id)
    .bind(&below)
    .execute(&mut *c)
    .await?;
    // Deepest first, so parent_id references never dangle.
    sqlx::query(
        "DELETE FROM collections WHERE collection_id IN \
         (SELECT collection_id FROM collections WHERE path LIKE $1 ORDER BY length(path) DESC)",
    )
    .bind(&below)
    .execute(&mut *c)
    .await?;
    if !keep_root {
        sqlx::query("DELETE FROM collections WHERE collection_id = $1")
            .bind(id)
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

/// Whether a collection or a data object is at `parent/name`.
pub(crate) async fn name_taken(
    c: &mut PgConnection,
    parent: &CollRow,
    name: &str,
) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM data_objects WHERE collection_id = $1 AND name = $2) \
             OR EXISTS(SELECT 1 FROM collections WHERE path = $3)",
    )
    .bind(parent.id)
    .bind(name)
    .bind(parent.path.join(name).as_str())
    .fetch_one(c)
    .await?)
}

/// Set or clear the ACL inheritance flag on the collection at `root`, and on every
/// collection below it if `recursive`. Returns how many collections changed.
pub(crate) async fn set_inheritance(
    c: &mut PgConnection,
    root: &LogicalPath,
    recursive: bool,
    on: bool,
) -> Result<u64, OpError> {
    Ok(sqlx::query(
        "UPDATE collections SET coll_inheritance = $1 WHERE path = $2 OR ($3 AND path LIKE $4)",
    )
    .bind(if on { "1" } else { "" })
    .bind(root.as_str())
    .bind(recursive)
    .bind(root.like_prefix())
    .execute(c)
    .await?
    .rows_affected())
}

/// Set the collection's modification time (seconds since the epoch).
pub(crate) async fn set_mtime(c: &mut PgConnection, id: Uuid, secs: i64) -> Result<(), OpError> {
    sqlx::query("UPDATE collections SET modified_at = to_timestamp($1) WHERE collection_id = $2")
        .bind(secs as f64)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// The collection's modification time in seconds since the epoch.
pub(crate) async fn mtime(c: &mut PgConnection, id: Uuid) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM modified_at)::bigint FROM collections WHERE collection_id = $1",
    )
    .bind(id)
    .fetch_one(c)
    .await?)
}

/// Whether the collection at `path` exists and has a sub-collection or a data object.
pub(crate) async fn occupied_at(c: &mut PgConnection, path: &str) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM collections p WHERE p.path = $1 AND (\
           EXISTS (SELECT 1 FROM collections c WHERE c.parent_id = p.collection_id) OR \
           EXISTS (SELECT 1 FROM data_objects d WHERE d.collection_id = p.collection_id)))",
    )
    .bind(path)
    .fetch_one(c)
    .await?)
}

/// Delete the collection at `path` if `owner` owns it.
pub(crate) async fn delete_owned_at(
    c: &mut PgConnection,
    path: &str,
    owner: Uuid,
) -> Result<(), OpError> {
    sqlx::query("DELETE FROM collections WHERE path = $1 AND owner_id = $2")
        .bind(path)
        .bind(owner)
        .execute(c)
        .await?;
    Ok(())
}
