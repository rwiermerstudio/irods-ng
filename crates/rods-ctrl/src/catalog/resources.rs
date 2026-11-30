//! Resources: the hierarchy, its admin writes, and what the write path needs to place a
//! new replica.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct Leaf {
    pub resource_id: Uuid,
    pub name: String,
    pub mover_url: String,
}

/// The resource a new replica goes to: `hint` if it names a resource with a mover (whatever
/// its status), else the first `up` resource with a mover by name. `None` if there is none.
pub(crate) async fn pick_leaf(c: &mut PgConnection, hint: Option<&str>) -> Result<Option<Leaf>, OpError> {
    if let Some(name) = hint.filter(|s| !s.is_empty()) {
        let leaf = sqlx::query_as("SELECT resource_id, name, mover_url FROM resources WHERE name = $1 AND mover_url <> ''")
            .bind(name)
            .fetch_optional(&mut *c)
            .await?;
        if leaf.is_some() {
            return Ok(leaf);
        }
    }
    Ok(sqlx::query_as(
        "SELECT resource_id, name, mover_url FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
    )
    .fetch_optional(c)
    .await?)
}

/// The resource called `name`.
pub(crate) async fn find_id(c: &mut PgConnection, name: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT resource_id FROM resources WHERE name = $1")
        .bind(name)
        .fetch_optional(c)
        .await?)
}

/// The mover URL of the first resource (by name) that is up and has one.
pub(crate) async fn first_up_mover_url(c: &mut PgConnection) -> Result<String, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT mover_url FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
    )
    .fetch_one(c)
    .await?)
}

/// A `resources` row with its parent's name.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ResourceRow {
    pub resource_id: Uuid,
    pub name: String,
    pub kind: String,
    pub mover_url: String,
    pub vault_path: String,
    pub status: String,
    pub parent_id: Option<Uuid>,
    pub parent_name: Option<String>,
}

const RESOURCE_ROW: &str = "SELECT r.resource_id, r.name, r.kind, r.mover_url, r.vault_path, r.status, \
     r.parent_id, p.name AS parent_name \
     FROM resources r LEFT JOIN resources p ON r.parent_id = p.resource_id";

/// Every resource, by name.
pub(crate) async fn list(c: &mut PgConnection) -> Result<Vec<ResourceRow>, OpError> {
    Ok(sqlx::query_as(&format!("{RESOURCE_ROW} ORDER BY r.name")).fetch_all(c).await?)
}

/// The resource called `name`.
pub(crate) async fn find(c: &mut PgConnection, name: &str) -> Result<Option<ResourceRow>, OpError> {
    Ok(sqlx::query_as(&format!("{RESOURCE_ROW} WHERE r.name = $1")).bind(name).fetch_optional(c).await?)
}

/// The hierarchy as the placement code reads it (`resc::RescNode`).
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct NodeRow {
    pub resource_id: Uuid,
    pub name: String,
    pub kind: String,
    pub parent_id: Option<Uuid>,
    pub mover_url: String,
    pub status: String,
}

pub(crate) async fn all_nodes(c: &mut PgConnection) -> Result<Vec<NodeRow>, OpError> {
    Ok(sqlx::query_as("SELECT resource_id, name, kind, parent_id, mover_url, status FROM resources")
        .fetch_all(c)
        .await?)
}

/// Add an `up` resource with no parent.
pub(crate) async fn insert(
    c: &mut PgConnection,
    id: Uuid,
    name: &str,
    kind: &str,
    mover_url: &str,
    vault_path: &str,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO resources (resource_id, name, kind, mover_url, vault_path, status) \
         VALUES ($1, $2, $3, $4, $5, 'up')",
    )
    .bind(id)
    .bind(name)
    .bind(kind)
    .bind(mover_url)
    .bind(vault_path)
    .execute(c)
    .await?;
    Ok(())
}

/// A column `modify` may change.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Field {
    Name,
    Kind,
    MoverUrl,
    VaultPath,
    Status,
}

/// Set one column of resource `id`.
pub(crate) async fn set(c: &mut PgConnection, id: Uuid, field: Field, value: &str) -> Result<(), OpError> {
    let sql = match field {
        Field::Name => "UPDATE resources SET name = $1 WHERE resource_id = $2",
        Field::Kind => "UPDATE resources SET kind = $1 WHERE resource_id = $2",
        Field::MoverUrl => "UPDATE resources SET mover_url = $1 WHERE resource_id = $2",
        Field::VaultPath => "UPDATE resources SET vault_path = $1 WHERE resource_id = $2",
        Field::Status => "UPDATE resources SET status = $1 WHERE resource_id = $2",
    };
    sqlx::query(sql).bind(value).bind(id).execute(c).await?;
    Ok(())
}

/// Whether another resource than `except` is called `name`.
pub(crate) async fn name_taken(c: &mut PgConnection, name: &str, except: Uuid) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar::<_, Uuid>("SELECT resource_id FROM resources WHERE name = $1 AND resource_id <> $2")
        .bind(name)
        .bind(except)
        .fetch_optional(c)
        .await?
        .is_some())
}

pub(crate) async fn child_count(c: &mut PgConnection, id: Uuid) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM resources WHERE parent_id = $1").bind(id).fetch_one(c).await?)
}

pub(crate) async fn replica_count(c: &mut PgConnection, id: Uuid) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM replicas WHERE resource_id = $1").bind(id).fetch_one(c).await?)
}

pub(crate) async fn delete(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM resources WHERE resource_id = $1").bind(id).execute(c).await?;
    Ok(())
}

/// Attach `child` to `parent`, or detach it with `None`.
pub(crate) async fn set_parent(c: &mut PgConnection, child: Uuid, parent: Option<Uuid>) -> Result<(), OpError> {
    sqlx::query("UPDATE resources SET parent_id = $1 WHERE resource_id = $2")
        .bind(parent)
        .bind(child)
        .execute(c)
        .await?;
    Ok(())
}

/// The objects with a good replica on any of `leaves`.
pub(crate) async fn objects_with_good_replicas(c: &mut PgConnection, leaves: &[Uuid]) -> Result<Vec<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT DISTINCT object_id FROM replicas WHERE resource_id = ANY($1) AND status = 'good'")
        .bind(leaves)
        .fetch_all(c)
        .await?)
}
