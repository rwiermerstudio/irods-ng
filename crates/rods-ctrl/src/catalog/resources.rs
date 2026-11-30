//! Resources: what the write path needs to place a new replica.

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
