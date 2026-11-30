//! Users and groups.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// The principal `name` in `zone`.
pub(crate) async fn find_id(c: &mut PgConnection, name: &str, zone: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT p.principal_id FROM principals p JOIN zones z ON p.zone_id = z.zone_id \
         WHERE z.name = $1 AND p.name = $2",
    )
    .bind(zone)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Some principal called `name`, in whichever zone (the internal RPC's lookup today).
pub(crate) async fn find_id_any_zone(c: &mut PgConnection, name: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
        .bind(name)
        .fetch_optional(c)
        .await?)
}

/// The zone called `name` (fails if it does not exist).
pub(crate) async fn zone_id(c: &mut PgConnection, name: &str) -> Result<Uuid, OpError> {
    Ok(sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
        .bind(name)
        .fetch_one(c)
        .await?)
}

/// Add a principal of `kind` (`user` or `group`); an existing one is left as it is.
pub(crate) async fn insert(c: &mut PgConnection, zone_id: Uuid, name: &str, kind: &str) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
         VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(zone_id)
    .bind(name)
    .bind(kind)
    .execute(c)
    .await?;
    Ok(())
}

/// Some group called `name`, in whichever zone.
pub(crate) async fn find_group_id_any_zone(c: &mut PgConnection, name: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'")
        .bind(name)
        .fetch_optional(c)
        .await?)
}

/// Delete every group called `name`.
pub(crate) async fn remove_group(c: &mut PgConnection, name: &str) -> Result<(), OpError> {
    sqlx::query("DELETE FROM principals WHERE name = $1 AND kind = 'group'")
        .bind(name)
        .execute(c)
        .await?;
    Ok(())
}

/// Delete every non-group principal called `name`; how many there were.
pub(crate) async fn remove_user(c: &mut PgConnection, name: &str) -> Result<u64, OpError> {
    Ok(sqlx::query("DELETE FROM principals WHERE name = $1 AND kind <> 'group'")
        .bind(name)
        .execute(c)
        .await?
        .rows_affected())
}

/// Put `member` in `group` (idempotent).
pub(crate) async fn add_member(c: &mut PgConnection, group: Uuid, member: Uuid) -> Result<(), OpError> {
    sqlx::query("INSERT INTO principal_memberships (group_id, member_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(group)
        .bind(member)
        .execute(c)
        .await?;
    Ok(())
}

/// Take `member` out of `group`.
pub(crate) async fn remove_member(c: &mut PgConnection, group: Uuid, member: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM principal_memberships WHERE group_id = $1 AND member_id = $2")
        .bind(group)
        .bind(member)
        .execute(c)
        .await?;
    Ok(())
}

/// A non-group principal with its zone name.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct UserRow {
    pub principal_id: Uuid,
    pub name: String,
    pub kind: String,
    pub zone: String,
}

/// Some user (not a group) called `name`, in whichever zone.
pub(crate) async fn find_user_any_zone(c: &mut PgConnection, name: &str) -> Result<Option<UserRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.principal_id, p.name, p.kind, z.name AS zone FROM principals p \
         JOIN zones z ON z.zone_id = p.zone_id WHERE p.name = $1 AND p.kind <> 'group' LIMIT 1",
    )
    .bind(name)
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn set_password_hash(c: &mut PgConnection, id: Uuid, hash: &str) -> Result<(), OpError> {
    sqlx::query("UPDATE principals SET password_hash = $1 WHERE principal_id = $2")
        .bind(hash)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

pub(crate) async fn set_kind(c: &mut PgConnection, id: Uuid, kind: &str) -> Result<(), OpError> {
    sqlx::query("UPDATE principals SET kind = $1 WHERE principal_id = $2").bind(kind).bind(id).execute(c).await?;
    Ok(())
}
