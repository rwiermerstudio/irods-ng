//! Users and groups.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// The principal `name` in `zone`.
pub(crate) async fn find_id(
    c: &mut PgConnection,
    name: &str,
    zone: &str,
) -> Result<Option<Uuid>, OpError> {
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
pub(crate) async fn find_id_any_zone(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
            .bind(name)
            .fetch_optional(c)
            .await?,
    )
}

/// The zone called `name` (fails if it does not exist).
pub(crate) async fn zone_id(c: &mut PgConnection, name: &str) -> Result<Uuid, OpError> {
    Ok(
        sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
            .bind(name)
            .fetch_one(c)
            .await?,
    )
}

/// Add a principal of `kind` (`user`, `admin` or `group`); an existing one is left as it
/// is. The new principal's id, or `None` if it existed.
pub(crate) async fn insert(
    c: &mut PgConnection,
    zone_id: Uuid,
    name: &str,
    kind: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
         VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING RETURNING principal_id",
    )
    .bind(Uuid::new_v4())
    .bind(zone_id)
    .bind(name)
    .bind(kind)
    .fetch_optional(c)
    .await?)
}

/// Delete the principal `id`.
pub(crate) async fn delete(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM principals WHERE principal_id = $1")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// Some group called `name`, in whichever zone.
pub(crate) async fn find_group_id_any_zone(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar(
            "SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'",
        )
        .bind(name)
        .fetch_optional(c)
        .await?,
    )
}

/// Delete every group called `name`; how many there were.
pub(crate) async fn remove_group(c: &mut PgConnection, name: &str) -> Result<u64, OpError> {
    Ok(
        sqlx::query("DELETE FROM principals WHERE name = $1 AND kind = 'group'")
            .bind(name)
            .execute(c)
            .await?
            .rows_affected(),
    )
}

/// Delete every non-group principal called `name`; how many there were.
pub(crate) async fn remove_user(c: &mut PgConnection, name: &str) -> Result<u64, OpError> {
    Ok(
        sqlx::query("DELETE FROM principals WHERE name = $1 AND kind <> 'group'")
            .bind(name)
            .execute(c)
            .await?
            .rows_affected(),
    )
}

/// Put `member` in `group` (idempotent).
pub(crate) async fn add_member(
    c: &mut PgConnection,
    group: Uuid,
    member: Uuid,
) -> Result<(), OpError> {
    sqlx::query("INSERT INTO principal_memberships (group_id, member_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(group)
        .bind(member)
        .execute(c)
        .await?;
    Ok(())
}

/// Take `member` out of `group`.
pub(crate) async fn remove_member(
    c: &mut PgConnection,
    group: Uuid,
    member: Uuid,
) -> Result<(), OpError> {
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
pub(crate) async fn find_user_any_zone(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<UserRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.principal_id, p.name, p.kind, z.name AS zone FROM principals p \
         JOIN zones z ON z.zone_id = p.zone_id WHERE p.name = $1 AND p.kind <> 'group' LIMIT 1",
    )
    .bind(name)
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn set_password_hash(
    c: &mut PgConnection,
    id: Uuid,
    hash: &str,
) -> Result<(), OpError> {
    sqlx::query("UPDATE principals SET password_hash = $1 WHERE principal_id = $2")
        .bind(hash)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

pub(crate) async fn set_kind(c: &mut PgConnection, id: Uuid, kind: &str) -> Result<(), OpError> {
    sqlx::query("UPDATE principals SET kind = $1 WHERE principal_id = $2")
        .bind(kind)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// What password authentication needs about `name` in `zone`.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct AuthRow {
    pub principal_id: Uuid,
    pub name: String,
    pub zone_name: String,
    pub kind: String,
    pub password_hash: Option<String>,
}

pub(crate) async fn auth_row(
    c: &mut PgConnection,
    name: &str,
    zone: &str,
) -> Result<Option<AuthRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.principal_id, p.name, z.name AS zone_name, p.kind, p.password_hash \
         FROM principals p JOIN zones z ON z.zone_id = p.zone_id \
         WHERE p.name = $1 AND z.name = $2",
    )
    .bind(name)
    .bind(zone)
    .fetch_optional(c)
    .await?)
}

/// The zone called `name`, if any.
pub(crate) async fn find_zone_id(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1")
            .bind(name)
            .fetch_optional(c)
            .await?,
    )
}

pub(crate) async fn insert_local_zone(
    c: &mut PgConnection,
    id: Uuid,
    name: &str,
) -> Result<(), OpError> {
    sqlx::query("INSERT INTO zones (zone_id, name, is_local) VALUES ($1, $2, TRUE)")
        .bind(id)
        .bind(name)
        .execute(c)
        .await?;
    Ok(())
}

/// The principal `name` in the zone `zone_id`.
pub(crate) async fn find_id_in_zone(
    c: &mut PgConnection,
    zone_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT principal_id FROM principals WHERE zone_id = $1 AND name = $2")
            .bind(zone_id)
            .bind(name)
            .fetch_optional(c)
            .await?,
    )
}

/// Add the principal `id` of `kind` with a password hash.
pub(crate) async fn insert_with_password(
    c: &mut PgConnection,
    id: Uuid,
    zone_id: Uuid,
    name: &str,
    kind: &str,
    password_hash: &str,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, password_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(zone_id)
    .bind(name)
    .bind(kind)
    .bind(password_hash)
    .execute(c)
    .await?;
    Ok(())
}

/// The built-in `public` group of the zone, with every user of the zone as member.
pub(crate) async fn ensure_public_group(
    c: &mut PgConnection,
    zone_id: Uuid,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
         VALUES ($1, $2, 'public', 'group', nextval('rods_legacy_id_seq')) \
         ON CONFLICT (zone_id, name) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(zone_id)
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "INSERT INTO principal_memberships (group_id, member_id) \
         SELECT g.principal_id, u.principal_id FROM principals g JOIN principals u ON u.zone_id = g.zone_id \
         WHERE g.zone_id = $1 AND g.name = 'public' AND g.kind = 'group' AND u.kind <> 'group' \
         ON CONFLICT DO NOTHING",
    )
    .bind(zone_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Set the password hash of `name` in `zone`; the principal's id, if it exists.
pub(crate) async fn set_password_hash_by_name(
    c: &mut PgConnection,
    name: &str,
    zone: &str,
    hash: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "UPDATE principals p SET password_hash = $1 FROM zones z \
         WHERE z.zone_id = p.zone_id AND p.name = $2 AND z.name = $3 RETURNING p.principal_id",
    )
    .bind(hash)
    .bind(name)
    .bind(zone)
    .fetch_optional(c)
    .await?)
}

/// The encrypted native-auth secret (`None` clears it).
pub(crate) async fn set_native_secret(
    c: &mut PgConnection,
    id: Uuid,
    secret: Option<Vec<u8>>,
) -> Result<(), OpError> {
    sqlx::query("UPDATE principals SET native_secret = $1 WHERE principal_id = $2")
        .bind(secret)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

pub(crate) async fn native_secret(
    c: &mut PgConnection,
    id: Uuid,
) -> Result<Option<Vec<u8>>, OpError> {
    Ok(sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT native_secret FROM principals WHERE principal_id = $1",
    )
    .bind(id)
    .fetch_optional(c)
    .await?
    .flatten())
}

/// The group `name` in `zone`.
pub(crate) async fn find_group_id(
    c: &mut PgConnection,
    name: &str,
    zone: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT p.principal_id FROM principals p JOIN zones z ON p.zone_id = z.zone_id \
         WHERE z.name = $1 AND p.name = $2 AND p.kind = 'group'",
    )
    .bind(zone)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// The principal's name.
pub(crate) async fn name_of(c: &mut PgConnection, id: Uuid) -> Result<Option<String>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT name FROM principals WHERE principal_id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?,
    )
}

/// The principal's kind (`user`, `admin`, `groupadmin` or `group`).
pub(crate) async fn kind_of(c: &mut PgConnection, id: Uuid) -> Result<Option<String>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT kind FROM principals WHERE principal_id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?,
    )
}

/// Every non-group principal, by name.
pub(crate) async fn list_users(c: &mut PgConnection) -> Result<Vec<UserRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.principal_id, p.name, p.kind, z.name AS zone FROM principals p \
         JOIN zones z ON z.zone_id = p.zone_id WHERE p.kind <> 'group' ORDER BY p.name",
    )
    .fetch_all(c)
    .await?)
}

/// Every group as `(id, name)`, by name.
pub(crate) async fn list_groups(c: &mut PgConnection) -> Result<Vec<(Uuid, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT principal_id, name FROM principals WHERE kind = 'group' ORDER BY name",
    )
    .fetch_all(c)
    .await?)
}

/// Every membership as `(group_id, member name)`, by member name.
pub(crate) async fn all_memberships(c: &mut PgConnection) -> Result<Vec<(Uuid, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT pm.group_id, u.name FROM principal_memberships pm \
         JOIN principals u ON u.principal_id = pm.member_id ORDER BY u.name",
    )
    .fetch_all(c)
    .await?)
}
