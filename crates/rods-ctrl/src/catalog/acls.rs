//! ACL rows: the part the collection and object lifecycle needs.

use rods_core::{PermissionLevel, TargetKind};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;
use crate::path::LogicalPath;

/// If the collection `parent` has `coll_inheritance = '1'`, copy its ACLs to the new child
/// `target` (and set the flag on a child collection), as iRODS does for a new collection or
/// data object under an inheriting collection.
pub(crate) async fn inherit_from_collection(
    c: &mut PgConnection,
    parent: Uuid,
    kind: TargetKind,
    target: Uuid,
) -> Result<(), OpError> {
    let inherited: Option<String> =
        sqlx::query_scalar("SELECT coll_inheritance FROM collections WHERE collection_id = $1")
            .bind(parent)
            .fetch_optional(&mut *c)
            .await?;
    if inherited.as_deref() != Some("1") {
        return Ok(());
    }
    if kind == TargetKind::Collection {
        sqlx::query("UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1")
            .bind(target)
            .execute(&mut *c)
            .await?;
    }
    sqlx::query(
        "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
         SELECT $1, $2, principal_id, permission_level \
         FROM acls WHERE target_kind = 'collection' AND target_id = $3 \
         ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING",
    )
    .bind(kind)
    .bind(target)
    .bind(parent)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Grant `level` to `principal` on one target, or revoke with `PermissionLevel::Null`.
pub(crate) async fn set(
    c: &mut PgConnection,
    kind: TargetKind,
    target: Uuid,
    principal: Uuid,
    level: PermissionLevel,
) -> Result<(), OpError> {
    if level == PermissionLevel::Null {
        sqlx::query(
            "DELETE FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3",
        )
        .bind(kind)
        .bind(target)
        .bind(principal)
        .execute(c)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET permission_level = EXCLUDED.permission_level",
        )
        .bind(kind)
        .bind(target)
        .bind(principal)
        .bind(level.as_i16())
        .execute(c)
        .await?;
    }
    Ok(())
}

/// `set` on the collection at `root`, every collection below it and every data object in
/// those: two statements, whatever the size of the tree.
pub(crate) async fn set_subtree(
    c: &mut PgConnection,
    root: &LogicalPath,
    principal: Uuid,
    level: PermissionLevel,
) -> Result<(), OpError> {
    const TREE: &str = "WITH colls AS (SELECT collection_id FROM collections WHERE path = $1 OR path LIKE $2), \
                        objs AS (SELECT object_id FROM data_objects WHERE collection_id IN (SELECT collection_id FROM colls)) ";
    if level == PermissionLevel::Null {
        sqlx::query(&format!(
            "{TREE} DELETE FROM acls WHERE principal_id = $3 AND ( \
               (target_kind = 'collection' AND target_id IN (SELECT collection_id FROM colls)) \
               OR (target_kind = 'object' AND target_id IN (SELECT object_id FROM objs)))"
        ))
        .bind(root.as_str())
        .bind(root.like_prefix())
        .bind(principal)
        .execute(c)
        .await?;
    } else {
        sqlx::query(&format!(
            "{TREE} INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
             SELECT 'collection', collection_id, $3, $4 FROM colls \
             UNION ALL SELECT 'object', object_id, $3, $4 FROM objs \
             ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET permission_level = EXCLUDED.permission_level"
        ))
        .bind(root.as_str())
        .bind(root.like_prefix())
        .bind(principal)
        .bind(level.as_i16())
        .execute(c)
        .await?;
    }
    Ok(())
}

/// Ids of the data objects in the collection at `root` and in every collection below it.
pub(crate) async fn subtree_object_ids(
    c: &mut PgConnection,
    root: &LogicalPath,
) -> Result<Vec<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 OR c.path LIKE $2",
    )
    .bind(root.as_str())
    .bind(root.like_prefix())
    .fetch_all(c)
    .await?)
}

/// The ACL entries on the collection at `path` as (name, zone, level, kind), sorted by name,
/// if `viewer` may see them: an admin, the owner, or a principal with an entry of its own.
pub(crate) async fn collection_entries(
    c: &mut PgConnection,
    path: &str,
    is_admin: bool,
    viewer: Uuid,
) -> Result<Vec<(String, String, i16, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.name, z.name, a.permission_level, p.kind FROM acls a \
         JOIN collections c ON a.target_kind = 'collection' AND a.target_id = c.collection_id \
         JOIN principals p ON p.principal_id = a.principal_id JOIN zones z ON z.zone_id = p.zone_id \
         WHERE c.path = $1 AND ($2 OR c.owner_id = $3 OR EXISTS (SELECT 1 FROM acls m \
           WHERE m.target_kind = 'collection' AND m.target_id = c.collection_id AND m.principal_id = $3)) \
         ORDER BY p.name",
    )
    .bind(path)
    .bind(is_admin)
    .bind(viewer)
    .fetch_all(c)
    .await?)
}

/// The owner of the collection or data object `id`.
pub(crate) async fn owner_of(
    c: &mut PgConnection,
    kind: TargetKind,
    id: Uuid,
) -> Result<Option<Uuid>, OpError> {
    let sql = match kind {
        TargetKind::Collection => "SELECT owner_id FROM collections WHERE collection_id = $1",
        TargetKind::Object => "SELECT owner_id FROM data_objects WHERE object_id = $1",
    };
    Ok(sqlx::query_scalar(sql).bind(id).fetch_optional(c).await?)
}

/// The highest level granted on the target to `principal` directly or through a group (0
/// for none).
pub(crate) async fn max_level(
    c: &mut PgConnection,
    kind: TargetKind,
    id: Uuid,
    principal: Uuid,
) -> Result<i16, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(MAX(permission_level), 0)::smallint \
         FROM acls \
         WHERE target_kind = $1 AND target_id = $2 \
           AND (principal_id = $3 \
                OR principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $3))",
    )
    .bind(kind)
    .bind(id)
    .bind(principal)
    .fetch_one(c)
    .await?)
}

/// An explicit ACL entry with its principal.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct EntryRow {
    pub principal_name: String,
    pub principal_kind: String,
    pub zone_name: String,
    pub permission_level: i16,
}

/// The target's explicit ACL entries, by principal name.
pub(crate) async fn entries(
    c: &mut PgConnection,
    kind: TargetKind,
    id: Uuid,
) -> Result<Vec<EntryRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT p.name AS principal_name, p.kind AS principal_kind, \
                z.name AS zone_name, a.permission_level \
         FROM acls a \
         JOIN principals p ON a.principal_id = p.principal_id \
         JOIN zones z ON p.zone_id = z.zone_id \
         WHERE a.target_kind = $1 AND a.target_id = $2 \
         ORDER BY p.name",
    )
    .bind(kind)
    .bind(id)
    .fetch_all(c)
    .await?)
}
