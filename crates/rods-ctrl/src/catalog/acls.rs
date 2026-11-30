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

/// Copy every ACL of the collection `parent` to the new data object `target`, whatever the
/// collection's inheritance flag (the wire protocol's behaviour today, `InheritAcl::Always`).
pub(crate) async fn copy_from_collection(c: &mut PgConnection, parent: Uuid, target: Uuid) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
         SELECT 'object', $1, principal_id, permission_level FROM acls \
         WHERE target_kind = 'collection' AND target_id = $2 \
         ON CONFLICT DO NOTHING",
    )
    .bind(target)
    .bind(parent)
    .execute(c)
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
        sqlx::query("DELETE FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3")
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
pub(crate) async fn subtree_object_ids(c: &mut PgConnection, root: &LogicalPath) -> Result<Vec<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 OR c.path LIKE $2",
    )
    .bind(root.as_str())
    .bind(root.like_prefix())
    .fetch_all(c)
    .await?)
}
