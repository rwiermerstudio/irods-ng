//! ACL rows: the part the collection and object lifecycle needs.

use rods_core::TargetKind;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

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
