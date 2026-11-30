//! The direct children of one collection, as `GET /v1/collections/list` shows them.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// Who is listing, for a non-admin: children they own, or hold at least `min` on directly
/// or through a group, are shown. An admin lists with `None` and sees everything.
pub(crate) struct Viewer {
    pub principal: Uuid,
    pub min: i16,
}

/// The ACL test of a child row `alias` (whose id column is `id_col`) of kind `kind`.
fn visible(alias: &str, id_col: &str, kind: &str) -> String {
    format!(
        "({alias}.owner_id = $2 \
          OR EXISTS (SELECT 1 FROM acls a \
                     WHERE a.target_kind = '{kind}' \
                       AND a.target_id = {alias}.{id_col} \
                       AND a.permission_level >= $3 \
                       AND (a.principal_id = $2 \
                            OR a.principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $2))))"
    )
}

/// Paths of the subcollections of `coll_id`, sorted.
pub(crate) async fn subcollections(c: &mut PgConnection, coll_id: Uuid, viewer: Option<&Viewer>) -> Result<Vec<String>, OpError> {
    let Some(v) = viewer else {
        return Ok(sqlx::query_scalar("SELECT path FROM collections WHERE parent_id = $1 ORDER BY path")
            .bind(coll_id)
            .fetch_all(c)
            .await?);
    };
    let sql = format!(
        "SELECT c.path FROM collections c WHERE c.parent_id = $1 AND {} ORDER BY c.path",
        visible("c", "collection_id", "collection")
    );
    Ok(sqlx::query_scalar(&sql).bind(coll_id).bind(v.principal).bind(v.min).fetch_all(c).await?)
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct ObjEntry {
    pub object_id: Uuid,
    pub name: String,
    pub owner: String,
}

/// The data objects in `coll_id`, sorted by name.
pub(crate) async fn objects(c: &mut PgConnection, coll_id: Uuid, viewer: Option<&Viewer>) -> Result<Vec<ObjEntry>, OpError> {
    const BASE: &str = "SELECT o.object_id, o.name, p.name AS owner \
                        FROM data_objects o JOIN principals p ON o.owner_id = p.principal_id \
                        WHERE o.collection_id = $1";
    let Some(v) = viewer else {
        return Ok(sqlx::query_as(&format!("{BASE} ORDER BY o.name")).bind(coll_id).fetch_all(c).await?);
    };
    let sql = format!("{BASE} AND {} ORDER BY o.name", visible("o", "object_id", "object"));
    Ok(sqlx::query_as(&sql).bind(coll_id).bind(v.principal).bind(v.min).fetch_all(c).await?)
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct ReplicaEntry {
    pub object_id: Uuid,
    pub replica_id: Uuid,
    pub replica_num: i32,
    pub resource_name: String,
    pub physical_path: String,
    pub size_bytes: i64,
    pub checksum: Option<String>,
    pub status: rods_core::ReplicaStatus,
    pub modified_at: chrono::DateTime<chrono::Utc>,
}

/// The replicas of all of `object_ids` in one query, by object and replica number.
pub(crate) async fn replicas_of(c: &mut PgConnection, object_ids: &[Uuid]) -> Result<Vec<ReplicaEntry>, OpError> {
    if object_ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_as(
        "SELECT r.object_id, r.replica_id, r.replica_num, res.name AS resource_name, \
                r.physical_path, r.size_bytes, r.checksum, r.status, r.modified_at \
         FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = ANY($1) ORDER BY r.object_id, r.replica_num",
    )
    .bind(object_ids)
    .fetch_all(c)
    .await?)
}
