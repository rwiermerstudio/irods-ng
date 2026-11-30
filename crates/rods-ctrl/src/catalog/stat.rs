//! What a stat reports (`RodsObjStat`): ids as iRODS clients see them, owner, times, and
//! for a data object the size and checksum of its first good replica.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;
use crate::path::LogicalPath;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct StatRow {
    pub id: Uuid,
    /// The legacy numeric id where there is one, else the UUID.
    pub id_str: String,
    pub owner: String,
    pub owner_zone: String,
    /// 0 for a collection and for an object without a good replica.
    pub size: i64,
    /// iRODS `sha2:` form; empty for a collection or without a checksum.
    pub checksum: String,
    pub ctime: i64,
    pub mtime: i64,
}

pub(crate) async fn collection(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<StatRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT c.collection_id AS id, COALESCE(c.legacy_id::text, c.collection_id::text) AS id_str, \
                u.name AS owner, z.name AS owner_zone, 0::bigint AS size, '' AS checksum, \
                EXTRACT(EPOCH FROM c.created_at)::bigint AS ctime, EXTRACT(EPOCH FROM c.modified_at)::bigint AS mtime \
         FROM collections c \
         JOIN principals u ON u.principal_id = c.owner_id \
         JOIN zones z ON z.zone_id = u.zone_id \
         WHERE c.path = $1",
    )
    .bind(path.as_str())
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn object(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<StatRow>, OpError> {
    let Some((coll, name)) = path.split() else {
        return Ok(None);
    };
    Ok(sqlx::query_as(
        "SELECT d.object_id AS id, COALESCE(d.legacy_id::text, d.object_id::text) AS id_str, \
                u.name AS owner, z.name AS owner_zone, \
                COALESCE(g.size_bytes, 0) AS size, irods_checksum(g.checksum) AS checksum, \
                EXTRACT(EPOCH FROM d.created_at)::bigint AS ctime, EXTRACT(EPOCH FROM d.modified_at)::bigint AS mtime \
         FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         JOIN principals u ON u.principal_id = d.owner_id \
         JOIN zones z ON z.zone_id = u.zone_id \
         LEFT JOIN LATERAL (SELECT r.size_bytes, r.checksum FROM replicas r \
                            WHERE r.object_id = d.object_id AND r.status = 'good' \
                            ORDER BY r.replica_num LIMIT 1) g ON true \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll.as_str())
    .bind(name)
    .fetch_optional(c)
    .await?)
}
