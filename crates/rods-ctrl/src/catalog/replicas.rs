//! Replicas: where the files are. The rest of the replica lifecycle moves here with the
//! write-path PRs.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;
use crate::path::LogicalPath;

/// Where a replica's file is: what the mover needs to delete or read it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ReplicaFile {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
}

/// The files of every replica of every data object in the collection `id` (at `path`) or below it.
pub(crate) async fn files_in_subtree(
    c: &mut PgConnection,
    id: Uuid,
    path: &LogicalPath,
) -> Result<Vec<ReplicaFile>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_id, r.physical_path, res.mover_url FROM replicas r \
         JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.collection_id = $1 OR c.path LIKE $2",
    )
    .bind(id)
    .bind(path.like_prefix())
    .fetch_all(c)
    .await?)
}

/// The files of every replica of the data object `object_id`.
pub(crate) async fn files_of_object(c: &mut PgConnection, object_id: Uuid) -> Result<Vec<ReplicaFile>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_id, r.physical_path, res.mover_url FROM replicas r \
         JOIN resources res ON res.resource_id = r.resource_id WHERE r.object_id = $1",
    )
    .bind(object_id)
    .fetch_all(c)
    .await?)
}

/// Whether a write is in flight: some replica is `intermediate` or `write_locked`.
pub(crate) async fn is_locked(c: &mut PgConnection, object_id: Uuid) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas WHERE object_id = $1 AND status IN ('intermediate', 'write_locked'))",
    )
    .bind(object_id)
    .fetch_one(c)
    .await?)
}

/// The size of the object's largest good replica (0 without one): what quotas count.
pub(crate) async fn good_size(c: &mut PgConnection, object_id: Uuid) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(MAX(size_bytes), 0)::BIGINT FROM replicas WHERE object_id = $1 AND status = 'good'",
    )
    .bind(object_id)
    .fetch_one(c)
    .await?)
}

/// Set a replica's status (and its modification time).
pub(crate) async fn set_status(c: &mut PgConnection, replica_id: Uuid, status: rods_core::ReplicaStatus) -> Result<(), OpError> {
    sqlx::query("UPDATE replicas SET status = $2, modified_at = NOW() WHERE replica_id = $1")
        .bind(replica_id)
        .bind(status)
        .execute(c)
        .await?;
    Ok(())
}

/// The replica a write to an existing object goes to: its first good replica, else its
/// first replica of any status.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct WriteTarget {
    pub object_id: Uuid,
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
    pub size_bytes: i64,
    pub resc_name: String,
}

pub(crate) async fn write_target(c: &mut PgConnection, coll_id: Uuid, name: &str) -> Result<Option<WriteTarget>, OpError> {
    Ok(sqlx::query_as(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url, r.size_bytes, res.name AS resc_name \
         FROM data_objects d \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Insert an empty replica.
pub(crate) async fn insert(
    c: &mut PgConnection,
    replica_id: Uuid,
    object_id: Uuid,
    resource_id: Uuid,
    replica_num: i32,
    physical_path: &str,
    status: rods_core::ReplicaStatus,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
    )
    .bind(replica_id)
    .bind(object_id)
    .bind(resource_id)
    .bind(replica_num)
    .bind(physical_path)
    .bind(status)
    .execute(c)
    .await?;
    Ok(())
}

/// Record finished data: size and checksum from the mover's receipt, status `good`.
pub(crate) async fn commit(c: &mut PgConnection, replica_id: Uuid, size_bytes: i64, checksum: &str) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = $4, modified_at = NOW() WHERE replica_id = $3",
    )
    .bind(size_bytes)
    .bind(checksum)
    .bind(replica_id)
    .bind(rods_core::ReplicaStatus::Good)
    .execute(c)
    .await?;
    Ok(())
}
