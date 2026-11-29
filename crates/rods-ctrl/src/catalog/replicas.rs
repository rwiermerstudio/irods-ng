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
