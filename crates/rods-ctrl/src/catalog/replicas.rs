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
pub(crate) async fn files_of_object(
    c: &mut PgConnection,
    object_id: Uuid,
) -> Result<Vec<ReplicaFile>, OpError> {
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
pub(crate) async fn set_status(
    c: &mut PgConnection,
    replica_id: Uuid,
    status: rods_core::ReplicaStatus,
) -> Result<(), OpError> {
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
    pub resource_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
    pub size_bytes: i64,
    pub resc_name: String,
    pub status: rods_core::ReplicaStatus,
}

pub(crate) async fn write_target(
    c: &mut PgConnection,
    coll_id: Uuid,
    name: &str,
) -> Result<Option<WriteTarget>, OpError> {
    Ok(sqlx::query_as(
        "SELECT d.object_id, r.replica_id, r.resource_id, r.physical_path, res.mover_url, r.size_bytes, res.name AS resc_name, r.status \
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
pub(crate) async fn commit(
    c: &mut PgConnection,
    replica_id: Uuid,
    size_bytes: i64,
    checksum: &str,
) -> Result<(), OpError> {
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

/// The next free replica number of an object (0 for its first replica).
pub(crate) async fn next_num(c: &mut PgConnection, object_id: Uuid) -> Result<i32, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(MAX(replica_num) + 1, 0) FROM replicas WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_one(c)
    .await?)
}

/// Like [`commit`], but only for a replica that is still `intermediate`. `false` if there
/// was none.
pub(crate) async fn commit_intermediate(
    c: &mut PgConnection,
    replica_id: Uuid,
    size_bytes: i64,
    checksum: &str,
) -> Result<bool, OpError> {
    use rods_core::ReplicaStatus;
    let r = sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = $4, modified_at = NOW() \
         WHERE replica_id = $3 AND status = $5",
    )
    .bind(size_bytes)
    .bind(checksum)
    .bind(replica_id)
    .bind(ReplicaStatus::Good)
    .bind(ReplicaStatus::Intermediate)
    .execute(c)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Move the object's other replicas from `from` to `to`; returns how many there were.
pub(crate) async fn set_siblings_status(
    c: &mut PgConnection,
    object_id: Uuid,
    except: Uuid,
    from: rods_core::ReplicaStatus,
    to: rods_core::ReplicaStatus,
) -> Result<u64, OpError> {
    Ok(sqlx::query(
        "UPDATE replicas SET status = $3, modified_at = NOW() WHERE object_id = $1 AND replica_id <> $2 AND status = $4",
    )
    .bind(object_id)
    .bind(except)
    .bind(to)
    .bind(from)
    .execute(c)
    .await?
    .rows_affected())
}

/// Delete one replica row.
pub(crate) async fn delete(c: &mut PgConnection, replica_id: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM replicas WHERE replica_id = $1")
        .bind(replica_id)
        .execute(c)
        .await?;
    Ok(())
}

/// An `intermediate` replica, as a write that is still in flight sees it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct InFlight {
    pub object_id: Uuid,
    pub resource_id: Uuid,
    pub resc_name: String,
    pub physical_path: String,
    pub mover_url: String,
    pub coll_path: String,
    pub name: String,
    /// Never committed or claimed since it was inserted: the write created it.
    pub fresh: bool,
}

pub(crate) async fn in_flight(
    c: &mut PgConnection,
    replica_id: Uuid,
) -> Result<Option<InFlight>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.object_id, r.resource_id, res.name AS resc_name, r.physical_path, res.mover_url, \
                c.path AS coll_path, d.name, (r.modified_at = r.created_at) AS fresh \
         FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE r.replica_id = $1 AND r.status = 'intermediate'",
    )
    .bind(replica_id)
    .fetch_optional(c)
    .await?)
}

/// A replica as a reader needs it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ReadRow {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
    pub size_bytes: i64,
    /// As stored: `sha2:<base64>`, or hex if the HTTP API wrote it before that converged.
    pub checksum: Option<String>,
    /// In iRODS `sha2:<base64>` form.
    pub irods_checksum: Option<String>,
}

const READ_COLS: &str = "r.replica_id, r.physical_path, res.mover_url, r.size_bytes, r.checksum, \
                         irods_checksum(r.checksum) AS irods_checksum";

/// The object's first replica, a good one if there is one, whatever its resource's status
/// (what a truncate changes).
pub(crate) async fn first_for_read(
    c: &mut PgConnection,
    object_id: Uuid,
) -> Result<Option<ReadRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "SELECT {READ_COLS} FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         WHERE r.object_id = $1 ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1"
    ))
    .bind(object_id)
    .fetch_optional(c)
    .await?)
}

/// The object's good replicas on `up` resources, by replica number; only those on
/// `among` if given.
pub(crate) async fn good_on_up(
    c: &mut PgConnection,
    object_id: Uuid,
    among: Option<&[Uuid]>,
) -> Result<Vec<ReadRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "SELECT {READ_COLS} FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' AND res.status = 'up' \
           AND ($2::uuid[] IS NULL OR r.resource_id = ANY($2)) \
         ORDER BY r.replica_num ASC"
    ))
    .bind(object_id)
    .bind(among)
    .fetch_all(c)
    .await?)
}

/// Record a read of the replica.
pub(crate) async fn touch_access(c: &mut PgConnection, replica_id: Uuid) -> Result<(), OpError> {
    sqlx::query("UPDATE replicas SET accessed_at = NOW() WHERE replica_id = $1")
        .bind(replica_id)
        .execute(c)
        .await?;
    Ok(())
}

/// Record a checksum computed over the stored bytes.
pub(crate) async fn set_checksum(
    c: &mut PgConnection,
    replica_id: Uuid,
    checksum: &str,
) -> Result<(), OpError> {
    sqlx::query("UPDATE replicas SET checksum = $1 WHERE replica_id = $2")
        .bind(checksum)
        .bind(replica_id)
        .execute(c)
        .await?;
    Ok(())
}

/// Record a new size after the stored bytes changed in place (truncate).
pub(crate) async fn set_size(
    c: &mut PgConnection,
    replica_id: Uuid,
    size_bytes: i64,
) -> Result<(), OpError> {
    sqlx::query("UPDATE replicas SET size_bytes = $1, modified_at = NOW() WHERE replica_id = $2")
        .bind(size_bytes)
        .bind(replica_id)
        .execute(c)
        .await?;
    Ok(())
}

/// Take a stale replica of the object on `resource` for an update (a replication that
/// brings it up to date): it becomes `intermediate`. Its id and number, or `None`.
pub(crate) async fn claim_stale_on(
    c: &mut PgConnection,
    object_id: Uuid,
    resource_id: Uuid,
) -> Result<Option<(Uuid, i32, String)>, OpError> {
    Ok(sqlx::query_as(
        "UPDATE replicas SET status = $3, modified_at = NOW() WHERE replica_id = ( \
             SELECT replica_id FROM replicas WHERE object_id = $1 AND resource_id = $2 AND status = $4 \
             ORDER BY replica_num LIMIT 1 FOR UPDATE SKIP LOCKED) \
         AND status = $4 RETURNING replica_id, replica_num, physical_path",
    )
    .bind(object_id)
    .bind(resource_id)
    .bind(rods_core::ReplicaStatus::Intermediate)
    .bind(rods_core::ReplicaStatus::Stale)
    .fetch_optional(c)
    .await?)
}

/// Whether `resource` holds a good replica of the object.
pub(crate) async fn has_good_on(
    c: &mut PgConnection,
    object_id: Uuid,
    resource_id: Uuid,
) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas WHERE object_id = $1 AND resource_id = $2 AND status = 'good')",
    )
    .bind(object_id)
    .bind(resource_id)
    .fetch_one(c)
    .await?)
}

/// The resources holding a good replica of the object.
pub(crate) async fn good_resource_ids(
    c: &mut PgConnection,
    object_id: Uuid,
) -> Result<Vec<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT resource_id FROM replicas WHERE object_id = $1 AND status = 'good'",
    )
    .bind(object_id)
    .fetch_all(c)
    .await?)
}

/// The replica a replication copies from.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct Source {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub size_bytes: i64,
    pub checksum: Option<String>,
    pub mover_url: String,
}

/// The lowest-numbered good replica on an `up` resource.
pub(crate) async fn replication_source(
    c: &mut PgConnection,
    object_id: Uuid,
) -> Result<Option<Source>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_id, r.physical_path, r.size_bytes, r.checksum, res.mover_url \
         FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' AND res.status = 'up' \
         ORDER BY r.replica_num ASC LIMIT 1",
    )
    .bind(object_id)
    .fetch_optional(c)
    .await?)
}

/// Whether a replica of the object already lives in the file `physical_path` on the mover
/// at `mover_url` (replicas keep their physical path on every resource).
pub(crate) async fn shares_file(
    c: &mut PgConnection,
    object_id: Uuid,
    physical_path: &str,
    mover_url: &str,
) -> Result<bool, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         WHERE r.object_id = $1 AND r.physical_path = $2 AND rtrim(res.mover_url, '/') = rtrim($3, '/'))",
    )
    .bind(object_id)
    .bind(physical_path)
    .bind(mover_url)
    .fetch_one(c)
    .await?)
}

/// Delete a replica row that is still `intermediate`.
pub(crate) async fn delete_intermediate(
    c: &mut PgConnection,
    replica_id: Uuid,
) -> Result<(), OpError> {
    sqlx::query("DELETE FROM replicas WHERE replica_id = $1 AND status = $2")
        .bind(replica_id)
        .bind(rods_core::ReplicaStatus::Intermediate)
        .execute(c)
        .await?;
    Ok(())
}

/// A good replica as `itrim` considers it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct TrimCandidate {
    pub replica_id: Uuid,
    pub replica_num: i32,
    pub resource_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
    pub resource_name: String,
}

/// The good replicas of an object, highest replica number first.
pub(crate) async fn trim_candidates(
    c: &mut PgConnection,
    object_id: Uuid,
) -> Result<Vec<TrimCandidate>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_id, r.replica_num, r.resource_id, r.physical_path, res.mover_url, res.name AS resource_name \
         FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' ORDER BY r.replica_num DESC",
    )
    .bind(object_id)
    .fetch_all(c)
    .await?)
}

/// The size the catalog records for one replica (0 if it is gone).
pub(crate) async fn size_of(c: &mut PgConnection, replica_id: Uuid) -> Result<i64, OpError> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT size_bytes FROM replicas WHERE replica_id = $1")
            .bind(replica_id)
            .fetch_optional(c)
            .await?
            .unwrap_or(0),
    )
}

/// (replica number, resource name) of the good replicas of the object at `path`, by number.
pub(crate) async fn good_on_path(
    c: &mut PgConnection,
    path: &str,
) -> Result<Vec<(i32, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_num, res.name FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path || '/' || d.name = $1 AND r.status = 'good' ORDER BY r.replica_num",
    )
    .bind(path)
    .fetch_all(c)
    .await?)
}

/// (replica number, resource name, the object's legacy data id or 0) of a replica.
pub(crate) async fn number_resource_data_id(
    c: &mut PgConnection,
    replica_id: Uuid,
) -> Result<Option<(i32, String, i64)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_num, res.name, COALESCE(d.legacy_id, 0)::bigint \
         FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id WHERE r.replica_id = $1",
    )
    .bind(replica_id)
    .fetch_optional(c)
    .await?)
}

/// A replica's checksum in iRODS form (`sha2:<base64>`), if it has one.
pub(crate) async fn irods_checksum(
    c: &mut PgConnection,
    replica_id: Uuid,
) -> Result<Option<String>, OpError> {
    Ok(sqlx::query_scalar::<_, Option<String>>(
        "SELECT irods_checksum(checksum) FROM replicas WHERE replica_id = $1",
    )
    .bind(replica_id)
    .fetch_optional(c)
    .await?
    .flatten())
}

/// The replica a wire open uses.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct OpenTarget {
    pub object_id: Uuid,
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
    pub size_bytes: i64,
}

/// The replica `replica` of object `name` in `coll_id`, or without one its best replica
/// (good first, then by number).
pub(crate) async fn open_target(
    c: &mut PgConnection,
    coll_id: Uuid,
    name: &str,
    replica: Option<Uuid>,
) -> Result<Option<OpenTarget>, OpError> {
    Ok(sqlx::query_as(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url, r.size_bytes \
         FROM data_objects d \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 AND ($3::uuid IS NULL OR r.replica_id = $3) \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(name)
    .bind(replica)
    .fetch_optional(c)
    .await?)
}

/// Insert a `good` replica for a file already in the vault (`ireg`).
pub(crate) async fn insert_registered(
    c: &mut PgConnection,
    object_id: Uuid,
    resource_id: Uuid,
    replica_num: i32,
    physical_path: &str,
    size_bytes: i64,
    checksum: Option<&str>,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO replicas \
         (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, checksum, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(object_id)
    .bind(resource_id)
    .bind(replica_num)
    .bind(physical_path)
    .bind(size_bytes)
    .bind(checksum)
    .bind(rods_core::ReplicaStatus::Good)
    .execute(c)
    .await?;
    Ok(())
}

/// The good replica to restore from archive: `(replica_id, physical_path, mover_url)` of
/// the one on the resource `resource`, or else preferring S3.
pub(crate) async fn restore_source(
    c: &mut PgConnection,
    object_id: Uuid,
    resource: Option<&str>,
) -> Result<Option<(Uuid, String, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT r.replica_id, r.physical_path, res.mover_url \
         FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1 AND r.status = 'good' AND ($2::text IS NULL OR res.name = $2) \
         ORDER BY (res.kind = 's3') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(object_id)
    .bind(resource)
    .fetch_optional(c)
    .await?)
}
