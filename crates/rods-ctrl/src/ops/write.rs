//! The write lifecycle (design section 6.2): `begin` before data moves, `commit` once the
//! mover has finalized it, `abandon` when it fails.
//!
//! Used by the wire protocol (DATA_OBJ_OPEN/CREATE/PUT, via `OpenFile`), the internal RPC
//! (`write_object`, `copy_object`) and the HTTP API (`initiate_upload`/`complete_upload`,
//! via `resume`, and `POST /v1/objects/copy`).

use rods_core::{PermissionLevel, ReplicaStatus, TargetKind};
use uuid::Uuid;

use super::{collection, require_permission};
use crate::catalog::{acls, collections, objects, replicas, resources};
use crate::ctx::{ChecksumForm, CopyPostPep, InheritAcl, LeafPick, OpCtx, Overwrite, PepRescName, PhysPath};
use crate::error::OpError;
use crate::mover::{self, ReplicaLoc, Written};
use crate::path::LogicalPath;
use crate::pep::PepId;
use crate::AppState;

/// What the data of a write comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// A client or a rule sends it.
    Write,
    /// `ops::copy` streams it from another replica with `Mover::copy`, which prepares the
    /// file itself. A new replica gets `Profile::copy_replica` and the copy's post-PEP.
    Copy,
}

pub(crate) struct WriteReq {
    pub path: LogicalPath,
    pub purpose: Purpose,
    /// Resource for a new replica (`destRescName`); see `Profile::leaf`.
    pub resource: Option<String>,
    /// The request creates the object (DATA_OBJ_CREATE, `O_CREAT`): selects
    /// `pep_api_data_obj_create_pre` over `acPreprocForDataObjOpen`. A missing object is
    /// created either way, as today.
    pub create: bool,
    /// Empty an existing replica before the data arrives (`O_TRUNC`, DATA_OBJ_CREATE). A new
    /// replica always starts as an empty file.
    pub truncate: bool,
    /// Create missing parent collections (the internal RPC); otherwise a missing
    /// collection is `NotFound`.
    pub parents: bool,
    /// Wire `openFlags`, for the pre-PEP context.
    pub open_flags: i32,
    /// `NewReplica` only: replace an existing object (`iput -f`); without it an existing
    /// object is `AlreadyExists`.
    pub force: bool,
    /// The size the client announces, for the quota check.
    pub size_hint: u64,
}

/// Plain data: what `commit` and `abandon` need, kept in an `OpenFile` between calls.
#[derive(Clone, Debug)]
pub(crate) struct WriteHandle {
    pub object_id: Uuid,
    pub replica: ReplicaLoc,
    pub resource_id: Uuid,
    pub path: LogicalPath,
    pub purpose: Purpose,
    /// The size the replica has now (0 if new or truncated).
    pub size: u64,
    /// The resource name the post-PEPs see (`Profile::pep_resc_name`).
    pub pep_resc_name: String,
    pub created_object: bool,
    pub was_truncated: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct WriteOut {
    /// The committed size and sha256 (hex), from the mover's receipt.
    pub bytes: u64,
    pub sha256_hex: String,
}

/// Authorise a write and prepare its replica, by the profile's `Overwrite`:
///
/// * `InPlace` (wire, internal): an existing object's first good replica (`ModifyObject`),
///   emptied if `truncate`, or a new object and replica (`CreateObject` on the
///   collection) whose empty file is created on the mover before any data is sent.
/// * `NewReplica` (HTTP): always a new `intermediate` replica, the client writes it
///   through the mover itself; an existing object needs `force` and `ModifyObject`, and its
///   replicas are `write_locked` until `commit` or `abandon`. Quota and lock checks per
///   profile.
pub(crate) async fn begin(ctx: &OpCtx<'_>, req: WriteReq) -> Result<WriteHandle, OpError> {
    let pep = if req.create { PepId::ApiDataObjCreatePre } else { PepId::AcPreprocForDataObjOpen };
    ctx.pre(pep, |p| {
        p.obj_path = req.path.to_string();
        p.open_flags = req.open_flags;
        p.write_flag = 1;
    })
    .await?;

    let Some((coll_path, name)) = req.path.split() else {
        return Err(OpError::Invalid("cannot write to the root collection".into()));
    };
    let coll_id = if req.parents {
        collection::create(ctx, collection::CreateReq { path: coll_path.clone(), parents: true }).await?
    } else {
        collections::find_id(&mut *ctx.state.pool.acquire().await?, &coll_path)
            .await?
            .ok_or_else(|| OpError::NotFound(coll_path.to_string()))?
    };
    match ctx.profile.overwrite {
        Overwrite::InPlace => begin_in_place(ctx, &req, &coll_path, coll_id, name).await,
        Overwrite::NewReplica => begin_new_replica(ctx, &req, &coll_path, coll_id, name).await,
    }
}

fn requested_resc(req: &WriteReq) -> String {
    req.resource.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "irodsResc".into())
}

async fn begin_in_place(
    ctx: &OpCtx<'_>,
    req: &WriteReq,
    coll_path: &LogicalPath,
    coll_id: Uuid,
    name: &str,
) -> Result<WriteHandle, OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    if let Some(t) = replicas::write_target(&mut c, coll_id, name).await? {
        require_permission(ctx, &mut c, TargetKind::Object, t.object_id, PermissionLevel::ModifyObject).await?;
        if ctx.profile.locks && replicas::is_locked(&mut c, t.object_id).await? {
            return Err(OpError::Locked);
        }
        drop(c);
        let h = WriteHandle {
            object_id: t.object_id,
            replica: ReplicaLoc { replica_id: t.replica_id, physical_path: t.physical_path, mover_url: t.mover_url },
            resource_id: t.resource_id,
            path: req.path.clone(),
            purpose: req.purpose,
            size: if req.truncate { 0 } else { t.size_bytes.max(0) as u64 },
            pep_resc_name: match ctx.profile.pep_resc_name {
                PepRescName::Requested => requested_resc(req),
                PepRescName::Actual => t.resc_name,
            },
            created_object: false,
            was_truncated: req.truncate,
        };
        check_quota(ctx, coll_path, false, req.size_hint).await?;
        if req.truncate {
            // The replica keeps its old contents if this fails, so nothing to undo.
            ctx.state.mover.truncate(&h.replica, 0).await.map_err(OpError::Mover)?;
        }
        return Ok(h);
    }

    require_permission(ctx, &mut c, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
    drop(c);
    let leaf = pick_leaf(ctx, req.resource.as_deref()).await?;
    check_quota(ctx, coll_path, true, req.size_hint).await?;
    let h = create_replica(ctx, req, coll_path, coll_id, name, None, leaf).await?;
    if req.purpose == Purpose::Copy {
        return Ok(h);
    }
    // Create the empty file before any data is sent: the mover then hashes the upload as it
    // arrives instead of re-reading it at finalize.
    if let Err(e) = ctx.state.mover.truncate(&h.replica, 0).await {
        abandon(ctx, &h).await;
        return Err(OpError::Mover(e));
    }
    Ok(h)
}

async fn begin_new_replica(
    ctx: &OpCtx<'_>,
    req: &WriteReq,
    coll_path: &LogicalPath,
    coll_id: Uuid,
    name: &str,
) -> Result<WriteHandle, OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    let existing = objects::find_id(&mut c, coll_id, name).await?;
    match existing {
        Some(id) if req.force => {
            require_permission(ctx, &mut c, TargetKind::Object, id, PermissionLevel::ModifyObject).await?;
        }
        Some(_) => {
            require_permission(ctx, &mut c, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
            return Err(OpError::AlreadyExists(format!("data object {} (use -f to overwrite)", req.path)));
        }
        None => {
            require_permission(ctx, &mut c, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
        }
    }
    drop(c);
    let leaf = pick_leaf(ctx, req.resource.as_deref()).await?;
    check_quota(ctx, coll_path, existing.is_none(), req.size_hint).await?;
    if let Some(id) = existing {
        if ctx.profile.locks && replicas::is_locked(&mut *ctx.state.pool.acquire().await?, id).await? {
            return Err(OpError::Locked);
        }
    }
    create_replica(ctx, req, coll_path, coll_id, name, existing, leaf).await
}

/// Refuse a write that would take a monitored collection over its logical quota: one more
/// object if `new_object`, `size_hint` more bytes (0 when the size is not known up front,
/// as on the wire; the counters still follow the committed size).
async fn check_quota(ctx: &OpCtx<'_>, coll_path: &LogicalPath, new_object: bool, size_hint: u64) -> Result<(), OpError> {
    if !ctx.profile.quota {
        return Ok(());
    }
    crate::quota::check_logical_quota_for_write(
        &ctx.state.pool,
        coll_path.as_str(),
        i64::from(new_object),
        i64::try_from(size_hint).unwrap_or(i64::MAX),
    )
    .await?;
    Ok(())
}

/// The resource a new replica goes to (`Profile::leaf`).
async fn pick_leaf(ctx: &OpCtx<'_>, hint: Option<&str>) -> Result<resources::Leaf, OpError> {
    match ctx.profile.leaf {
        LeafPick::FirstUp => resources::pick_leaf(&mut *ctx.state.pool.acquire().await?, hint)
            .await?
            .ok_or_else(|| OpError::Internal(sqlx::Error::RowNotFound.into())),
        LeafPick::Hierarchy => {
            let n = crate::resc::resolve_upload_leaf(ctx.state, hint).await?;
            Ok(resources::Leaf { resource_id: n.resource_id, name: n.name, mover_url: n.mover_url })
        }
    }
}

/// One transaction: the new object (unless `existing`) and its new replica, with the
/// profile's replica status, physical path and ACL inheritance. The replicas of an
/// `existing` object are `write_locked` meanwhile.
async fn create_replica(
    ctx: &OpCtx<'_>,
    req: &WriteReq,
    coll_path: &LogicalPath,
    coll_id: Uuid,
    name: &str,
    existing: Option<Uuid>,
    leaf: resources::Leaf,
) -> Result<WriteHandle, OpError> {
    let replica_id = Uuid::new_v4();
    let physical_path = physical_path(ctx, coll_path, name);
    let mut tx = ctx.state.pool.begin().await?;
    let (object_id, replica_num) = match existing {
        Some(id) => {
            replicas::set_status_all(&mut tx, id, ReplicaStatus::WriteLocked).await?;
            (id, replicas::next_num(&mut tx, id).await?)
        }
        None => {
            let id = Uuid::new_v4();
            objects::insert(&mut tx, id, coll_id, name, ctx.claims.principal_id).await?;
            match ctx.profile.inherit_acl {
                InheritAcl::Always => acls::copy_from_collection(&mut tx, coll_id, id).await?,
                InheritAcl::ByFlag => acls::inherit_from_collection(&mut tx, coll_id, TargetKind::Object, id).await?,
            }
            (id, 0)
        }
    };
    let status = match req.purpose {
        Purpose::Write => ctx.profile.new_replica,
        Purpose::Copy => ctx.profile.copy_replica,
    };
    replicas::insert(&mut tx, replica_id, object_id, leaf.resource_id, replica_num, &physical_path, status).await?;
    tx.commit().await?;
    Ok(WriteHandle {
        object_id,
        replica: ReplicaLoc { replica_id, physical_path, mover_url: leaf.mover_url },
        resource_id: leaf.resource_id,
        path: req.path.clone(),
        purpose: req.purpose,
        size: 0,
        pep_resc_name: match ctx.profile.pep_resc_name {
            PepRescName::Requested => requested_resc(req),
            PepRescName::Actual => leaf.name,
        },
        created_object: existing.is_none(),
        was_truncated: true,
    })
}

/// Rebuild the handle of a write in flight from its replica id (the HTTP client's
/// `complete_upload`): the replica must still be `intermediate`, and the caller needs
/// `ModifyObject` on the object.
pub(crate) async fn resume(ctx: &OpCtx<'_>, replica_id: Uuid) -> Result<WriteHandle, OpError> {
    let mut c = ctx.state.pool.acquire().await?;
    let r = replicas::in_flight(&mut c, replica_id)
        .await?
        .ok_or_else(|| OpError::NotFound("intermediate replica".into()))?;
    require_permission(ctx, &mut c, TargetKind::Object, r.object_id, PermissionLevel::ModifyObject).await?;
    let path = LogicalPath::parse(&r.coll_path)?.join(&r.name);
    Ok(WriteHandle {
        object_id: r.object_id,
        replica: ReplicaLoc { replica_id, physical_path: r.physical_path, mover_url: r.mover_url },
        resource_id: r.resource_id,
        path,
        purpose: Purpose::Write,
        size: 0,
        pep_resc_name: r.resc_name,
        created_object: false,
        was_truncated: true,
    })
}

/// Record data the mover has finalized (`written` comes from its signed receipt), then
/// the profile's side effects: outbox row, quota counters, post-PEPs, replication fan-out.
/// With `verify` (`iput -K`), a checksum that differs is `ChecksumMismatch`, reported after
/// the write is committed, as iRODS does.
pub(crate) async fn commit(
    ctx: &OpCtx<'_>,
    h: &WriteHandle,
    written: &Written,
    verify: Option<&str>,
) -> Result<WriteOut, OpError> {
    let irods_checksum = written.irods_checksum();
    let stored = match ctx.profile.checksum_form {
        ChecksumForm::Irods => irods_checksum.clone(),
        ChecksumForm::Hex => written.sha256_hex.clone(),
    };
    let mut tx = ctx.state.pool.begin().await?;
    // What the object held before this write, for the quota counters: the replica's own
    // recorded size (in place; the catalog still has it), or the largest replica this
    // write replaces.
    let (old_size, replaced_old) = match ctx.profile.overwrite {
        Overwrite::InPlace => {
            let old = replicas::size_of(&mut tx, h.replica.replica_id).await?;
            replicas::commit(&mut tx, h.replica.replica_id, written.bytes as i64, &stored).await?;
            // The other replicas still hold the old data (iRODS marks them stale too).
            replicas::set_siblings_status(&mut tx, h.object_id, h.replica.replica_id, ReplicaStatus::Good, ReplicaStatus::Stale)
                .await?;
            objects::touch(&mut tx, h.object_id).await?;
            (old, !h.created_object)
        }
        Overwrite::NewReplica => {
            let old = replicas::max_sibling_size(&mut tx, h.object_id, h.replica.replica_id, ReplicaStatus::WriteLocked).await?;
            if !replicas::commit_intermediate(&mut tx, h.replica.replica_id, written.bytes as i64, &stored).await? {
                return Err(OpError::NotFound("intermediate replica".into()));
            }
            // The replicas this write replaces.
            let replaced = replicas::set_siblings_status(
                &mut tx,
                h.object_id,
                h.replica.replica_id,
                ReplicaStatus::WriteLocked,
                ReplicaStatus::Stale,
            )
            .await?;
            (old, replaced > 0)
        }
    };
    if ctx.profile.outbox {
        let payload = serde_json::json!({
            "replica_id": h.replica.replica_id,
            "physical_path": h.replica.physical_path,
            "bytes_written": written.bytes,
            "sha256": written.sha256_hex,
            "actor": ctx.claims.username,
        });
        crate::catalog::outbox(&mut tx, "object.put", payload).await?;
    }
    tx.commit().await?;

    if ctx.profile.quota {
        if let Some(coll) = h.path.parent() {
            crate::best_effort::log_and_continue(
                crate::quota::record_logical_quota_delta(
                    &ctx.state.pool,
                    coll.as_str(),
                    i64::from(!replaced_old),
                    written.bytes as i64 - old_size,
                )
                .await,
                "logical quota counter update",
            );
        }
    }

    let fill = |p: &mut crate::pep::PepContext| {
        p.obj_path = h.path.to_string();
        p.physical_path = h.replica.physical_path.clone();
        p.resc_name = h.pep_resc_name.clone();
        p.data_size = written.bytes as i64;
    };
    match (h.purpose, ctx.profile.copy_post_pep) {
        (Purpose::Copy, CopyPostPep::AcPostProcForCopy) => {
            ctx.post(PepId::AcPostProcForCopy, |p| {
                p.obj_path = h.path.to_string();
                p.data_size = written.bytes as i64;
            })
            .await;
        }
        _ => {
            if h.purpose == Purpose::Write && ctx.profile.put_post_pep {
                ctx.post(PepId::AcPostProcForPut, fill).await;
            }
            // iRODS fires pep_resource_modified_post for every finished write, rule writes
            // included (Yoda ingests yoda-metadata.json and schedules revisions there). It
            // completes before the write returns.
            ctx.post(PepId::ResourceModifiedPost, fill).await;
        }
    }

    if ctx.profile.fanout {
        // Synchronous replication when the replica's leaf sits under a `replication` resource.
        for leaf in crate::resc::find_replication_targets(ctx.state, h.resource_id).await? {
            super::replica::replicate_to_leaf(ctx.state, h.object_id, &leaf, &ctx.claims.username, false).await?;
        }
    }

    if let Some(want) = verify.filter(|w| !w.is_empty()) {
        if want != irods_checksum {
            return Err(OpError::ChecksumMismatch);
        }
    }
    Ok(WriteOut { bytes: written.bytes, sha256_hex: written.sha256_hex.clone() })
}

/// Undo a failed write. `InPlace`: remove what `begin` created, or mark the existing
/// replica stale. `NewReplica`: drop the new replica and its file, give the old replicas
/// back their `good` status, and drop an object that has no replica left. Logs, never fails.
pub(crate) async fn abandon(ctx: &OpCtx<'_>, h: &WriteHandle) {
    match ctx.profile.overwrite {
        Overwrite::InPlace => abandon_replica(ctx.state, h.object_id, &h.replica, h.created_object).await,
        Overwrite::NewReplica => {
            mover::delete_quietly(&*ctx.state.mover, &h.replica).await;
            let res: Result<(), OpError> = async {
                let mut tx = ctx.state.pool.begin().await?;
                replicas::delete(&mut tx, h.replica.replica_id).await?;
                replicas::set_siblings_status(&mut tx, h.object_id, h.replica.replica_id, ReplicaStatus::WriteLocked, ReplicaStatus::Good)
                    .await?;
                objects::delete_if_empty(&mut tx, h.object_id).await?;
                tx.commit().await?;
                Ok(())
            }
            .await;
            if let Err(e) = res {
                tracing::warn!(replica = %h.replica.replica_id, error = %e, "could not clean up after a failed write");
            }
        }
    }
}

/// The vault-relative path of a new replica.
fn physical_path(ctx: &OpCtx<'_>, coll: &LogicalPath, name: &str) -> String {
    let coll = coll.as_str();
    let rel = match ctx.profile.physical_path {
        PhysPath::WithZone => coll.trim_start_matches('/').to_string(),
        PhysPath::WithoutZone => coll
            .trim_start_matches(&format!("/{}/", ctx.state.zone_name))
            .trim_start_matches('/')
            .to_string(),
    };
    format!("{rel}/{name}")
}

/// Undo the catalog side of a failed write. A destination created for this write is removed
/// (catalog rows and any partial file); an existing replica whose old contents were already
/// truncated is marked stale so nobody reads it as good data. Best effort: failures are
/// logged, because the caller is already reporting the write's own error.
///
/// For the paths that do not have a `WriteHandle` yet (the wire and HTTP copies, and a wire
/// close, which marks even a new replica stale).
pub(crate) async fn abandon_replica(state: &AppState, object_id: Uuid, loc: &ReplicaLoc, created: bool) {
    let mut c = match state.pool.acquire().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(object = %object_id, error = %e, "could not clean up after a failed write");
            return;
        }
    };
    if created {
        if let Err(e) = objects::delete(&mut c, object_id).await {
            tracing::warn!(object = %object_id, error = %e, "could not remove the catalog entry of a failed write");
        }
        mover::delete_quietly(&*state.mover, loc).await;
    } else if let Err(e) = replicas::set_status(&mut c, loc.replica_id, ReplicaStatus::Stale).await {
        tracing::warn!(replica = %loc.replica_id, error = %e, "could not mark the replica of a failed write stale");
    }
}
