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
use crate::ctx::OpCtx;
use crate::error::{code, OpError};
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
    /// file itself. `acPostProcForCopy` fires after it.
    Copy,
}

pub(crate) struct WriteReq {
    pub path: LogicalPath,
    pub purpose: Purpose,
    /// Resource for a new replica (`destRescName`); see `pick_leaf`.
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
    /// Replace an existing object (`iput -f`); without it an existing object is
    /// `AlreadyExists`. The wire and the internal RPC always pass it, as their opens do.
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
    /// The resource name the post-PEPs see: the root of the replica's hierarchy, as iRODS
    /// reports `$rescName`.
    pub pep_resc_name: String,
    pub created_object: bool,
    pub was_truncated: bool,
    /// The status an existing replica had before `begin` made it `intermediate`, for
    /// `release`; `None` for a replica this write created.
    pub prior_status: Option<ReplicaStatus>,
}

#[derive(Clone, Debug)]
pub(crate) struct WriteOut {
    /// The committed size and sha256 (hex), from the mover's receipt.
    pub bytes: u64,
    pub sha256_hex: String,
}

/// Authorise a write and prepare its replica, in place as in iRODS (decision D1):
///
/// * An existing object (`force` and `ModifyObject`): its first good replica becomes
///   `intermediate` and is emptied if `truncate`; its other good replicas are
///   `write_locked` until `commit` (then `stale`), `abandon` or `release`.
/// * A new object (`CreateObject` on the collection): a new object and replica with
///   `intermediate` status, whose empty file is created on the mover before any data is
///   sent (the client's or the rule's).
///
/// Locked objects and writes over a logical quota are refused.
pub(crate) async fn begin(ctx: &OpCtx<'_>, req: WriteReq) -> Result<WriteHandle, OpError> {
    let pep = if req.create {
        PepId::ApiDataObjCreatePre
    } else {
        PepId::AcPreprocForDataObjOpen
    };
    ctx.pre(pep, |p| {
        p.obj_path = req.path.to_string();
        p.open_flags = req.open_flags;
        p.write_flag = 1;
    })
    .await?;

    let Some((coll_path, name)) = req.path.split() else {
        return Err(OpError::Invalid(
            "cannot write to the root collection".into(),
        ));
    };
    let coll_id = if req.parents {
        collection::create(
            ctx,
            collection::CreateReq {
                path: coll_path.clone(),
                parents: true,
            },
        )
        .await?
    } else {
        collections::find_id(&mut *ctx.state.pool.acquire().await?, &coll_path)
            .await?
            .ok_or_else(|| OpError::NotFound(coll_path.to_string()))?
    };
    begin_in_place(ctx, &req, &coll_path, coll_id, name).await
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
        if !req.force {
            require_permission(
                ctx,
                &mut c,
                TargetKind::Collection,
                coll_id,
                PermissionLevel::CreateObject,
            )
            .await?;
            return Err(OpError::AlreadyExists(format!(
                "data object {} (use -f to overwrite)",
                req.path
            )));
        }
        require_permission(
            ctx,
            &mut c,
            TargetKind::Object,
            t.object_id,
            PermissionLevel::ModifyObject,
        )
        .await?;
        if replicas::is_locked(&mut c, t.object_id).await? {
            return Err(OpError::Locked);
        }
        drop(c);
        let h = WriteHandle {
            object_id: t.object_id,
            replica: ReplicaLoc {
                replica_id: t.replica_id,
                physical_path: t.physical_path,
                mover_url: t.mover_url,
            },
            resource_id: t.resource_id,
            path: req.path.clone(),
            purpose: req.purpose,
            size: if req.truncate {
                0
            } else {
                t.size_bytes.max(0) as u64
            },
            pep_resc_name: crate::resc::root_name(ctx.state, t.resource_id).await?,
            created_object: false,
            was_truncated: req.truncate,
            prior_status: Some(t.status),
        };
        check_quota(ctx, coll_path, false, req.size_hint).await?;
        claim(ctx, &h).await?;
        if req.truncate {
            if let Err(e) = ctx.state.mover.truncate(&h.replica, 0).await {
                // The replica keeps its old contents, so it goes back to what it was.
                release(ctx.state, &h).await;
                return Err(OpError::Mover(e));
            }
        }
        return Ok(h);
    }

    require_permission(
        ctx,
        &mut c,
        TargetKind::Collection,
        coll_id,
        PermissionLevel::CreateObject,
    )
    .await?;
    drop(c);
    let leaf = pick_leaf(ctx, req.resource.as_deref()).await?;
    check_quota(ctx, coll_path, true, req.size_hint).await?;
    let h = create_replica(ctx, req, coll_path, coll_id, name, leaf).await?;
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

/// Refuse a write that would take a monitored collection over its logical quota: one more
/// object if `new_object`, `size_hint` more bytes (0 when the size is not known up front,
/// as on the wire; the counters still follow the committed size).
async fn check_quota(
    ctx: &OpCtx<'_>,
    coll_path: &LogicalPath,
    new_object: bool,
    size_hint: u64,
) -> Result<(), OpError> {
    crate::quota::check_logical_quota_for_write(
        &ctx.state.pool,
        coll_path.as_str(),
        i64::from(new_object),
        i64::try_from(size_hint).unwrap_or(i64::MAX),
    )
    .await?;
    Ok(())
}

/// The resource a new replica goes to: an `up` leaf under the requested resource, resolved
/// through the composable hierarchy as iRODS does, or under the first `up` root by name.
/// An unknown resource is `SYS_RESC_DOES_NOT_EXIST`.
async fn pick_leaf(ctx: &OpCtx<'_>, hint: Option<&str>) -> Result<resources::Leaf, OpError> {
    let hint = hint.filter(|s| !s.is_empty());
    let n = crate::resc::resolve_upload_leaf(ctx.state, hint)
        .await
        .map_err(|e| match (OpError::from(e), hint) {
            (OpError::NotFound(m), Some(_)) => OpError::irods(code::SYS_RESC_DOES_NOT_EXIST, m),
            (e, _) => e,
        })?;
    Ok(resources::Leaf {
        resource_id: n.resource_id,
        name: n.name,
        mover_url: n.mover_url,
    })
}

/// One transaction: the new object and its first `intermediate` replica, and the
/// collection's ACLs if it has the inheritance flag.
async fn create_replica(
    ctx: &OpCtx<'_>,
    req: &WriteReq,
    coll_path: &LogicalPath,
    coll_id: Uuid,
    name: &str,
    leaf: resources::Leaf,
) -> Result<WriteHandle, OpError> {
    let replica_id = Uuid::new_v4();
    let physical_path = physical_path(ctx, coll_path, name);
    let mut tx = ctx.state.pool.begin().await?;
    let (object_id, replica_num) = (Uuid::new_v4(), 0);
    objects::insert(&mut tx, object_id, coll_id, name, ctx.claims.principal_id).await?;
    acls::inherit_from_collection(&mut tx, coll_id, TargetKind::Object, object_id).await?;
    // `intermediate` while the data is in flight, as in iRODS.
    replicas::insert(
        &mut tx,
        replica_id,
        object_id,
        leaf.resource_id,
        replica_num,
        &physical_path,
        ReplicaStatus::Intermediate,
    )
    .await?;
    tx.commit().await?;
    Ok(WriteHandle {
        object_id,
        replica: ReplicaLoc {
            replica_id,
            physical_path,
            mover_url: leaf.mover_url,
        },
        resource_id: leaf.resource_id,
        path: req.path.clone(),
        purpose: req.purpose,
        size: 0,
        pep_resc_name: crate::resc::root_name(ctx.state, leaf.resource_id).await?,
        created_object: true,
        was_truncated: true,
        prior_status: None,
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
    require_permission(
        ctx,
        &mut c,
        TargetKind::Object,
        r.object_id,
        PermissionLevel::ModifyObject,
    )
    .await?;
    let path = LogicalPath::parse(&r.coll_path)?.join(&r.name);
    Ok(WriteHandle {
        object_id: r.object_id,
        replica: ReplicaLoc {
            replica_id,
            physical_path: r.physical_path,
            mover_url: r.mover_url,
        },
        resource_id: r.resource_id,
        path,
        purpose: Purpose::Write,
        size: 0,
        pep_resc_name: crate::resc::root_name(ctx.state, r.resource_id).await?,
        created_object: r.fresh,
        was_truncated: true,
        prior_status: None,
    })
}

/// Record data the mover has finalized (`written` comes from its signed receipt), then
/// the side effects: outbox row, quota counters, post-PEPs, replication fan-out.
/// With `verify` (`iput -K`), a checksum that differs is `ChecksumMismatch`, reported after
/// the write is committed, as iRODS does.
pub(crate) async fn commit(
    ctx: &OpCtx<'_>,
    h: &WriteHandle,
    written: &Written,
    verify: Option<&str>,
) -> Result<WriteOut, OpError> {
    // Stored in iRODS `sha2:<base64>` form, whichever front end wrote it.
    let irods_checksum = written.irods_checksum();
    let mut tx = ctx.state.pool.begin().await?;
    // What the object held before this write, for the quota counters: the replica's own
    // recorded size (the catalog still has it).
    let old_size = replicas::size_of(&mut tx, h.replica.replica_id).await?;
    replicas::commit(
        &mut tx,
        h.replica.replica_id,
        written.bytes as i64,
        &irods_checksum,
    )
    .await?;
    // The other replicas still hold the old data: stale, as in iRODS.
    for from in [ReplicaStatus::Good, ReplicaStatus::WriteLocked] {
        replicas::set_siblings_status(
            &mut tx,
            h.object_id,
            h.replica.replica_id,
            from,
            ReplicaStatus::Stale,
        )
        .await?;
    }
    objects::touch(&mut tx, h.object_id).await?;
    let payload = serde_json::json!({
        "replica_id": h.replica.replica_id,
        "physical_path": h.replica.physical_path,
        "bytes_written": written.bytes,
        "sha256": written.sha256_hex,
        "actor": ctx.claims.username,
    });
    crate::catalog::outbox(&mut tx, "object.put", payload).await?;
    // The quota check that holds: in this transaction, on the committed size.
    if let Some(coll) = h.path.parent() {
        let delta = (i64::from(h.created_object), written.bytes as i64 - old_size);
        if let Err(e) =
            crate::quota::apply_logical_quota_delta(&mut tx, coll.as_str(), delta.0, delta.1).await
        {
            drop(tx);
            abandon(ctx, h).await;
            return Err(e.into());
        }
    }
    tx.commit().await?;

    let fill = |p: &mut crate::pep::PepContext| {
        p.obj_path = h.path.to_string();
        p.physical_path = h.replica.physical_path.clone();
        p.resc_name = h.pep_resc_name.clone();
        p.data_size = written.bytes as i64;
    };
    // As in iRODS: `acPostProcForPut` after a write, `acPostProcForCopy` after a copy, then
    // `pep_resource_modified_post` for every finished write, rule writes included (Yoda
    // ingests yoda-metadata.json and schedules revisions there). They complete before the
    // write returns.
    match h.purpose {
        Purpose::Write => ctx.post(PepId::AcPostProcForPut, fill).await,
        Purpose::Copy => ctx.post(PepId::AcPostProcForCopy, fill).await,
    }
    ctx.post(PepId::ResourceModifiedPost, fill).await;

    // Synchronous replication when the replica's leaf sits under a `replication` resource.
    for leaf in crate::resc::find_replication_targets(ctx.state, h.resource_id).await? {
        super::replica::replicate_to_leaf(
            ctx.state,
            h.object_id,
            &leaf,
            &ctx.claims.username,
            false,
        )
        .await?;
    }

    if let Some(want) = verify.filter(|w| !w.is_empty()) {
        if want != irods_checksum {
            return Err(OpError::ChecksumMismatch);
        }
    }
    Ok(WriteOut {
        bytes: written.bytes,
        sha256_hex: written.sha256_hex.clone(),
    })
}

/// Undo a failed write: remove what `begin` created, or mark the existing replica stale
/// (its data may be half written) and give its siblings back their `good` status. Logs,
/// never fails.
pub(crate) async fn abandon(ctx: &OpCtx<'_>, h: &WriteHandle) {
    abandon_replica(ctx.state, h.object_id, &h.replica, h.created_object).await
}

/// End a write that wrote nothing (a wire descriptor opened for writing and closed
/// unchanged, or a truncate that failed): the replica and its siblings get back the
/// status they had before `begin`. A replica the write created is left to `abandon`.
pub(crate) async fn release(state: &AppState, h: &WriteHandle) {
    let Some(prior) = h.prior_status else {
        return;
    };
    let res: Result<(), OpError> = async {
        let mut tx = state.pool.begin().await?;
        replicas::set_status(&mut tx, h.replica.replica_id, prior).await?;
        replicas::set_siblings_status(
            &mut tx,
            h.object_id,
            h.replica.replica_id,
            ReplicaStatus::WriteLocked,
            ReplicaStatus::Good,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    crate::best_effort::log_and_continue(res, "release an unchanged replica");
}

/// Make an existing replica the target of a write: `intermediate`, with its good siblings
/// `write_locked`, in one transaction on the object's row so two writers cannot both
/// claim it (the second one is `Locked`).
async fn claim(ctx: &OpCtx<'_>, h: &WriteHandle) -> Result<(), OpError> {
    let mut tx = ctx.state.pool.begin().await?;
    if !objects::lock(&mut tx, h.object_id).await? {
        return Err(OpError::NotFound(format!("data object {}", h.path)));
    }
    if replicas::is_locked(&mut tx, h.object_id).await? {
        return Err(OpError::Locked);
    }
    replicas::set_status(&mut tx, h.replica.replica_id, ReplicaStatus::Intermediate).await?;
    replicas::set_siblings_status(
        &mut tx,
        h.object_id,
        h.replica.replica_id,
        ReplicaStatus::Good,
        ReplicaStatus::WriteLocked,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The vault-relative path of a new replica.
fn physical_path(ctx: &OpCtx<'_>, coll: &LogicalPath, name: &str) -> String {
    let coll = coll.as_str();
    // Without the `/<zone>/` prefix: `home/alice/x`.
    let rel = coll
        .trim_start_matches(&format!("/{}/", ctx.state.zone_name))
        .trim_start_matches('/');
    format!("{rel}/{name}")
}

/// Undo the catalog side of a failed write. A destination created for this write is removed
/// (catalog rows and any partial file); an existing replica whose old contents were already
/// truncated is marked stale so nobody reads it as good data. Best effort: failures are
/// logged, because the caller is already reporting the write's own error.
///
/// For the paths that do not have a `WriteHandle` yet (the wire and HTTP copies, and a wire
/// close, which marks even a new replica stale).
pub(crate) async fn abandon_replica(
    state: &AppState,
    object_id: Uuid,
    loc: &ReplicaLoc,
    created: bool,
) {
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
    } else {
        if let Err(e) = replicas::set_status(&mut c, loc.replica_id, ReplicaStatus::Stale).await {
            tracing::warn!(replica = %loc.replica_id, error = %e, "could not mark the replica of a failed write stale");
        }
        // The siblings were not touched: they are good again.
        let restored = replicas::set_siblings_status(
            &mut c,
            object_id,
            loc.replica_id,
            ReplicaStatus::WriteLocked,
            ReplicaStatus::Good,
        )
        .await;
        crate::best_effort::log_and_continue(
            restored,
            "give the siblings of a failed write back their status",
        );
    }
}
