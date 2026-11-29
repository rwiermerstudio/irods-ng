//! The write lifecycle (design section 6.2): `begin` before data moves, `commit` once the
//! mover has finalized it, `abandon` when it fails.
//!
//! Used by the wire protocol (DATA_OBJ_OPEN/CREATE/PUT, via `OpenFile`) and the internal
//! RPC (`write_object`, `copy_object`). The HTTP upload joins in PR 6, with the quota,
//! lock, outbox and fan-out switches its profile turns on.

use rods_core::{PermissionLevel, ReplicaStatus, TargetKind};
use uuid::Uuid;

use super::{collection, require_permission};
use crate::catalog::{acls, collections, objects, replicas, resources};
use crate::ctx::{InheritAcl, OpCtx, Overwrite, PepRescName, PhysPath};
use crate::error::OpError;
use crate::mover::{self, ReplicaLoc, Written};
use crate::path::LogicalPath;
use crate::pep::PepId;
use crate::AppState;

pub(crate) struct WriteReq {
    pub path: LogicalPath,
    /// Resource for a new replica (`destRescName`); the first `up` resource otherwise.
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
}

/// Plain data: what `commit` and `abandon` need, kept in an `OpenFile` between calls.
#[derive(Clone, Debug)]
pub(crate) struct WriteHandle {
    pub object_id: Uuid,
    pub replica: ReplicaLoc,
    pub path: LogicalPath,
    /// The size the replica has now (0 if new or truncated).
    pub size: u64,
    /// The resource name the post-PEPs see (`Profile::pep_resc_name`).
    pub pep_resc_name: String,
    pub created_object: bool,
    pub was_truncated: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct WriteOut {
    /// The committed size, from the mover's receipt.
    pub bytes: u64,
}

/// Authorise a write and prepare its replica: an existing object's first good replica
/// (`ModifyObject`), or a new object and replica (`CreateObject` on the collection).
pub(crate) async fn begin(ctx: &OpCtx<'_>, req: WriteReq) -> Result<WriteHandle, OpError> {
    if ctx.profile.overwrite == Overwrite::NewReplica {
        return Err(OpError::Internal(anyhow::anyhow!(
            "write::begin does not implement Overwrite::NewReplica yet (the HTTP upload, PR 6)"
        )));
    }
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
    let requested_resc = || req.resource.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "irodsResc".into());

    let mut c = ctx.state.pool.acquire().await?;
    if let Some(t) = replicas::write_target(&mut c, coll_id, name).await? {
        require_permission(ctx, &mut c, TargetKind::Object, t.object_id, PermissionLevel::ModifyObject).await?;
        drop(c);
        let h = WriteHandle {
            object_id: t.object_id,
            replica: ReplicaLoc { replica_id: t.replica_id, physical_path: t.physical_path, mover_url: t.mover_url },
            path: req.path.clone(),
            size: if req.truncate { 0 } else { t.size_bytes.max(0) as u64 },
            pep_resc_name: match ctx.profile.pep_resc_name {
                PepRescName::Requested => requested_resc(),
                PepRescName::Actual => t.resc_name,
            },
            created_object: false,
            was_truncated: req.truncate,
        };
        if req.truncate {
            // The replica keeps its old contents if this fails, so nothing to undo.
            ctx.state.mover.truncate(&h.replica, 0).await.map_err(OpError::Mover)?;
        }
        return Ok(h);
    }

    require_permission(ctx, &mut c, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
    let leaf = resources::pick_leaf(&mut c, req.resource.as_deref())
        .await?
        .ok_or_else(|| OpError::Internal(sqlx::Error::RowNotFound.into()))?;
    drop(c);
    let object_id = Uuid::new_v4();
    let replica_id = Uuid::new_v4();
    let physical_path = physical_path(ctx, &coll_path, name);

    let mut tx = ctx.state.pool.begin().await?;
    objects::insert(&mut tx, object_id, coll_id, name, ctx.claims.principal_id).await?;
    replicas::insert(&mut tx, replica_id, object_id, leaf.resource_id, 0, &physical_path, ctx.profile.new_replica).await?;
    match ctx.profile.inherit_acl {
        InheritAcl::Always => acls::copy_from_collection(&mut tx, coll_id, object_id).await?,
        InheritAcl::ByFlag => acls::inherit_from_collection(&mut tx, coll_id, TargetKind::Object, object_id).await?,
    }
    tx.commit().await?;

    let h = WriteHandle {
        object_id,
        replica: ReplicaLoc { replica_id, physical_path, mover_url: leaf.mover_url },
        path: req.path.clone(),
        size: 0,
        pep_resc_name: match ctx.profile.pep_resc_name {
            PepRescName::Requested => requested_resc(),
            PepRescName::Actual => leaf.name,
        },
        created_object: true,
        was_truncated: true,
    };
    // Create the empty file before any data is sent: the mover then hashes the upload as it
    // arrives instead of re-reading it at finalize.
    if let Err(e) = ctx.state.mover.truncate(&h.replica, 0).await {
        abandon(ctx, &h).await;
        return Err(OpError::Mover(e));
    }
    Ok(h)
}

/// Record data the mover has finalized (`written` comes from its signed receipt) and fire
/// the post-PEPs. With `verify` (`iput -K`), a checksum that differs is
/// `ChecksumMismatch`, reported after the write is committed, as iRODS does.
pub(crate) async fn commit(
    ctx: &OpCtx<'_>,
    h: &WriteHandle,
    written: &Written,
    verify: Option<&str>,
) -> Result<WriteOut, OpError> {
    let checksum = written.irods_checksum();
    let mut tx = ctx.state.pool.begin().await?;
    replicas::commit(&mut tx, h.replica.replica_id, written.bytes as i64, &checksum).await?;
    objects::touch(&mut tx, h.object_id).await?;
    tx.commit().await?;

    let fill = |p: &mut crate::pep::PepContext| {
        p.obj_path = h.path.to_string();
        p.physical_path = h.replica.physical_path.clone();
        p.resc_name = h.pep_resc_name.clone();
        p.data_size = written.bytes as i64;
    };
    if ctx.profile.put_post_pep {
        ctx.post(PepId::AcPostProcForPut, fill).await;
    }
    // iRODS fires pep_resource_modified_post for every finished write, rule writes included
    // (Yoda ingests yoda-metadata.json and schedules revisions there). It completes before
    // the write returns.
    ctx.post(PepId::ResourceModifiedPost, fill).await;

    if let Some(want) = verify.filter(|w| !w.is_empty()) {
        if want != checksum {
            return Err(OpError::ChecksumMismatch);
        }
    }
    Ok(WriteOut { bytes: written.bytes })
}

/// Undo a failed write: remove what `begin` created, or mark the existing replica stale.
/// Logs, never fails.
pub(crate) async fn abandon(ctx: &OpCtx<'_>, h: &WriteHandle) {
    abandon_replica(ctx.state, h.object_id, &h.replica, h.created_object).await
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
