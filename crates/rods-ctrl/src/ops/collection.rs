//! `collection::create` and `collection::remove` (imkdir, irmdir/irm -r, msiCollCreate,
//! msiRmColl, `POST /v1/collections`).

use rods_core::{PermissionLevel, TargetKind};

use super::{require_permission, unlink};
use crate::catalog::{acls, collections};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;
use crate::pep::PepId;

pub(crate) struct CreateReq {
    pub path: LogicalPath,
    /// Create missing parents (`imkdir -p`). Without it a missing parent is `NotFound`.
    pub parents: bool,
}

/// Create the collection at `req.path`, returning its id.
///
/// As in iRODS: `CreateObject` on the deepest existing ancestor is needed to create
/// anything below it (once one level is created the caller owns it), only an admin can
/// create a top-level collection, and a new collection under one with
/// `coll_inheritance = '1'` copies its ACLs and the flag.
pub(crate) async fn create(ctx: &OpCtx<'_>, req: CreateReq) -> Result<uuid::Uuid, OpError> {
    let path = req.path;
    if path.is_root() {
        return Err(OpError::Invalid("cannot create the root collection".into()));
    }
    ctx.pre(PepId::AcPreprocForCollCreate, |p| {
        p.coll_path = path.to_string();
        p.obj_path = path.to_string();
    })
    .await?;

    let mut tx = ctx.state.pool.begin().await?;
    let chain = path.ancestors_and_self();

    // The deepest existing level of the chain.
    let mut existing = 0;
    let mut parent = None;
    for cur in &chain {
        match collections::find_id(&mut tx, cur).await? {
            Some(id) => {
                existing += 1;
                parent = Some(id);
            }
            None => break,
        }
    }
    if existing == chain.len() {
        // As in iRODS: CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME without `parents` (imkdir -p,
        // msiCollCreate with flag 1).
        if !req.parents {
            return Err(OpError::AlreadyExists(path.to_string()));
        }
        return Ok(parent.expect("chain is not empty"));
    }
    if !req.parents && existing < chain.len() - 1 {
        return Err(OpError::NotFound(chain[existing].to_string()));
    }
    match parent {
        Some(pid) => {
            require_permission(
                ctx,
                &mut tx,
                TargetKind::Collection,
                pid,
                PermissionLevel::CreateObject,
            )
            .await?
        }
        None if !ctx.claims.is_admin => {
            return Err(OpError::Denied(format!(
                "only an admin can create {}",
                chain[0]
            )));
        }
        None => {}
    }

    for cur in &chain[existing..] {
        let id = collections::insert(&mut tx, cur, parent, ctx.claims.principal_id).await?;
        if let Some(pid) = parent {
            acls::inherit_from_collection(&mut tx, pid, TargetKind::Collection, id).await?;
        }
        parent = Some(id);
    }
    tx.commit().await?;
    Ok(parent.expect("chain is not empty"))
}

/// How a removed collection goes away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemoveMode {
    /// Move it to the caller's trash, unless it already is in the trash (then purge).
    Trash,
    /// Delete it for real (`irm -rf`, `irmtrash`): catalog rows and replica files.
    Purge,
}

pub(crate) struct RemoveReq {
    pub path: LogicalPath,
    /// Remove a non-empty collection with everything in it. Without it a non-empty
    /// collection is `NotEmpty`.
    pub recursive: bool,
    pub mode: RemoveMode,
}

/// Remove the collection at `req.path`. Needs `DeleteObject` on it. The zone collection,
/// `/<zone>/home`, `/<zone>/trash` and `/<zone>/trash/home` cannot be removed. Removing
/// the caller's trash home (`irmtrash`) empties it but keeps it.
pub(crate) async fn remove(ctx: &OpCtx<'_>, req: RemoveReq) -> Result<(), OpError> {
    let path = req.path;
    ctx.pre(PepId::AcPreprocForRmColl, |p| {
        p.coll_path = path.to_string();
        p.obj_path = path.to_string();
    })
    .await?;

    let mut c = ctx.state.pool.acquire().await?;
    let coll = collections::require(&mut c, &path).await?;
    require_permission(
        ctx,
        &mut c,
        TargetKind::Collection,
        coll.id,
        PermissionLevel::DeleteObject,
    )
    .await?;

    let zone = &ctx.state.zone_name;
    let zone_root = LogicalPath::root().join(zone);
    let trash_root = unlink::trash_root(zone);
    let protected = [
        zone_root.join("home"),
        zone_root,
        trash_root.join("home"),
        trash_root,
    ];
    if protected.contains(&path) {
        return Err(OpError::Denied("cannot remove a zone collection".into()));
    }
    if !req.recursive && collections::has_children(&mut c, coll.id).await? {
        return Err(OpError::NotEmpty);
    }
    drop(c);

    if path == unlink::user_trash_home(zone, &ctx.claims.username) {
        unlink::purge_collection(ctx, &coll, true).await
    } else if req.mode == RemoveMode::Purge || unlink::is_in_trash(zone, &path) {
        unlink::purge_collection(ctx, &coll, false).await
    } else {
        unlink::trash_collection(ctx, &coll).await
    }
}
