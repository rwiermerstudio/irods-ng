//! The iRODS trash and permanent deletion, shared by every front end.
//!
//! `irm` without `-f` moves data objects and collections to `/<zone>/trash/home/<user>/...`;
//! `irm -f`, `irmtrash` and anything already in the trash delete for real (catalog rows,
//! then the replicas' files). `unlink::unlink` itself arrives with the next PR; this module
//! holds the helpers that collection removal and the object deletes already share.

use chrono::Utc;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::catalog::collections::{self, CollRow};
use crate::catalog::objects;
use crate::catalog::replicas::{self, ReplicaFile};
use crate::ctx::{OpCtx, TrashLayout};
use crate::error::OpError;
use crate::mover_io::{self, ReplicaLoc};
use crate::path::LogicalPath;

/// `/<zone>/trash`.
pub(crate) fn trash_root(zone: &str) -> LogicalPath {
    LogicalPath::root().join(zone).join("trash")
}

/// `/<zone>/trash/home/<user>`: what `irmtrash` empties.
pub(crate) fn user_trash_home(zone: &str, user: &str) -> LogicalPath {
    trash_root(zone).join("home").join(user)
}

/// Whether `path` lies strictly below `/<zone>/trash`.
pub(crate) fn is_in_trash(zone: &str, path: &LogicalPath) -> bool {
    let root = trash_root(zone);
    path != &root && path.is_under(&root)
}

/// Where `path` goes in the user's trash with `TrashLayout::Mirror`. Paths in the user's
/// own home keep their relative path (`/z/home/u/a/b` -> `/z/trash/home/u/a/b`); other
/// paths keep everything below `/z/home/` (`/z/home/grp/x` -> `/z/trash/home/u/grp/x`),
/// like iRODS.
pub(crate) fn trash_path(zone: &str, user: &str, path: &LogicalPath) -> LogicalPath {
    let zone_root = LogicalPath::root().join(zone);
    let home = zone_root.join("home");
    let own_home = home.join(user);
    let base = if path.is_under(&own_home) && path != &own_home {
        &own_home
    } else if path.is_under(&home) && path != &home {
        &home
    } else {
        &zone_root
    };
    let skip = base.segments().count();
    path.segments()
        .skip(skip)
        .fold(user_trash_home(zone, user), |acc, seg| acc.join(seg))
}

/// Where a data object or collection at `path` goes in the caller's trash: the parent
/// collection (created if missing) and the free name to use there.
async fn trash_destination(
    ctx: &OpCtx<'_>,
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<(CollRow, String), OpError> {
    let zone = &ctx.state.zone_name;
    let user = &ctx.claims.username;
    let dst = match ctx.profile.trash_layout {
        TrashLayout::Mirror => trash_path(zone, user, path),
        TrashLayout::Flat => user_trash_home(zone, user).join(path.name()),
    };
    let (dst_parent, dst_name) = dst.split().ok_or_else(|| OpError::Invalid("cannot trash /".into()))?;
    let pid = collections::ensure_chain(c, &dst_parent, ctx.claims.principal_id).await?;
    let parent = collections::by_id(c, pid)
        .await?
        .ok_or_else(|| OpError::NotFound(dst_parent.to_string()))?;
    // iRODS adds a random suffix when the name is taken; a timestamp is unique enough.
    let name = if collections::name_taken(c, &parent, dst_name).await? {
        format!("{dst_name}.{}", Utc::now().timestamp_micros())
    } else {
        dst_name.to_string()
    };
    Ok((parent, name))
}

/// Move a data object into the caller's trash.
pub(crate) async fn trash_object(ctx: &OpCtx<'_>, object_id: Uuid, path: &LogicalPath) -> Result<(), OpError> {
    let mut tx = ctx.state.pool.begin().await?;
    let (parent, name) = trash_destination(ctx, &mut tx, path).await?;
    objects::move_to(&mut tx, object_id, parent.id, &name).await?;
    tx.commit().await?;
    Ok(())
}

/// Move a collection, with everything below it, into the caller's trash.
pub(crate) async fn trash_collection(ctx: &OpCtx<'_>, coll: &CollRow) -> Result<(), OpError> {
    let mut tx = ctx.state.pool.begin().await?;
    let (parent, name) = trash_destination(ctx, &mut tx, &coll.path).await?;
    collections::move_subtree(&mut tx, coll.id, &coll.path, &parent.path.join(&name), parent.id).await?;
    tx.commit().await?;
    Ok(())
}

/// Delete replica files after their catalog rows are gone (best effort: a file left
/// behind is an orphan, not an error).
async fn delete_files(ctx: &OpCtx<'_>, files: Vec<ReplicaFile>) {
    for f in files {
        let loc = ReplicaLoc { replica_id: f.replica_id, physical_path: f.physical_path, mover_url: f.mover_url };
        mover_io::delete_quietly(ctx.state, &loc).await;
    }
}

/// Permanently delete a collection subtree: data objects, collections, then the replica
/// files. With `keep_root` the collection itself stays (`irmtrash` on the trash home).
pub(crate) async fn purge_collection(ctx: &OpCtx<'_>, coll: &CollRow, keep_root: bool) -> Result<(), OpError> {
    let mut tx = ctx.state.pool.begin().await?;
    let files = replicas::files_in_subtree(&mut tx, coll.id, &coll.path).await?;
    collections::delete_subtree(&mut tx, coll.id, &coll.path, keep_root).await?;
    tx.commit().await?;
    delete_files(ctx, files).await;
    Ok(())
}

/// Permanently delete a data object, then its replica files.
pub(crate) async fn purge_object(ctx: &OpCtx<'_>, object_id: Uuid) -> Result<(), OpError> {
    let mut tx = ctx.state.pool.begin().await?;
    let files = replicas::files_of_object(&mut tx, object_id).await?;
    objects::delete(&mut tx, object_id).await?;
    tx.commit().await?;
    delete_files(ctx, files).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> LogicalPath {
        LogicalPath::parse(s).unwrap()
    }

    #[test]
    fn trash_paths_follow_irods() {
        assert_eq!(trash_path("z", "u", &p("/z/home/u/a/b.txt")), p("/z/trash/home/u/a/b.txt"));
        assert_eq!(trash_path("z", "u", &p("/z/home/grp/x")), p("/z/trash/home/u/grp/x"));
        assert_eq!(trash_path("z", "u", &p("/z/home/u")), p("/z/trash/home/u/u"));
        assert_eq!(trash_path("z", "u", &p("/z/other/x")), p("/z/trash/home/u/other/x"));
        assert_eq!(trash_path("z", "u", &p("/z/home/uu/x")), p("/z/trash/home/u/uu/x"));
        assert!(is_in_trash("z", &p("/z/trash/home/u/a")));
        assert!(!is_in_trash("z", &p("/z/trash")));
        assert!(!is_in_trash("z", &p("/z/trashcan/a")));
    }
}
