//! The iRODS trash: `irm` without `-f` moves data objects and collections to
//! `/<zone>/trash/home/<user>/...`; `irm -f`, `irmtrash` and anything already in the trash
//! delete for real (catalog rows and the replicas' files).
use anyhow::Result;
use chrono::Utc;
use rods_core::{sign_payload, CapabilityTicket, SessionClaims, TicketOp};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;

/// `/<zone>/trash`.
pub(super) fn trash_root(zone: &str) -> String {
    format!("/{zone}/trash")
}

/// `/<zone>/trash/home/<user>`: what `irmtrash` empties.
pub(super) fn user_trash_home(zone: &str, user: &str) -> String {
    format!("/{zone}/trash/home/{user}")
}

pub(super) fn is_in_trash(zone: &str, path: &str) -> bool {
    path.starts_with(&format!("{}/", trash_root(zone)))
}

/// Where `path` goes in the user's trash. Paths in the user's own home keep their relative
/// path (`/z/home/u/a/b` -> `/z/trash/home/u/a/b`); other paths keep everything below
/// `/z/home/` (`/z/home/grp/x` -> `/z/trash/home/u/grp/x`), like iRODS.
pub(super) fn trash_path(zone: &str, user: &str, path: &str) -> String {
    let home = format!("/{zone}/home/");
    let rel = match path.strip_prefix(&home) {
        Some(rest) => rest.strip_prefix(&format!("{user}/")).unwrap_or(rest).to_string(),
        None => path.strip_prefix(&format!("/{zone}/")).unwrap_or(path).to_string(),
    };
    format!("{}/{rel}", user_trash_home(zone, user))
}

/// Create the missing collections down to `path` (owned by `owner`), returning its id.
async fn ensure_collection_chain(state: &AppState, owner: Uuid, path: &str) -> Result<Uuid> {
    let mut cur = String::new();
    let mut parent: Option<Uuid> = None;
    for part in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        let id: Option<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(&cur)
            .fetch_optional(&state.pool)
            .await?;
        let id = match id {
            Some(id) => id,
            None => {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO collections (collection_id, parent_id, path, owner_id) VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (path) DO NOTHING",
                )
                .bind(id)
                .bind(parent)
                .bind(&cur)
                .bind(owner)
                .execute(&state.pool)
                .await?;
                sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                    .bind(&cur)
                    .fetch_one(&state.pool)
                    .await?
            }
        };
        parent = Some(id);
    }
    parent.ok_or_else(|| anyhow::anyhow!("empty trash path"))
}

/// A free name in `coll_id`: `name`, else `name.<unix-micros>` (iRODS adds a random suffix).
async fn free_name(state: &AppState, parent_path: &str, coll_id: Uuid, name: &str) -> Result<String> {
    let taken = |n: String| async move {
        let obj = sqlx::query("SELECT 1 FROM data_objects WHERE collection_id = $1 AND name = $2")
            .bind(coll_id)
            .bind(&n)
            .fetch_optional(&state.pool)
            .await?
            .is_some();
        let coll = sqlx::query("SELECT 1 FROM collections WHERE path = $1")
            .bind(format!("{parent_path}/{n}"))
            .fetch_optional(&state.pool)
            .await?
            .is_some();
        anyhow::Ok(obj || coll)
    };
    if !taken(name.to_string()).await? {
        return Ok(name.to_string());
    }
    Ok(format!("{name}.{}", Utc::now().timestamp_micros()))
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// Move a data object into the client's trash.
pub(super) async fn trash_object(state: &AppState, claims: &SessionClaims, oid: Uuid, path: &str) -> Result<()> {
    let dst = trash_path(&state.zone_name, &claims.username, path);
    let (dst_parent, dst_name) = split(&dst);
    let pid = ensure_collection_chain(state, claims.principal_id, dst_parent).await?;
    let name = free_name(state, dst_parent, pid, dst_name).await?;
    sqlx::query("UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() WHERE object_id = $3")
        .bind(pid)
        .bind(name)
        .bind(oid)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Move a collection (with everything below it) into the client's trash.
pub(super) async fn trash_collection(state: &AppState, claims: &SessionClaims, cid: Uuid, path: &str) -> Result<()> {
    let dst = trash_path(&state.zone_name, &claims.username, path);
    let (dst_parent, dst_name) = split(&dst);
    let pid = ensure_collection_chain(state, claims.principal_id, dst_parent).await?;
    let name = free_name(state, dst_parent, pid, dst_name).await?;
    let dst = format!("{dst_parent}/{name}");
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE collections SET path = $1 || substring(path FROM $2), modified_at = NOW() WHERE path LIKE $3",
    )
    .bind(&dst)
    .bind((path.len() + 1) as i32)
    .bind(format!("{}/%", like_escape(path)))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
        .bind(&dst)
        .bind(pid)
        .bind(cid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Delete the replica files of the given replicas (best effort; the catalog rows go with
/// their data objects).
async fn delete_replica_files(state: &AppState, rows: Vec<sqlx::postgres::PgRow>) {
    for r in rows {
        let rid: Uuid = r.get(0);
        let ppath: String = r.get(1);
        let murl: String = r.get(2);
        if murl.is_empty() {
            continue;
        }
        let ticket = CapabilityTicket {
            replica_id: rid,
            op: TicketOp::Delete,
            physical_path: ppath,
            max_bytes: 0,
            mover_url: murl.clone(),
            exp: Utc::now().timestamp() + 120,
        };
        if let Some(tok) = crate::best_effort::log_and_continue(sign_payload(&ticket, &state.ctrl_sk), "sign delete ticket") {
            // The catalog rows are already gone; a file left behind is an orphan, not an error.
            let res = state
                .http
                .delete(format!("{}/v1/objects/{rid}", murl.trim_end_matches('/')))
                .header("x-rods-ticket", tok)
                .send()
                .await
                .and_then(|r| r.error_for_status());
            crate::best_effort::log_and_continue(res, "trash purge: delete replica file");
        }
    }
}

/// Permanently delete a collection subtree: replica files, data objects, collections.
/// With `keep_root` the collection itself stays (irmtrash on the user's trash home).
pub(super) async fn purge_collection(state: &AppState, cid: Uuid, path: &str, keep_root: bool) -> Result<()> {
    let below = format!("{}/%", like_escape(path));
    let rows = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url FROM replicas r \
         JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.collection_id = $1 OR c.path LIKE $2",
    )
    .bind(cid)
    .bind(&below)
    .fetch_all(&state.pool)
    .await?;
    delete_replica_files(state, rows).await;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "DELETE FROM data_objects WHERE collection_id IN \
         (SELECT collection_id FROM collections WHERE collection_id = $1 OR path LIKE $2)",
    )
    .bind(cid)
    .bind(&below)
    .execute(&mut *tx)
    .await?;
    // Deepest first, so parent_id references never dangle.
    sqlx::query(
        "DELETE FROM collections WHERE collection_id IN \
         (SELECT collection_id FROM collections WHERE path LIKE $1 ORDER BY length(path) DESC)",
    )
    .bind(&below)
    .execute(&mut *tx)
    .await?;
    if !keep_root {
        sqlx::query("DELETE FROM collections WHERE collection_id = $1")
            .bind(cid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Permanently delete a data object and its replica files.
pub(super) async fn purge_object(state: &AppState, oid: Uuid) -> Result<()> {
    let rows = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url FROM replicas r \
         JOIN resources res ON res.resource_id = r.resource_id WHERE r.object_id = $1",
    )
    .bind(oid)
    .fetch_all(&state.pool)
    .await?;
    delete_replica_files(state, rows).await;
    sqlx::query("DELETE FROM data_objects WHERE object_id = $1")
        .bind(oid)
        .execute(&state.pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trash_paths_follow_irods() {
        assert_eq!(trash_path("z", "u", "/z/home/u/a/b.txt"), "/z/trash/home/u/a/b.txt");
        assert_eq!(trash_path("z", "u", "/z/home/grp/x"), "/z/trash/home/u/grp/x");
        assert_eq!(trash_path("z", "u", "/z/home/u"), "/z/trash/home/u/u");
        assert!(is_in_trash("z", "/z/trash/home/u/a"));
        assert!(!is_in_trash("z", "/z/trashcan/a"));
    }
}
