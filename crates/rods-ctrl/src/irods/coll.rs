//! Collection create, remove, and directory-stream handlers.
use anyhow::Result;
use rods_core::PermissionLevel;
use rods_core::TargetKind;

use crate::acl;
use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{write_reply, write_status, CollEnt, CollInp, Decode, IntInp};
use super::*;

pub(super) async fn handle_coll_create(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let CollInp {
        coll_name: raw_path,
        kvp,
    } = CollInp::decode(conn, xml, raw_bytes)?;
    let ctx = conn.op_ctx(state)?;
    let path = crate::path::LogicalPath::parse(&raw_path)?;
    let parents = kvp.contains_key("recursiveOpr");
    crate::ops::collection::create(&ctx, crate::ops::collection::CreateReq { path, parents })
        .await?;
    write_api_ok(stream, conn).await?;
    Ok(())
}

pub(super) async fn handle_rm_coll(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    // CollInp_PI: str collName; int flags; int oprType; struct KeyValPair_PI;
    let CollInp {
        coll_name: raw_path,
        kvp,
    } = CollInp::decode(conn, xml, raw_bytes)?;
    use crate::ops::collection::{remove, RemoveMode, RemoveReq};
    let ctx = conn.op_ctx(state)?;
    let path = crate::path::LogicalPath::parse(&raw_path)?;
    // irm -f and irmtrash delete for real; otherwise the collection goes to the trash.
    let purge = ["forceFlag", "irodsRmTrash", "irodsAdminRmTrash"]
        .iter()
        .any(|k| kvp.contains_key(*k));
    let mode = if purge {
        RemoveMode::Purge
    } else {
        RemoveMode::Trash
    };
    remove(
        &ctx,
        RemoveReq {
            path,
            recursive: kvp.contains_key("recursiveOpr"),
            mode,
        },
    )
    .await?;
    write_api_ok(stream, conn).await?;
    Ok(())
}

pub(super) async fn handle_open_collection(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();
    let path = CollInp::decode(conn, xml, raw_bytes)?.coll_name;
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    let Some(coll_id) =
        crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, path).await?
    else {
        return Err(IrodsError::code(USER_FILE_DOES_NOT_EXIST).into());
    };

    if !claims.is_admin
        && acl::effective_permission(&state.pool, &claims, TargetKind::Collection, coll_id)
            .await
            .map_err(IrodsError::from)?
            < PermissionLevel::ReadMetadata
    {
        return Err(IrodsError::code(CAT_NO_ACCESS_PERMISSION).into());
    }

    let mut entries = std::collections::VecDeque::new();

    use crate::catalog::listing;
    let viewer = (!claims.is_admin).then(|| listing::Viewer {
        principal: claims.principal_id,
        min: PermissionLevel::ReadMetadata.as_i16(),
    });
    let mut c = state.pool.acquire().await?;
    // Subcollections, then data objects with their best replica; ACL-filtered for a non-admin.
    for r in listing::wire_subcollections(&mut c, coll_id, viewer.as_ref()).await? {
        entries.push_back(CollEnt {
            obj_type: COLL_OBJ_T,
            coll_name: r.path,
            data_name: String::new(),
            data_id: r.id,
            data_size: 0,
            create_time: r.created,
            modify_time: r.modified,
            chksum: String::new(),
            resource: String::new(),
            phy_path: String::new(),
            owner_name: r.owner,
        });
    }
    for r in listing::wire_objects(&mut c, coll_id, viewer.as_ref()).await? {
        entries.push_back(CollEnt {
            obj_type: DATA_OBJ_T,
            coll_name: path.to_string(),
            data_name: r.name,
            data_id: r.id,
            data_size: r.size,
            create_time: r.created,
            modify_time: r.modified,
            chksum: r.checksum.unwrap_or_default(),
            resource: r.resource,
            phy_path: r.physical_path,
            owner_name: r.owner,
        });
    }
    drop(c);

    if conn.open_colls.len() >= MAX_OPEN_COLLS {
        return Err(IrodsError::new(SYS_INTERNAL_ERR, "too many open collections").into());
    }
    let handle = conn.next_coll_handle;
    conn.next_coll_handle += 1;
    conn.open_colls.insert(handle, OpenCollection { entries });
    write_status(stream, handle).await?;
    Ok(())
}

pub(super) async fn handle_read_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let IntInp(handle) = IntInp::decode(conn, xml, raw_bytes)?;
    let Some(coll) = conn.open_colls.get_mut(&handle) else {
        return Err(IrodsError::code(CAT_NO_ROWS_FOUND).into());
    };
    let Some(ent) = coll.entries.pop_front() else {
        return Err(IrodsError::code(CAT_NO_ROWS_FOUND).into());
    };
    write_reply(stream, conn, 0, &ent).await?;
    Ok(())
}

pub(super) async fn handle_close_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let IntInp(handle) = IntInp::decode(conn, xml, raw_bytes)?;
    conn.open_colls.remove(&handle);
    write_api_ok(stream, conn).await?;
    Ok(())
}
