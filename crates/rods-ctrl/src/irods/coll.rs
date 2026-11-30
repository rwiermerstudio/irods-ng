//! Collection create, remove, and directory-stream handlers.
use rods_core::TargetKind;
use anyhow::Result;
use rods_core::PermissionLevel;

use crate::acl;
use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream};
use crate::AppState;

use super::*;

pub(super) async fn handle_coll_create(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (raw_path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let p = r.get_cstr().unwrap_or_default();
        let _flags = r.get_i32();
        let _opr = r.get_i32();
        (p, r.get_kvp())
    } else {
        (xml_tag(xml, "collName").unwrap_or_default(), xml_kvp(xml))
    };
    let ctx = conn.op_ctx(state)?;
    let path = crate::path::LogicalPath::parse(&raw_path)?;
    let parents = kvp.contains_key("recursiveOpr");
    crate::ops::collection::create(&ctx, crate::ops::collection::CreateReq { path, parents }).await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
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
    let (raw_path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let p = r.get_cstr().unwrap_or_default();
        let _flags = r.get_i32();
        let _opr = r.get_i32();
        (p, r.get_kvp())
    } else {
        (xml_tag(xml, "collName").unwrap_or_default(), xml_kvp(xml))
    };
    use crate::ops::collection::{remove, RemoveMode, RemoveReq};
    let ctx = conn.op_ctx(state)?;
    let path = crate::path::LogicalPath::parse(&raw_path)?;
    // irm -f and irmtrash delete for real; otherwise the collection goes to the trash.
    let purge = ["forceFlag", "irodsRmTrash", "irodsAdminRmTrash"].iter().any(|k| kvp.contains_key(*k));
    let mode = if purge { RemoveMode::Purge } else { RemoveMode::Trash };
    remove(&ctx, RemoveReq { path, recursive: kvp.contains_key("recursiveOpr"), mode }).await?;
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
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        r.get_cstr().unwrap_or_default()
    } else {
        xml_tag(xml, "collName").unwrap_or_default()
    };
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    let Some(coll_id) = crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, path)
    .await?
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
    let viewer = (!claims.is_admin)
        .then(|| listing::Viewer { principal: claims.principal_id, min: PermissionLevel::ReadMetadata.as_i16() });
    let mut c = state.pool.acquire().await?;
    // Subcollections, then data objects with their best replica; ACL-filtered for a non-admin.
    for r in listing::wire_subcollections(&mut c, coll_id, viewer.as_ref()).await? {
        entries.push_back(CollEntry {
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
        entries.push_back(CollEntry {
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
    write_msg(stream, "RODS_API_REPLY", handle, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_read_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let handle: i32 = if conn.native_prot {
        NativeReader::new(raw_bytes).get_i32().unwrap_or(-1)
    } else {
        xml_tag(xml, "myInt")
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(-1)
    };
    let Some(coll) = conn.open_colls.get_mut(&handle) else {
        return Err(IrodsError::code(CAT_NO_ROWS_FOUND).into());
    };
    let Some(ent) = coll.entries.pop_front() else {
        return Err(IrodsError::code(CAT_NO_ROWS_FOUND).into());
    };
    if conn.native_prot {
        let mut nb = NativeBuf::new();
        nb.put_i32(ent.obj_type);
        nb.put_i32(0); // replNum
        nb.put_i32(1); // replStatus
        nb.put_i32(0); // dataMode
        nb.put_i64(ent.data_size);
        nb.put_cstr(&ent.coll_name);
        nb.put_cstr(&ent.data_name);
        nb.put_cstr(&ent.data_id);
        nb.put_cstr(&format!("{:011}", ent.create_time));
        nb.put_cstr(&format!("{:011}", ent.modify_time));
        nb.put_cstr(&ent.chksum);
        nb.put_cstr(&ent.resource);
        nb.put_cstr(&ent.resource); // resc_hier
        nb.put_cstr(&ent.phy_path);
        nb.put_cstr(&ent.owner_name);
        nb.put_cstr("generic"); // dataType
        nb.put_empty_spec_coll(); // embedded SpecColl_PI
        let body = nb.into_bytes();
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &body, &[], &[]).await?;
    } else {
        let out = format!(
            "<CollEnt_PI>\n\
             <objType>{}</objType>\n\
             <replNum>0</replNum>\n\
             <replStatus>1</replStatus>\n\
             <dataMode>0</dataMode>\n\
             <dataSize>{}</dataSize>\n\
             <collName>{}</collName>\n\
             <dataName>{}</dataName>\n\
             <dataId>{}</dataId>\n\
             <createTime>{:011}</createTime>\n\
             <modifyTime>{:011}</modifyTime>\n\
             <chksum>{}</chksum>\n\
             <resource>{}</resource>\n\
             <resc_hier>{}</resc_hier>\n\
             <phyPath>{}</phyPath>\n\
             <ownerName>{}</ownerName>\n\
             <specColl>0</specColl>\n\
             </CollEnt_PI>\n",
            ent.obj_type,
            ent.data_size,
            xml_escape(&ent.coll_name),
            xml_escape(&ent.data_name),
            xml_escape(&ent.data_id),
            ent.create_time,
            ent.modify_time,
            xml_escape(&ent.chksum),
            xml_escape(&ent.resource),
            xml_escape(&ent.resource),
            xml_escape(&ent.phy_path),
            xml_escape(&ent.owner_name),
        );
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

pub(super) async fn handle_close_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let handle: i32 = if conn.native_prot {
        NativeReader::new(raw_bytes).get_i32().unwrap_or(-1)
    } else {
        xml_tag(xml, "myInt")
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(-1)
    };
    conn.open_colls.remove(&handle);
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

