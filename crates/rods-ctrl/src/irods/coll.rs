//! Collection create, remove, and directory-stream handlers.
use rods_core::TargetKind;
use anyhow::Result;
use rods_core::PermissionLevel;
use sqlx::Row;
use uuid::Uuid;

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
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (raw_path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let p = r.get_cstr().unwrap_or_default();
        let _flags = r.get_i32();
        let _opr = r.get_i32();
        (p, r.get_kvp())
    } else {
        (xml_tag(xml, "collName").unwrap_or_default(), xml_kvp(xml))
    };
    let path = raw_path.trim_end_matches('/').to_string();
    let recursive = kvp.contains_key("recursiveOpr");

    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::AcPreprocForCollCreate, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.coll_path = path.clone();
            ctx.obj_path = path.clone();
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }

    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = String::new();
    let mut parent_id: Option<Uuid> = None;
    for (idx, part) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(part);
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(&cur)
                .fetch_optional(&state.pool)
                .await?;
        if let Some(cid) = existing {
            parent_id = Some(cid);
        } else {
            if idx < parts.len() - 1 && !recursive {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            }
            if let Some(pid) = parent_id {
                if !claims.is_admin
                    && acl::effective_permission(&state.pool, claims, TargetKind::Collection, pid)
                        .await
                        .unwrap_or(PermissionLevel::Null)
                        < PermissionLevel::CreateObject
                {
                    write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
                    return Ok(());
                }
            }
            let new_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO collections (collection_id, parent_id, path, owner_id, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
            )
            .bind(new_id)
            .bind(parent_id)
            .bind(&cur)
            .bind(claims.principal_id)
            .execute(&state.pool)
            .await?;
            if let Some(pid) = parent_id {
                let inh: Option<String> =
                    sqlx::query_scalar("SELECT coll_inheritance FROM collections WHERE collection_id = $1")
                        .bind(pid)
                        .fetch_optional(&state.pool)
                        .await?;
                if inh.as_deref() == Some("1") {
                    let _ = sqlx::query(
                        "UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1",
                    )
                    .bind(new_id)
                    .execute(&state.pool)
                    .await;
                    let _ = sqlx::query(
                        "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
                         SELECT 'collection', $1, principal_id, permission_level FROM acls \
                         WHERE target_kind = 'collection' AND target_id = $2 \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(new_id)
                    .bind(pid)
                    .execute(&state.pool)
                    .await;
                }
            }
            parent_id = Some(new_id);
        }
    }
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
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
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
    let path = raw_path.trim_end_matches('/');
    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::AcPreprocForRmColl, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.coll_path = path.to_string();
            ctx.obj_path = path.to_string();
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }
    let Some(cid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, TargetKind::Collection, cid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::DeleteObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    let zone = &state.zone_name;
    let trash_home = super::trash::user_trash_home(zone, &claims.username);
    let protected = [
        format!("/{zone}"),
        format!("/{zone}/home"),
        super::trash::trash_root(zone),
        format!("{}/home", super::trash::trash_root(zone)),
    ];
    if protected.iter().any(|p| p == path) {
        write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "cannot remove a zone collection").await?;
        return Ok(());
    }
    let has_children = sqlx::query(
        "SELECT 1 FROM collections WHERE parent_id = $1 UNION ALL SELECT 1 FROM data_objects WHERE collection_id = $1 LIMIT 1",
    )
    .bind(cid)
    .fetch_optional(&state.pool)
    .await?
    .is_some();
    if has_children && !kvp.contains_key("recursiveOpr") {
        write_api_err(stream, conn, CAT_COLLECTION_NOT_EMPTY, "collection not empty").await?;
        return Ok(());
    }
    // irmtrash empties the user's trash home but keeps it; anything else in the trash, or
    // with -f, is deleted; otherwise the collection moves to the trash.
    if path == trash_home {
        super::trash::purge_collection(state, cid, path, true).await?;
    } else if kvp.contains_key("forceFlag")
        || kvp.contains_key("irodsRmTrash")
        || kvp.contains_key("irodsAdminRmTrash")
        || super::trash::is_in_trash(zone, path)
    {
        super::trash::purge_collection(state, cid, path, false).await?;
    } else {
        super::trash::trash_collection(state, claims, cid, path).await?;
    }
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
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        r.get_cstr().unwrap_or_default()
    } else {
        xml_tag(xml, "collName").unwrap_or_default()
    };
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    let Some(coll_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    if !claims.is_admin
        && acl::effective_permission(&state.pool, &claims, TargetKind::Collection, coll_id)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::ReadMetadata
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    let mut entries = std::collections::VecDeque::new();

    // 1. Direct subcollections (ACL-filtered for non-admin)
    let sub_rows = if claims.is_admin {
        sqlx::query(
            "SELECT c.path, COALESCE(c.legacy_id::text, c.collection_id::text), u.name, \
                    EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
             FROM collections c JOIN principals u ON u.principal_id = c.owner_id \
             WHERE c.parent_id = $1 ORDER BY c.path",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT c.path, COALESCE(c.legacy_id::text, c.collection_id::text), u.name, \
                    EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
             FROM collections c JOIN principals u ON u.principal_id = c.owner_id \
             WHERE c.parent_id = $1 AND (c.owner_id = $2 OR EXISTS ( \
                 SELECT 1 FROM acls a WHERE a.target_kind = 'collection' AND a.target_id = c.collection_id \
                   AND a.permission_level >= 1020 AND (a.principal_id = $2 OR EXISTS ( \
                       SELECT 1 FROM principal_memberships pm WHERE pm.group_id = a.principal_id AND pm.member_id = $2 \
                   )) \
             )) ORDER BY c.path",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .fetch_all(&state.pool)
        .await?
    };

    for r in sub_rows {
        entries.push_back(CollEntry {
            obj_type: COLL_OBJ_T,
            coll_name: r.get(0),
            data_name: String::new(),
            data_id: r.get(1),
            data_size: 0,
            create_time: r.get(3),
            modify_time: r.get(4),
            chksum: String::new(),
            resource: String::new(),
            phy_path: String::new(),
            owner_name: r.get(2),
        });
    }

    // 2. Direct data objects (ACL-filtered for non-admin, latest good replica)
    let obj_rows = if claims.is_admin {
        sqlx::query(
            "SELECT d.name, COALESCE(d.legacy_id::text, d.object_id::text), u.name, \
                    COALESCE(rep.size_bytes, 0), irods_checksum(rep.checksum), \
                    COALESCE(res.name, ''), COALESCE(rep.physical_path, ''), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN principals u ON u.principal_id = d.owner_id \
             LEFT JOIN LATERAL ( \
                 SELECT r.size_bytes, r.checksum, r.physical_path, r.resource_id \
                 FROM replicas r WHERE r.object_id = d.object_id \
                 ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1 \
             ) rep ON TRUE \
             LEFT JOIN resources res ON res.resource_id = rep.resource_id \
             WHERE d.collection_id = $1 ORDER BY d.name",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT d.name, COALESCE(d.legacy_id::text, d.object_id::text), u.name, \
                    COALESCE(rep.size_bytes, 0), irods_checksum(rep.checksum), \
                    COALESCE(res.name, ''), COALESCE(rep.physical_path, ''), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN principals u ON u.principal_id = d.owner_id \
             LEFT JOIN LATERAL ( \
                 SELECT r.size_bytes, r.checksum, r.physical_path, r.resource_id \
                 FROM replicas r WHERE r.object_id = d.object_id \
                 ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1 \
             ) rep ON TRUE \
             LEFT JOIN resources res ON res.resource_id = rep.resource_id \
             WHERE d.collection_id = $1 AND (d.owner_id = $2 OR EXISTS ( \
                 SELECT 1 FROM acls a WHERE a.target_kind = 'object' AND a.target_id = d.object_id \
                   AND a.permission_level >= 1020 AND (a.principal_id = $2 OR EXISTS ( \
                       SELECT 1 FROM principal_memberships pm WHERE pm.group_id = a.principal_id AND pm.member_id = $2 \
                   )) \
             )) ORDER BY d.name",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .fetch_all(&state.pool)
        .await?
    };

    for r in obj_rows {
        entries.push_back(CollEntry {
            obj_type: DATA_OBJ_T,
            coll_name: path.to_string(),
            data_name: r.get(0),
            data_id: r.get(1),
            data_size: r.get(3),
            create_time: r.get(7),
            modify_time: r.get(8),
            chksum: r.get(4),
            resource: r.get(5),
            phy_path: r.get(6),
            owner_name: r.get(2),
        });
    }

    if conn.open_colls.len() >= MAX_OPEN_COLLS {
        write_api_err(stream, conn, SYS_INTERNAL_ERR, "too many open collections").await?;
        return Ok(());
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
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    };
    let Some(ent) = coll.entries.pop_front() else {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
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

