//! Data object stat, streaming open/read/write/lseek/close, unlink, rename, truncate, chksum, copy.
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rods_core::{
    sign_payload, verify_receipt, CapabilityTicket, FinalizeMoverResponse, PermissionLevel,
    TicketOp,
};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::acl;
use crate::irods_native::{
    parse_data_obj_inp_native, parse_opened_data_obj_inp_native, NativeBuf, NativeReader,
};
use crate::irods_wire::{
    write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream,
};
use crate::AppState;

use super::*;

#[allow(clippy::too_many_arguments)]
async fn write_obj_stat_reply(
    stream: &mut IrodsStream,
    conn: &ConnState,
    size: i64,
    obj_type: i32,
    id_str: &str,
    chksum: &str,
    owner: &str,
    zone: &str,
    ctime: i64,
    mtime: i64,
) -> Result<()> {
    let ct = format!("{ctime:011}");
    let mt = format!("{mtime:011}");
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i64(size);
        b.put_i32(obj_type);
        b.put_i32(0); // dataMode
        b.put_cstr(id_str);
        b.put_cstr(chksum);
        b.put_cstr(owner);
        b.put_cstr(zone);
        b.put_cstr(&ct);
        b.put_cstr(&mt);
        b.put_null_ptr(); // specColl NULL
        // Like rsObjStat, the status is the object type (itrim relies on it).
        write_msg_bytes(stream, "RODS_API_REPLY", obj_type, &b.into_bytes(), &[], &[]).await
    } else {
        let out = format!(
            "<RodsObjStat_PI>\n<objSize>{size}</objSize>\n<objType>{obj_type}</objType>\n<dataMode>0</dataMode>\n\
             <dataId>{}</dataId>\n<chksum>{}</chksum>\n<ownerName>{}</ownerName>\n<ownerZone>{}</ownerZone>\n\
             <createTime>{ct}</createTime>\n<modifyTime>{mt}</modifyTime>\n</RodsObjStat_PI>\n",
            xml_escape(id_str),
            xml_escape(chksum),
            xml_escape(owner),
            xml_escape(zone)
        );
        write_msg(stream, "RODS_API_REPLY", obj_type, &out, "", &[]).await
    }
}

pub(super) async fn handle_obj_stat(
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
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        parse_data_obj_inp_native(&mut r).obj_path
    } else {
        xml_tag(xml, "objPath").unwrap_or_default()
    };
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    if let Some(row) = sqlx::query(
        "SELECT c.collection_id, COALESCE(c.legacy_id::text, c.collection_id::text), \
                u.name, z.name, \
                EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
         FROM collections c \
         JOIN principals u ON u.principal_id = c.owner_id \
         JOIN zones z ON z.zone_id = u.zone_id \
         WHERE c.path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    {
        let cid: Uuid = row.get(0);
        if !claims.is_admin
            && acl::effective_permission(&state.pool, claims, "collection", cid)
                .await
                .unwrap_or(PermissionLevel::Null)
                < PermissionLevel::ReadMetadata
            && !super::ticket::ticket_allows(state, conn, path, None, false, false).await?
        {
            write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
            return Ok(());
        }
        let id_str: String = row.get(1);
        let owner: String = row.get(2);
        let zone: String = row.get(3);
        let ctime: i64 = row.get(4);
        let mtime: i64 = row.get(5);
        write_obj_stat_reply(stream, conn, 0, 2, &id_str, "", &owner, &zone, ctime, mtime).await?;
        return Ok(());
    }

    if let Some((coll_path, obj_name)) = path.rsplit_once('/') {
        let coll_path = if coll_path.is_empty() { "/" } else { coll_path };
        if let Some(row) = sqlx::query(
            "SELECT d.object_id, COALESCE(d.legacy_id::text, d.object_id::text), \
                    u.name, z.name, \
                    COALESCE((SELECT r.size_bytes FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1), 0), \
                    irods_checksum((SELECT r.checksum FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1)), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN collections c ON c.collection_id = d.collection_id \
             JOIN principals u ON u.principal_id = d.owner_id \
             JOIN zones z ON z.zone_id = u.zone_id \
             WHERE c.path = $1 AND d.name = $2",
        )
        .bind(coll_path)
        .bind(obj_name)
        .fetch_optional(&state.pool)
        .await?
        {
            let oid: Uuid = row.get(0);
            if !claims.is_admin
                && acl::effective_permission(&state.pool, claims, "object", oid)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    < PermissionLevel::ReadMetadata
                && !super::ticket::ticket_allows(state, conn, path, Some(oid), false, false).await?
            {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            }
            let id_str: String = row.get(1);
            let owner: String = row.get(2);
            let zone: String = row.get(3);
            let size: i64 = row.get(4);
            let chksum: String = row.get(5);
            let ctime: i64 = row.get(6);
            let mtime: i64 = row.get(7);
            write_obj_stat_reply(stream, conn, size, 1, &id_str, &chksum, &owner, &zone, ctime, mtime).await?;
            return Ok(());
        }
    }

    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}


async fn pick_default_leaf(state: &AppState, resc_hint: Option<&str>) -> Result<(Uuid, String, String)> {
    if let Some(name) = resc_hint.filter(|s| !s.is_empty()) {
        if let Some(row) = sqlx::query(
            "SELECT resource_id, mover_url, vault_path FROM resources WHERE name = $1 AND mover_url <> ''",
        )
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        {
            return Ok((row.get(0), row.get(1), row.get(2)));
        }
    }
    let row = sqlx::query(
        "SELECT resource_id, mover_url, vault_path FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

pub(super) async fn handle_data_obj_open(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    is_create: bool,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (path, open_flags, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.open_flags, inp.kvp)
    } else {
        let p = xml_tag(xml, "objPath").unwrap_or_default();
        let f: i32 = xml_tag(xml, "openFlags")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (p, f, xml_kvp(xml))
    };
    match open_data_obj(state, conn, is_create, &path, open_flags, &kvp).await? {
        Ok(fd) => write_msg(stream, "RODS_API_REPLY", fd, "", "", &[]).await?,
        Err((code, msg)) => write_api_err(stream, conn, code, &msg).await?,
    }
    Ok(())
}

/// Open (or create) a data object for the session and return its descriptor, or an iRODS
/// error code. Shared by DATA_OBJ_OPEN/CREATE and DATA_OBJ_PUT/GET.
pub(super) async fn open_data_obj(
    state: &AppState,
    conn: &mut ConnState,
    is_create: bool,
    path: &str,
    open_flags: i32,
    kvp: &HashMap<String, String>,
) -> Result<std::result::Result<i32, (i32, String)>> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return Ok(Err((code, msg.to_string()))),
    };
    let path = path.to_string();
    let resc_hint = kvp.get("destRescName").or_else(|| kvp.get("rescName")).map(|s| s.as_str());
    let writable = is_create || (open_flags & 0x3) != 0 || (open_flags & 0x40) != 0;
    let is_creating = is_create || (open_flags & 0x40) != 0;

    if is_creating {
        if let crate::pep::PepDecision::Deny { code, reason } = state
            .pep
            .check_pre(crate::pep::PepId::ApiDataObjCreatePre, 0, || {
                let mut ctx = conn.base_pep_ctx(state);
                ctx.obj_path = path.clone();
                ctx.open_flags = open_flags;
                ctx.write_flag = 1;
                ctx.cond_input = kvp.clone();
                ctx
            })
            .await
        {
            return Ok(Err((code, reason)));
        }
    } else if writable {
        if let crate::pep::PepDecision::Deny { code, reason } = state
            .pep
            .check_pre(crate::pep::PepId::AcPreprocForDataObjOpen, 0, || {
                let mut ctx = conn.base_pep_ctx(state);
                ctx.obj_path = path.clone();
                ctx.open_flags = open_flags;
                ctx.write_flag = 1;
                ctx.cond_input = kvp.clone();
                ctx
            })
            .await
        {
            return Ok(Err((code, reason)));
        }
    }

    let Some((coll_path, obj_name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(Err((OBJ_PATH_DOES_NOT_EXIST, String::new())));
    };
    let coll_path = if coll_path.is_empty() { "/" } else { coll_path };

    let Some(coll_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(coll_path)
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(Err((OBJ_PATH_DOES_NOT_EXIST, String::new())));
    };

    let existing = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url, r.size_bytes \
         FROM data_objects d \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(obj_name)
    .fetch_optional(&state.pool)
    .await?;

    if conn.open_files.len() >= MAX_OPEN_FILES {
        return Ok(Err((SYS_INTERNAL_ERR, String::new())));
    }

    let (object_id, replica_id, physical_path, mover_url, initial_size, truncated) =
        if let Some(row) = existing {
            let oid: Uuid = row.get(0);
            let rid: Uuid = row.get(1);
            let ppath: String = row.get(2);
            let murl: String = row.get(3);
            let existing_size: i64 = row.get(4);
            let req_perm = if writable {
                PermissionLevel::ModifyObject
            } else {
                PermissionLevel::ReadObject
            };
            if !claims.is_admin
                && acl::effective_permission(&state.pool, &claims, "object", oid)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    < req_perm
                // A session ticket (iget -t) grants reads; write tickets are not supported here.
                && (writable || !super::ticket::ticket_allows(state, conn, &path, Some(oid), false, true).await?)
            {
                return Ok(Err((CAT_NO_ACCESS_PERMISSION, String::new())));
            }
            let trunc = is_create || (open_flags & 0x200) != 0;
            if trunc {
                let up_ticket = CapabilityTicket {
                    replica_id: rid,
                    op: TicketOp::Upload,
                    physical_path: ppath.clone(),
                    max_bytes: u64::MAX,
                    mover_url: murl.clone(),
                    exp: Utc::now().timestamp() + 3600,
                };
                let tok = sign_payload(&up_ticket, &state.ctrl_sk)?;
                let _ = state
                    .http
                    .post(format!(
                        "{}/v1/objects/{rid}/truncate?size=0",
                        murl.trim_end_matches('/')
                    ))
                    .header("x-rods-ticket", tok)
                    .send()
                    .await;
                (oid, rid, ppath, murl, 0u64, true)
            } else {
                (oid, rid, ppath, murl, existing_size.max(0) as u64, false)
            }
        } else {
            if !writable {
                return Ok(Err((OBJ_PATH_DOES_NOT_EXIST, String::new())));
            }
            if !claims.is_admin
                && acl::effective_permission(&state.pool, &claims, "collection", coll_id)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    < PermissionLevel::CreateObject
            {
                return Ok(Err((CAT_NO_ACCESS_PERMISSION, String::new())));
            }
            let (resc_id, murl, _vpath) = pick_default_leaf(state, resc_hint).await?;
            let oid = Uuid::new_v4();
            let rid = Uuid::new_v4();
            let rel_path = format!(
                "{}/{}",
                coll_path
                    .trim_start_matches(&format!("/{}/", state.zone_name))
                    .trim_start_matches('/'),
                obj_name
            );
            sqlx::query(
                "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
            )
            .bind(oid)
            .bind(coll_id)
            .bind(obj_name)
            .bind(claims.principal_id)
            .execute(&state.pool)
            .await?;
            sqlx::query(
                "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
                 VALUES ($1, $2, $3, 0, $4, 0, 'good')",
            )
            .bind(rid)
            .bind(oid)
            .bind(resc_id)
            .bind(&rel_path)
            .execute(&state.pool)
            .await?;
            // Copy inherited ACLs from parent collection
            let _ = sqlx::query(
                "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
                 SELECT 'object', $1, principal_id, permission_level FROM acls \
                 WHERE target_kind = 'collection' AND target_id = $2 \
                 ON CONFLICT DO NOTHING",
            )
            .bind(oid)
            .bind(coll_id)
            .execute(&state.pool)
            .await;
            (oid, rid, rel_path, murl, 0u64, true)
        };

    let upload_ticket = if writable {
        Some(sign_payload(
            &CapabilityTicket {
                replica_id,
                op: TicketOp::Upload,
                physical_path: physical_path.clone(),
                max_bytes: u64::MAX,
                mover_url: mover_url.clone(),
                exp: Utc::now().timestamp() + 3600,
            },
            &state.ctrl_sk,
        )?)
    } else {
        None
    };
    let download_ticket = Some(sign_payload(
        &CapabilityTicket {
            replica_id,
            op: TicketOp::Download,
            physical_path: physical_path.clone(),
            max_bytes: u64::MAX,
            mover_url: mover_url.clone(),
            exp: Utc::now().timestamp() + 3600,
        },
        &state.ctrl_sk,
    )?);

    let fd = conn.next_fd;
    conn.next_fd += 1;
    conn.open_files.insert(
        fd,
        OpenFile {
            object_id,
            replica_id,
            logical_path: path.trim_end_matches('/').to_string(),
            resc_name: resc_hint.unwrap_or("irodsResc").to_string(),
            physical_path,
            mover_url,
            offset: 0,
            size: initial_size,
            writable,
            dirty: is_create || truncated,
            upload_ticket,
            download_ticket,
            verify_chksum: None,
        },
    );
    Ok(Ok(fd))
}

pub(super) async fn handle_data_obj_read(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (fd, len) = if conn.native_prot {
        let inp = parse_opened_data_obj_inp_native(raw_bytes);
        (inp.l1desc_inx, inp.len.max(0) as usize)
    } else {
        (
            xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1),
            xml_tag(xml, "len").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    match read_fd(state, conn, fd, len).await? {
        Some(slice) => write_msg(stream, "RODS_API_REPLY", slice.len() as i32, "", "", &slice).await?,
        None => write_api_err(stream, conn, SYS_INTERNAL_ERR, "bad descriptor").await?,
    }
    Ok(())
}

/// Read up to `len` bytes at the descriptor's offset (None: no such descriptor).
pub(super) async fn read_fd(
    state: &AppState,
    conn: &mut ConnState,
    fd: i32,
    len: usize,
) -> Result<Option<Vec<u8>>> {
    let Some(f) = conn.open_files.get_mut(&fd) else {
        return Ok(None);
    };
    if len == 0 || f.offset >= f.size {
        return Ok(Some(Vec::new()));
    }
    let end = (f.offset + len as u64 - 1).min(f.size - 1);
    let range_hdr = format!("bytes={}-{end}", f.offset);
    let tok = f.download_ticket.as_deref().unwrap_or_default();
    let url = format!("{}/v1/objects/{}", f.mover_url.trim_end_matches('/'), f.replica_id);
    let resp = state
        .http
        .get(&url)
        .header("x-rods-ticket", tok)
        .header("range", &range_hdr)
        .send()
        .await;
    let slice = match resp {
        Ok(r) if r.status().is_success() => r.bytes().await?.to_vec(),
        _ => Vec::new(),
    };
    f.offset += slice.len() as u64;
    Ok(Some(slice))
}

pub(super) async fn handle_data_obj_write(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
    bs: &[u8],
) -> Result<()> {
    let fd = if conn.native_prot {
        parse_opened_data_obj_inp_native(raw_bytes).l1desc_inx
    } else {
        xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    let n = write_fd(state, conn, fd, bs).await?;
    if n < 0 {
        write_api_err(stream, conn, n, "write failed").await?;
    } else {
        write_msg(stream, "RODS_API_REPLY", n, "", "", &[]).await?;
    }
    Ok(())
}

/// Write `bs` at the descriptor's offset. Returns the byte count or an iRODS error code.
pub(super) async fn write_fd(state: &AppState, conn: &mut ConnState, fd: i32, bs: &[u8]) -> Result<i32> {
    let Some(f) = conn.open_files.get_mut(&fd) else {
        return Ok(SYS_INTERNAL_ERR);
    };
    if !f.writable {
        return Ok(CAT_NO_ACCESS_PERMISSION);
    }
    if !bs.is_empty() {
        let tok = f.upload_ticket.as_deref().unwrap_or_default();
        let url = format!(
            "{}/v1/chunks/{}?offset={}",
            f.mover_url.trim_end_matches('/'),
            f.replica_id,
            f.offset
        );
        let resp = state
            .http
            .put(&url)
            .header("x-rods-ticket", tok)
            .body(bs.to_vec())
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(SYS_INTERNAL_ERR);
        }
        f.offset += bs.len() as u64;
        f.size = f.size.max(f.offset);
        f.dirty = true;
    }
    Ok(bs.len() as i32)
}

pub(super) async fn handle_data_obj_lseek(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (fd, offset, whence) = if conn.native_prot {
        let inp = parse_opened_data_obj_inp_native(raw_bytes);
        (inp.l1desc_inx, inp.offset, inp.whence)
    } else {
        (
            xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1),
            xml_tag(xml, "offset").and_then(|s| s.parse().ok()).unwrap_or(0),
            xml_tag(xml, "whence").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    let Some(f) = conn.open_files.get_mut(&fd) else {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    };
    let new_off = match whence {
        0 => offset.max(0) as u64,
        1 => (f.offset as i64 + offset).max(0) as u64,
        2 => (f.size as i64 + offset).max(0) as u64,
        _ => f.offset,
    };
    f.offset = new_off;
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i64(new_off as i64);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let out = format!("<fileLseekOut_PI>\n<offset>{new_off}</offset>\n</fileLseekOut_PI>\n");
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

pub(super) async fn handle_data_obj_close(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let fd = if conn.native_prot {
        parse_opened_data_obj_inp_native(raw_bytes).l1desc_inx
    } else {
        xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    let status = close_data_obj(state, conn, fd).await?;
    if status < 0 {
        write_api_err(stream, conn, status, "close failed").await?;
    } else {
        write_api_ok(stream, conn).await?;
    }
    Ok(())
}

/// Close a descriptor: finalize a written replica (size, checksum, PEPs). Returns 0, or
/// USER_CHKSUM_MISMATCH when the client asked to verify a checksum that does not match.
pub(super) async fn close_data_obj(state: &AppState, conn: &mut ConnState, fd: i32) -> Result<i32> {
    let mut status = 0;
    if let Some(f) = conn.open_files.remove(&fd) {
        if f.dirty {
            let tok = match f.upload_ticket {
                Some(t) => t,
                None => sign_payload(
                    &CapabilityTicket {
                        replica_id: f.replica_id,
                        op: TicketOp::Upload,
                        physical_path: f.physical_path.clone(),
                        max_bytes: u64::MAX,
                        mover_url: f.mover_url.clone(),
                        exp: Utc::now().timestamp() + 300,
                    },
                    &state.ctrl_sk,
                )?,
            };
            let base = f.mover_url.trim_end_matches('/');
            // Ensure zero-byte files exist on POSIX before finalize
            if f.size == 0 {
                let _ = state
                    .http
                    .post(format!("{base}/v1/objects/{}/truncate?size=0", f.replica_id))
                    .header("x-rods-ticket", &tok)
                    .send()
                    .await;
            }
            let fin_resp = state
                .http
                .post(format!("{base}/v1/uploads/{}/finalize", f.replica_id))
                .header("x-rods-ticket", &tok)
                .send()
                .await?;
            let (final_size, sha2_irods) = if fin_resp.status().is_success() {
                let fin: FinalizeMoverResponse = fin_resp.json().await?;
                let receipt = verify_receipt(&fin.signed_receipt, &state.mover_vk)?;
                let digest_bytes = hex::decode(&receipt.sha256).unwrap_or_default();
                let sha2 = format!("sha2:{}", B64.encode(&digest_bytes));
                (receipt.bytes_written as i64, sha2)
            } else {
                let empty_sha = format!("sha2:{}", B64.encode(Sha256::digest([])));
                (f.size as i64, empty_sha)
            };

            sqlx::query(
                "UPDATE replicas SET size_bytes = $1, checksum = $2, status = 'good', modified_at = NOW() WHERE replica_id = $3",
            )
            .bind(final_size)
            .bind(&sha2_irods)
            .bind(f.replica_id)
            .execute(&state.pool)
            .await?;
            sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
                .bind(f.object_id)
                .execute(&state.pool)
                .await?;

            state
                .pep
                .fire_post(crate::pep::PepId::AcPostProcForPut, 0, || {
                    let mut ctx = conn.base_pep_ctx(state);
                    ctx.obj_path = f.logical_path.clone();
                    ctx.physical_path = f.physical_path.clone();
                    ctx.resc_name = f.resc_name.clone();
                    ctx.data_size = final_size;
                    ctx
                })
                .await;
            state
                .pep
                .fire_post(crate::pep::PepId::ResourceModifiedPost, 0, || {
                    let mut ctx = conn.base_pep_ctx(state);
                    ctx.obj_path = f.logical_path.clone();
                    ctx.physical_path = f.physical_path.clone();
                    ctx.resc_name = f.resc_name.clone();
                    ctx.data_size = final_size;
                    ctx
                })
                .await;
            if let Some(want) = f.verify_chksum.as_deref() {
                if !want.is_empty() && want != sha2_irods {
                    status = USER_CHKSUM_MISMATCH;
                }
            }
        }
    }
    Ok(status)
}

pub(super) async fn handle_data_obj_unlink(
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
    let (path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.kvp)
    } else {
        (xml_tag(xml, "objPath").unwrap_or_default(), xml_kvp(xml))
    };
    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::AcDataDeletePolicy, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.obj_path = path.trim_end_matches('/').to_string();
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }
    let Some((coll_path, obj_name)) = path.trim_end_matches('/').rsplit_once('/') else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let coll_path = if coll_path.is_empty() { "/" } else { coll_path };
    let Some(oid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll_path)
    .bind(obj_name)
    .fetch_optional(&state.pool)
    .await?
    else {
        // iRODS answers an unlink of a missing data object with CAT_NO_ROWS_FOUND
        // (the catalog lookup fails); clients such as yoda-portal rely on it.
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    };
    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "object", oid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::DeleteObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    // Without -f the object goes to the trash; in the trash (irmtrash) it is deleted.
    let purge = kvp.contains_key("forceFlag")
        || kvp.contains_key("irodsRmTrash")
        || kvp.contains_key("irodsAdminRmTrash")
        || super::trash::is_in_trash(&state.zone_name, path.trim_end_matches('/'));
    if purge {
        super::trash::purge_object(state, oid).await?;
    } else {
        super::trash::trash_object(state, claims, oid, path.trim_end_matches('/')).await?;
    }
    write_api_ok(stream, conn).await?;
    Ok(())
}

pub(super) async fn handle_data_obj_rename(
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
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
            return Ok(());
        }
        (paths[0].clone(), paths[1].clone())
    };
    let src = src_owned.trim_end_matches('/');
    let dst = dst_owned.trim_end_matches('/');

    let src_coll_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(src)
    .fetch_optional(&state.pool)
    .await?;

    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::AcPreProcForObjRename, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.obj_path = src.to_string();
            ctx.dst_path = dst.to_string();
            ctx.opr_type = if src_coll_id.is_some() { 12 } else { 11 };
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }

    // Permissions as on iRODS: modify on the source, create in the destination collection,
    // and the destination name must be free.
    let (dst_parent, _) = dst.rsplit_once('/').unwrap_or(("", dst));
    let dst_parent = if dst_parent.is_empty() { "/" } else { dst_parent };
    let Some(dst_parent_cid) = sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
        .bind(dst_parent)
        .fetch_optional(&state.pool)
        .await?
    else {
        write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "destination collection does not exist").await?;
        return Ok(());
    };
    let dst_taken = sqlx::query(
        "SELECT 1 FROM collections WHERE path = $1 UNION ALL \
         SELECT 1 FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $2 AND d.name = $3 LIMIT 1",
    )
    .bind(dst)
    .bind(dst_parent)
    .bind(dst.rsplit_once('/').map(|x| x.1).unwrap_or(dst))
    .fetch_optional(&state.pool)
    .await?
    .is_some();
    if dst_taken {
        write_api_err(stream, conn, CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, "destination exists").await?;
        return Ok(());
    }
    if src_coll_id.is_some() && (dst == src || dst.starts_with(&format!("{src}/"))) {
        write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "cannot move a collection into itself").await?;
        return Ok(());
    }
    if !claims.is_admin {
        let src_ok = match src_coll_id {
            Some(cid) => {
                acl::effective_permission(&state.pool, claims, "collection", cid)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    >= PermissionLevel::ModifyObject
            }
            None => {
                let oid: Option<Uuid> = match src.rsplit_once('/') {
                    Some((sc, sn)) => sqlx::query_scalar(
                        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                         WHERE c.path = $1 AND d.name = $2",
                    )
                    .bind(sc)
                    .bind(sn)
                    .fetch_optional(&state.pool)
                    .await?,
                    None => None,
                };
                match oid {
                    Some(oid) => {
                        acl::effective_permission(&state.pool, claims, "object", oid)
                            .await
                            .unwrap_or(PermissionLevel::Null)
                            >= PermissionLevel::ModifyObject
                    }
                    None => {
                        write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "source does not exist").await?;
                        return Ok(());
                    }
                }
            }
        };
        let dst_ok = acl::effective_permission(&state.pool, claims, "collection", dst_parent_cid)
            .await
            .unwrap_or(PermissionLevel::Null)
            >= PermissionLevel::CreateObject;
        if !src_ok || !dst_ok {
            write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no permission to move").await?;
            return Ok(());
        }
    }

    if let Some(cid) = src_coll_id {
        let dst_parent_id: Option<Uuid> = if dst_parent.is_empty() {
            None
        } else {
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(dst_parent)
                .fetch_optional(&state.pool)
                .await?
        };
        sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
            .bind(dst)
            .bind(dst_parent_id)
            .bind(cid)
            .execute(&state.pool)
            .await?;
        let prefix = format!("{src}/");
        sqlx::query(
            "UPDATE collections SET path = $1 || substring(path FROM $2), modified_at = NOW() WHERE path LIKE $3",
        )
        .bind(dst)
        .bind((src.len() + 1) as i32)
        .bind(format!("{prefix}%"))
        .execute(&state.pool)
        .await?;
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
        return Ok(());
    }

    if let (Some((sc, sn)), Some((dc, dn))) = (src.rsplit_once('/'), dst.rsplit_once('/')) {
        if let Some(dst_cid) = sqlx::query_scalar::<_, Uuid>(
            "SELECT collection_id FROM collections WHERE path = $1",
        )
        .bind(dc)
        .fetch_optional(&state.pool)
        .await?
        {
            sqlx::query(
                "UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() \
                 WHERE name = $3 AND collection_id = (SELECT collection_id FROM collections WHERE path = $4)",
            )
            .bind(dst_cid)
            .bind(dn)
            .bind(sn)
            .bind(sc)
            .execute(&state.pool)
            .await?;
            write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
            return Ok(());
        }
    }
    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_data_obj_truncate(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (path, new_size) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.data_size.max(0) as u64)
    } else {
        (
            xml_tag(xml, "objPath").unwrap_or_default(),
            xml_tag(xml, "dataSize").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    // Yoda's pep_api_data_obj_truncate_pre (can_data_write) only looks at locks on the
    // data object itself, so truncating a missing object reaches the catalog and fails
    // with CAT_NO_ROWS_FOUND even inside a locked folder. The portal relies on that.
    let exists = match path.trim_end_matches('/').rsplit_once('/') {
        Some((cp, name)) => sqlx::query_scalar::<_, i64>(
            "SELECT 1::bigint FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
             WHERE c.path = $1 AND d.name = $2 LIMIT 1",
        )
        .bind(cp)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        .is_some(),
        None => false,
    };
    if !exists {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    }
    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::ApiDataObjTruncatePre, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.obj_path = path.trim_end_matches('/').to_string();
            ctx.data_size = new_size as i64;
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }
    if let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') {
        if let Some(row) = sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
             JOIN replicas r ON r.object_id = d.object_id \
             JOIN resources res ON res.resource_id = r.resource_id \
             WHERE c.path = $1 AND d.name = $2 LIMIT 1",
        )
        .bind(cp)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        {
            let rid: Uuid = row.get(0);
            let ppath: String = row.get(1);
            let murl: String = row.get(2);
            let ticket = CapabilityTicket {
                replica_id: rid,
                op: TicketOp::Upload,
                physical_path: ppath,
                max_bytes: new_size + 1024,
                mover_url: murl.clone(),
                exp: Utc::now().timestamp() + 120,
            };
            let tok = sign_payload(&ticket, &state.ctrl_sk)?;
            let _ = state
                .http
                .post(format!("{}/v1/objects/{rid}/truncate?size={new_size}", murl.trim_end_matches('/')))
                .header("x-rods-ticket", tok)
                .send()
                .await;
            sqlx::query("UPDATE replicas SET size_bytes = $1, modified_at = NOW() WHERE replica_id = $2")
                .bind(new_size as i64)
                .bind(rid)
                .execute(&state.pool)
                .await?;
            write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
            return Ok(());
        }
    }
    write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_data_obj_chksum(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (path, kvp) = if conn.native_prot {
        let inp = parse_data_obj_inp_native(&mut NativeReader::new(raw));
        (inp.obj_path, inp.kvp)
    } else {
        (xml_tag(xml, "objPath").unwrap_or_default(), xml_kvp(xml))
    };
    // ichksum -f recomputes, -K verifies the stored checksum against the replica.
    let force = kvp.contains_key("forceChksum");
    let verify = kvp.contains_key("verifyChksum");
    let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') else {
        write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "no such data object").await?;
        return Ok(());
    };
    let Some(row) = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url, irods_checksum(r.checksum), d.object_id \
         FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE c.path = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num LIMIT 1",
    )
    .bind(cp)
    .bind(name)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "no such data object").await?;
        return Ok(());
    };
    let rid: Uuid = row.get(0);
    let ppath: String = row.get(1);
    let murl: String = row.get(2);
    let stored: String = row.get(3);
    let oid: Uuid = row.get(4);
    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "object", oid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::ReadObject
    {
        write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no read permission").await?;
        return Ok(());
    }
    let mut chksum = stored.clone();
    if stored.is_empty() || force || verify {
        let Some(actual) = mover_checksum(state, rid, &ppath, &murl).await else {
            write_api_err(stream, conn, SYS_INTERNAL_ERR, "cannot checksum the replica").await?;
            return Ok(());
        };
        if verify {
            if !stored.is_empty() && stored != actual {
                write_api_err(stream, conn, USER_CHKSUM_MISMATCH, "checksum mismatch").await?;
                return Ok(());
            }
        } else {
            let _ = sqlx::query("UPDATE replicas SET checksum = $1 WHERE replica_id = $2")
                .bind(&actual)
                .bind(rid)
                .execute(&state.pool)
                .await;
            chksum = actual;
        }
    }
    if conn.native_prot {
        // STR_PI: str myStr[META_STR_LEN];
        let mut b = NativeBuf::new();
        b.put_cstr(&chksum);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let out = format!("<STR_PI>\n<myStr>{}</myStr>\n</STR_PI>\n", xml_escape(&chksum));
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

/// SHA-256 of a replica as computed by its mover, in the iRODS `sha2:<base64>` spelling.
async fn mover_checksum(state: &AppState, rid: Uuid, ppath: &str, murl: &str) -> Option<String> {
    if murl.is_empty() {
        return None;
    }
    let ticket = CapabilityTicket {
        replica_id: rid,
        op: TicketOp::Vault,
        physical_path: ppath.to_string(),
        max_bytes: 0,
        mover_url: murl.to_string(),
        exp: Utc::now().timestamp() + 120,
    };
    let tok = sign_payload(&ticket, &state.ctrl_sk).ok()?;
    let resp = state
        .http
        .get(format!("{}/v1/vault/checksum", murl.trim_end_matches('/')))
        .header("x-rods-ticket", tok)
        .send()
        .await
        .ok()?;
    let v = resp.json::<serde_json::Value>().await.ok()?;
    let raw = hex::decode(v.get("sha256_hex")?.as_str()?).ok()?;
    Some(format!("sha2:{}", B64.encode(raw)))
}


pub(super) async fn handle_data_obj_copy(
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
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
            return Ok(());
        }
        (paths[0].clone(), paths[1].clone())
    };
    if src_owned.is_empty() || dst_owned.is_empty() {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    }
    let src = src_owned.trim_end_matches('/');
    let dst = dst_owned.trim_end_matches('/');

    if let crate::pep::PepDecision::Deny { code, reason } = state
        .pep
        .check_pre(crate::pep::PepId::ApiDataObjCopyPre, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.obj_path = src.to_string();
            ctx.dst_path = dst.to_string();
            ctx
        })
        .await
    {
        write_api_err(stream, conn, code, &reason).await?;
        return Ok(());
    }

    let (Some((sc, sn)), Some((dc, dn))) = (src.rsplit_once('/'), dst.rsplit_once('/')) else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let sc = if sc.is_empty() { "/" } else { sc };
    let dc = if dc.is_empty() { "/" } else { dc };

    let Some(src_row) = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url \
         FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE c.path = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(sc)
    .bind(sn)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    let src_oid: Uuid = src_row.get(0);
    let src_rid: Uuid = src_row.get(1);
    let src_ppath: String = src_row.get(2);
    let src_murl: String = src_row.get(3);

    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "object", src_oid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::ReadObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    let Some(dst_cid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(dc)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "collection", dst_cid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::CreateObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    // Download source bytes from mover
    let dl_ticket = CapabilityTicket {
        replica_id: src_rid,
        op: TicketOp::Download,
        physical_path: src_ppath,
        max_bytes: u64::MAX,
        mover_url: src_murl.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let dl_tok = sign_payload(&dl_ticket, &state.ctrl_sk)?;
    let data = state
        .http
        .get(format!("{}/v1/objects/{src_rid}", src_murl.trim_end_matches('/')))
        .header("x-rods-ticket", dl_tok)
        .send()
        .await?
        .bytes()
        .await?
        .to_vec();

    // Upsert destination object & replica
    let (dst_resc_id, dst_murl, _) = pick_default_leaf(state, None).await?;
    let existing_dst: Option<(Uuid, Uuid, String)> = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path \
         FROM data_objects d JOIN replicas r ON r.object_id = d.object_id \
         WHERE d.collection_id = $1 AND d.name = $2 LIMIT 1",
    )
    .bind(dst_cid)
    .bind(dn)
    .fetch_optional(&state.pool)
    .await?
    .map(|r| (r.get(0), r.get(1), r.get(2)));

    let (dst_oid, dst_rid, dst_ppath) = if let Some(ex) = existing_dst {
        ex
    } else {
        let oid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let rel = format!(
            "{}/{}",
            dc.trim_start_matches(&format!("/{}/", state.zone_name))
                .trim_start_matches('/'),
            dn
        );
        sqlx::query(
            "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
             VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
        )
        .bind(oid)
        .bind(dst_cid)
        .bind(dn)
        .bind(claims.principal_id)
        .execute(&state.pool)
        .await?;
        sqlx::query(
            "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
             VALUES ($1, $2, $3, 0, $4, 0, 'good')",
        )
        .bind(rid)
        .bind(oid)
        .bind(dst_resc_id)
        .bind(&rel)
        .execute(&state.pool)
        .await?;
        let _ = sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
             SELECT 'object', $1, principal_id, permission_level FROM acls \
             WHERE target_kind = 'collection' AND target_id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(oid)
        .bind(dst_cid)
        .execute(&state.pool)
        .await;
        (oid, rid, rel)
    };

    let ul_ticket = CapabilityTicket {
        replica_id: dst_rid,
        op: TicketOp::Upload,
        physical_path: dst_ppath,
        max_bytes: (data.len() as u64).max(1) + 1024,
        mover_url: dst_murl.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let ul_tok = sign_payload(&ul_ticket, &state.ctrl_sk)?;
    let base = dst_murl.trim_end_matches('/');
    let _ = state
        .http
        .post(format!("{base}/v1/objects/{dst_rid}/truncate?size={}", data.len()))
        .header("x-rods-ticket", &ul_tok)
        .send()
        .await;
    if !data.is_empty() {
        let _ = state
            .http
            .put(format!("{base}/v1/chunks/{dst_rid}?offset=0"))
            .header("x-rods-ticket", &ul_tok)
            .body(data.clone())
            .send()
            .await;
    }
    let sha2_irods = format!("sha2:{}", B64.encode(Sha256::digest(&data)));
    sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = 'good', modified_at = NOW() WHERE replica_id = $3",
    )
    .bind(data.len() as i64)
    .bind(&sha2_irods)
    .bind(dst_rid)
    .execute(&state.pool)
    .await?;
    sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
        .bind(dst_oid)
        .execute(&state.pool)
        .await?;

    state
        .pep
        .fire_post(crate::pep::PepId::AcPostProcForCopy, 0, || {
            let mut ctx = conn.base_pep_ctx(state);
            ctx.obj_path = dst.to_string();
            ctx.data_size = data.len() as i64;
            ctx
        })
        .await;

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}
