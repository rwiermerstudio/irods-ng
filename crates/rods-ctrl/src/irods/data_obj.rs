//! Data object stat, streaming open/read/write/lseek/close, unlink, rename, truncate, chksum, copy.
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rods_core::{sign_payload, CapabilityTicket, PermissionLevel, TicketOp};
use sqlx::Row;
use uuid::Uuid;

use crate::acl;
use crate::irods_native::{
    parse_data_obj_inp_native, parse_opened_data_obj_inp_native, NativeBuf, NativeReader,
};
use crate::irods_wire::{
    write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream,
};
use crate::mover_io::{self, ReplicaLoc};
use crate::AppState;

use super::replica_tokens;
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

    // `replicaToken` (from GET_FILE_DESCRIPTOR_INFO on another connection): open exactly that
    // replica, as one more stream of a multi-threaded transfer.
    let token_replica = kvp
        .get("replicaToken")
        .filter(|t| !t.is_empty())
        .map(|t| replica_tokens::lookup(t).ok_or(()));
    let token_replica = match token_replica {
        None => None,
        Some(Ok(rid)) => Some(rid),
        Some(Err(())) => return Ok(Err((SYS_REPLICA_ACCESS_TOKEN_INVALID, "unknown or expired replica token".into()))),
    };
    let secondary = token_replica.is_some();
    let existing = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url, r.size_bytes \
         FROM data_objects d \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 AND ($3::uuid IS NULL OR r.replica_id = $3) \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(obj_name)
    .bind(token_replica)
    .fetch_optional(&state.pool)
    .await?;
    if secondary && existing.is_none() {
        return Ok(Err((SYS_REPLICA_ACCESS_TOKEN_INVALID, "replica token does not match this object".into())));
    }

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
            // The other streams of a multi-threaded transfer must not truncate what the first
            // one (and each other) wrote.
            let trunc = !secondary && (is_create || (open_flags & 0x200) != 0);
            if trunc {
                let up_ticket = CapabilityTicket {
                    replica_id: rid,
                    op: TicketOp::Upload,
                    physical_path: ppath.clone(),
                    max_bytes: u64::MAX,
                    mover_url: murl.clone(),
                    exp: Utc::now().timestamp() + 120,
                };
                let tok = sign_payload(&up_ticket, &state.ctrl_sk)?;
                let loc = ReplicaLoc { replica_id: rid, physical_path: ppath.clone(), mover_url: murl.clone() };
                if let Err(e) = mover_io::truncate(state, &loc, &tok, 0).await {
                    tracing::error!(path = %path, error = %format!("{e:#}"), "truncate on open failed");
                    return Ok(Err((SYS_INTERNAL_ERR, format!("{e:#}"))));
                }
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
            // Create the empty file before the descriptor is handed out. This also lets
            // the mover hash the upload as it arrives instead of re-reading it at close.
            let loc = ReplicaLoc { replica_id: rid, physical_path: rel_path.clone(), mover_url: murl.clone() };
            let tok = mover_io::ticket(state, &loc, TicketOp::Upload, 120)?;
            if let Err(e) = mover_io::truncate(state, &loc, &tok, 0).await {
                tracing::error!(path = %path, error = %format!("{e:#}"), "creating the replica file failed");
                mover_io::abandon_write(state, oid, &loc, true).await;
                return Ok(Err((SYS_INTERNAL_ERR, format!("{e:#}"))));
            }
            (oid, rid, rel_path, murl, 0u64, true)
        };

    let (upload_ticket, download_ticket, tickets_exp) =
        sign_fd_tickets(state, replica_id, &physical_path, &mover_url, writable)?;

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
            tickets_exp,
            replica_token: None,
            secondary,
            verify_chksum: None,
            write_behind: None,
            write_error: None,
            read_ahead: None,
        },
    );
    Ok(Ok(fd))
}

/// Lifetime of the mover tickets an open descriptor holds. They are re-signed before use
/// when less than [`mover_io::TICKET_REFRESH_MARGIN_SECS`] is left, so a slow transfer can
/// keep a descriptor open for as long as it needs.
const FD_TICKET_TTL_SECS: i64 = 3600;

fn sign_fd_tickets(
    state: &AppState,
    replica_id: Uuid,
    physical_path: &str,
    mover_url: &str,
    writable: bool,
) -> Result<(Option<String>, Option<String>, i64)> {
    let loc = ReplicaLoc {
        replica_id,
        physical_path: physical_path.to_string(),
        mover_url: mover_url.to_string(),
    };
    let exp = Utc::now().timestamp() + FD_TICKET_TTL_SECS;
    let up = if writable {
        Some(mover_io::ticket(state, &loc, TicketOp::Upload, FD_TICKET_TTL_SECS)?)
    } else {
        None
    };
    let down = Some(mover_io::ticket(state, &loc, TicketOp::Download, FD_TICKET_TTL_SECS)?);
    Ok((up, down, exp))
}

/// Re-sign the descriptor's tickets if they are about to expire.
pub(super) fn refresh_fd_tickets(state: &AppState, f: &mut OpenFile) -> Result<()> {
    if f.tickets_exp - Utc::now().timestamp() < mover_io::TICKET_REFRESH_MARGIN_SECS {
        let (up, down, exp) =
            sign_fd_tickets(state, f.replica_id, &f.physical_path, &f.mover_url, f.writable)?;
        f.upload_ticket = up;
        f.download_ticket = down;
        f.tickets_exp = exp;
    }
    Ok(())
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
        Ok(slice) => write_msg(stream, "RODS_API_REPLY", slice.len() as i32, "", "", &slice).await?,
        Err(code) => write_api_err(stream, conn, code, "read failed").await?,
    }
    Ok(())
}

/// Wait for the descriptor's queued writes. `Err` with the first failure, which also stays
/// recorded so every later call on the descriptor fails.
pub(super) async fn flush_writes(f: &mut OpenFile) -> std::result::Result<(), String> {
    if let Some(wb) = f.write_behind.take() {
        if let Err(e) = wb.finish().await {
            tracing::error!(path = %f.logical_path, error = %e, "queued mover write failed");
            f.write_error.get_or_insert(e);
        }
    }
    match &f.write_error {
        Some(e) => Err(e.clone()),
        None => Ok(()),
    }
}

/// Read up to `len` bytes at the descriptor's offset, or an iRODS error code (no such
/// descriptor, or the mover failed: a failed read is never reported as end of file).
/// Sequential reads of a read-only descriptor are served from a read-ahead.
pub(super) async fn read_fd(
    state: &AppState,
    conn: &mut ConnState,
    fd: i32,
    len: usize,
) -> Result<std::result::Result<bytes::Bytes, i32>> {
    let Some(f) = conn.open_files.get_mut(&fd) else {
        return Ok(Err(SYS_INTERNAL_ERR));
    };
    // Reads must see this descriptor's own writes.
    if flush_writes(f).await.is_err() {
        return Ok(Err(SYS_INTERNAL_ERR));
    }
    if len == 0 || f.offset >= f.size {
        return Ok(Ok(bytes::Bytes::new()));
    }
    refresh_fd_tickets(state, f)?;
    let want = (len as u64).min(f.size - f.offset);
    let tok = f.download_ticket.clone().unwrap_or_default();
    let url = format!("{}/v1/objects/{}", f.mover_url.trim_end_matches('/'), f.replica_id);
    let prefetched = match f.read_ahead.take() {
        Some(ra) if ra.offset == f.offset && ra.len == want => Some(ra.take().await),
        _ => None, // dropping a read-ahead that does not match cancels it
    };
    let slice = match prefetched {
        Some(r) => r,
        None => fd_io::fetch_range(&state.http, &url, &tok, f.offset, want).await,
    };
    let slice = match slice {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(path = %f.logical_path, error = %e, "mover read failed");
            return Ok(Err(SYS_INTERNAL_ERR));
        }
    };
    f.offset += slice.len() as u64;
    // Writable descriptors can change under a prefetch; only read-only ones read ahead.
    if !f.writable && slice.len() as u64 == want && f.offset < f.size {
        let next = (len as u64).min(f.size - f.offset);
        f.read_ahead = Some(fd_io::ReadAhead::start(state.http.clone(), url, tok, f.offset, next));
    }
    Ok(Ok(slice))
}

pub(super) async fn handle_data_obj_write(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
    bs: Vec<u8>,
) -> Result<()> {
    let fd = if conn.native_prot {
        parse_opened_data_obj_inp_native(raw_bytes).l1desc_inx
    } else {
        xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    let n = write_fd(state, conn, fd, bytes::Bytes::from(bs)).await?;
    if n < 0 {
        write_api_err(stream, conn, n, "write failed").await?;
    } else {
        write_msg(stream, "RODS_API_REPLY", n, "", "", &[]).await?;
    }
    Ok(())
}

/// Write `bs` at the descriptor's offset. Returns the byte count or an iRODS error code.
/// The chunk is queued for the mover (see `fd_io`); a failure shows up on a later call.
pub(super) async fn write_fd(state: &AppState, conn: &mut ConnState, fd: i32, bs: bytes::Bytes) -> Result<i32> {
    let Some(f) = conn.open_files.get_mut(&fd) else {
        return Ok(SYS_INTERNAL_ERR);
    };
    if !f.writable {
        return Ok(CAT_NO_ACCESS_PERMISSION);
    }
    if f.write_error.is_some() {
        return Ok(SYS_INTERNAL_ERR);
    }
    if !bs.is_empty() {
        refresh_fd_tickets(state, f)?;
        let tok = f.upload_ticket.clone().unwrap_or_default();
        let n = bs.len() as u64;
        let wb = f.write_behind.get_or_insert_with(|| {
            fd_io::WriteBehind::new(
                state.http.clone(),
                ReplicaLoc {
                    replica_id: f.replica_id,
                    physical_path: f.physical_path.clone(),
                    mover_url: f.mover_url.clone(),
                },
            )
        });
        if wb.queue(f.offset, bs, tok).await.is_err() {
            let _ = flush_writes(f).await;
            return Ok(SYS_INTERNAL_ERR);
        }
        f.read_ahead = None;
        f.offset += n;
        f.size = f.size.max(f.offset);
        f.dirty = true;
        return Ok(n as i32);
    }
    Ok(0)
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
    if let Some(mut f) = conn.open_files.remove(&fd) {
        if let Some(tok) = f.replica_token.take() {
            replica_tokens::release(&tok);
        }
        f.read_ahead = None;
        // Every queued write must be stored before the replica is finalized; a failed one
        // fails the close and leaves the replica stale rather than finalizing partial data.
        if let Err(e) = flush_writes(&mut f).await {
            tracing::error!(path = %f.logical_path, error = %e, "close: an earlier write failed");
            if !f.secondary {
                let loc = ReplicaLoc {
                    replica_id: f.replica_id,
                    physical_path: f.physical_path.clone(),
                    mover_url: f.mover_url.clone(),
                };
                mover_io::abandon_write(state, f.object_id, &loc, false).await;
            }
            return Ok(SYS_INTERNAL_ERR);
        }
        // A descriptor opened with another descriptor's replica token (a python-irodsclient
        // transfer thread) leaves finalizing to the descriptor that owns the token.
        if f.dirty && !f.secondary {
            let loc = ReplicaLoc {
                replica_id: f.replica_id,
                physical_path: f.physical_path.clone(),
                mover_url: f.mover_url.clone(),
            };
            let tok = mover_io::ticket(state, &loc, TicketOp::Upload, 300)?;
            // Make sure a zero-byte object has a file before finalize, without touching data
            // that other connections may have written to the same replica.
            let fin = async {
                if f.size == 0 {
                    mover_io::touch(state, &loc, &tok).await?;
                }
                mover_io::finalize(state, &loc, &tok).await
            }
            .await;
            let written = match fin {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!(path = %f.logical_path, error = %format!("{e:#}"), "finalize on close failed");
                    mover_io::abandon_write(state, f.object_id, &loc, false).await;
                    return Ok(SYS_INTERNAL_ERR);
                }
            };
            let (final_size, sha2_irods) = (written.bytes as i64, written.irods_checksum());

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
        // One transaction, so a failure cannot leave the root moved and its children not.
        let mut tx = state.pool.begin().await?;
        sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
            .bind(dst)
            .bind(dst_parent_id)
            .bind(cid)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE collections SET path = $1 || substring(path FROM char_length($2) + 1), modified_at = NOW() \
             WHERE path LIKE $3",
        )
        .bind(dst)
        .bind(src)
        .bind(format!("{}/%", crate::like_escape(src)))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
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
    let claims = match require_auth(conn) {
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
    let oid = match path.trim_end_matches('/').rsplit_once('/') {
        Some((cp, name)) => sqlx::query_scalar::<_, Uuid>(
            "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
             WHERE c.path = $1 AND d.name = $2 LIMIT 1",
        )
        .bind(cp)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?,
        None => None,
    };
    let Some(oid) = oid else {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    };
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
    // Truncating is a write, as on iRODS (and as the other write paths check).
    if acl::effective_permission(&state.pool, claims, "object", oid)
        .await
        .unwrap_or(PermissionLevel::Null)
        < PermissionLevel::ModifyObject
    {
        write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no permission to truncate").await?;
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
            let loc = ReplicaLoc { replica_id: rid, physical_path: ticket.physical_path, mover_url: murl };
            // The catalog size follows the stored bytes, so it only changes if the mover did.
            if let Err(e) = mover_io::truncate(state, &loc, &tok, new_size).await {
                tracing::warn!(path = %path, error = %format!("{e:#}"), "DATA_OBJ_TRUNCATE: mover truncate failed");
                write_api_err(stream, conn, UNIX_FILE_TRUNCATE_ERR, "truncate failed on the storage resource").await?;
                return Ok(());
            }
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

    // Upsert destination object & replica. An existing destination keeps its replica (and
    // so its resource and mover); a new one goes to the default resource.
    let existing_dst: Option<(Uuid, Uuid, String, String)> = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url \
         FROM data_objects d JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(dst_cid)
    .bind(dn)
    .fetch_optional(&state.pool)
    .await?
    .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)));

    let (dst_oid, dst_loc, created) = if let Some((oid, rid, ppath, murl)) = existing_dst {
        if !claims.is_admin
            && acl::effective_permission(&state.pool, claims, "object", oid)
                .await
                .unwrap_or(PermissionLevel::Null)
                < PermissionLevel::ModifyObject
        {
            write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
            return Ok(());
        }
        (oid, ReplicaLoc { replica_id: rid, physical_path: ppath, mover_url: murl }, false)
    } else {
        let (dst_resc_id, dst_murl, _) = pick_default_leaf(state, None).await?;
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
        // 'intermediate' until the mover has confirmed the bytes.
        sqlx::query(
            "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
             VALUES ($1, $2, $3, 0, $4, 0, 'intermediate')",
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
        (oid, ReplicaLoc { replica_id: rid, physical_path: rel, mover_url: dst_murl }, true)
    };

    let src_loc = ReplicaLoc { replica_id: src_rid, physical_path: src_ppath, mover_url: src_murl };
    let written = match mover_io::copy_replica(state, &src_loc, &dst_loc).await {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(src, dst, error = %format!("{e:#}"), "DATA_OBJ_COPY failed");
            mover_io::abandon_write(state, dst_oid, &dst_loc, created).await;
            write_api_err(stream, conn, SYS_INTERNAL_ERR, &format!("copy failed: {e:#}")).await?;
            return Ok(());
        }
    };
    sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = 'good', modified_at = NOW() WHERE replica_id = $3",
    )
    .bind(written.bytes as i64)
    .bind(written.irods_checksum())
    .bind(dst_loc.replica_id)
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
            ctx.data_size = written.bytes as i64;
            ctx
        })
        .await;

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}
