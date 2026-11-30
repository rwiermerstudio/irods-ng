//! Data object stat, streaming open/read/write/lseek/close, unlink, rename, truncate, chksum, copy.
use rods_core::TargetKind;
use anyhow::Result;
use rods_core::PermissionLevel;
use sqlx::Row;
use uuid::Uuid;

use crate::acl;
use crate::irods_native::{
    parse_data_obj_inp_native, parse_opened_data_obj_inp_native, NativeBuf, NativeReader,
};
use crate::irods_wire::{
    write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream,
};
use crate::mover;
use crate::ops;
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
    use crate::error::OpError;
    let ctx = conn.op_ctx(state)?;
    let raw = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        parse_data_obj_inp_native(&mut r).obj_path
    } else {
        xml_tag(xml, "objPath").unwrap_or_default()
    };
    let raw = if raw.trim_end_matches('/').is_empty() { "/" } else { raw.as_str() };
    let Ok(path) = crate::path::LogicalPath::parse(raw) else {
        write_msg(stream, "RODS_API_REPLY", USER_FILE_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let s = match ops::stat::stat(&ctx, &path).await {
        Ok(s) => s,
        Err(OpError::NotFound(_)) => {
            write_msg(stream, "RODS_API_REPLY", USER_FILE_DOES_NOT_EXIST, "", "", &[]).await?;
            return Ok(());
        }
        // Without ReadMetadata only a session ticket shows the target; otherwise it does
        // not exist.
        Err(OpError::Denied(_)) => match ops::stat::lookup(&ctx, &path).await? {
            Some(s)
                if super::ticket::ticket_allows(
                    state,
                    conn,
                    path.as_str(),
                    (s.kind == TargetKind::Object).then_some(s.row.id),
                    false,
                    false,
                )
                .await? =>
            {
                s
            }
            _ => return Err(IrodsError::code(USER_FILE_DOES_NOT_EXIST).into()),
        },
        Err(e) => return Err(e.into()),
    };
    let obj_type = if s.kind == TargetKind::Collection { COLL_OBJ_T } else { DATA_OBJ_T };
    let r = &s.row;
    write_obj_stat_reply(stream, conn, r.size, obj_type, &r.id_str, &r.checksum, &r.owner, &r.owner_zone, r.ctime, r.mtime)
        .await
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
///
/// A write opened by this descriptor goes through `ops::write::begin`; reads and the extra
/// streams of a multi-threaded transfer (`replicaToken`) open an existing replica here.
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
        Err(e) => return Ok(Err((e.code, e.msg))),
    };
    let path = path.to_string();
    let resc_hint = kvp.get("destRescName").or_else(|| kvp.get("rescName")).map(|s| s.as_str());
    let writable = is_create || (open_flags & O_ACCMODE) != 0 || (open_flags & O_CREAT) != 0;
    let is_creating = is_create || (open_flags & O_CREAT) != 0;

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

    if writable && !secondary {
        if conn.open_files.len() >= MAX_OPEN_FILES {
            return Ok(Err((SYS_INTERNAL_ERR, String::new())));
        }
        let Ok(lpath) = crate::path::LogicalPath::parse(&path) else {
            return Ok(Err((USER_FILE_DOES_NOT_EXIST, String::new())));
        };
        let mut scope = conn.pep_scope();
        scope.cond_input = kvp.clone();
        let ticket = conn.ticket.clone();
        let ctx = crate::ctx::OpCtx::from_wire(state, &claims, conn.native_prot, scope, ticket.as_deref());
        let req = ops::write::WriteReq {
            path: lpath,
            purpose: ops::write::Purpose::Write,
            resource: resc_hint.map(str::to_string),
            create: is_creating,
            truncate: is_create || (open_flags & O_TRUNC) != 0,
            parents: false,
            open_flags,
            force: true,
            size_hint: 0,
        };
        let h = match ops::write::begin(&ctx, req).await {
            Ok(h) => h,
            Err(e) => return wire_op_error(e),
        };
        let fd = conn.next_fd;
        conn.next_fd += 1;
        conn.open_files.insert(
            fd,
            OpenFile {
                object_id: h.object_id,
                replica_id: h.replica.replica_id,
                logical_path: h.path.to_string(),
                resc_name: resc_hint.unwrap_or("irodsResc").to_string(),
                physical_path: h.replica.physical_path.clone(),
                mover_url: h.replica.mover_url.clone(),
                offset: 0,
                size: h.size,
                writable,
                dirty: is_create || h.was_truncated,
                replica_token: None,
                secondary,
                verify_chksum: None,
                write_behind: None,
                write_error: None,
                read_ahead: None,
                write: Some(h),
            },
        );
        return Ok(Ok(fd));
    }

    if writable {
        if let crate::pep::PepDecision::Deny { code, reason } = state
            .pep
            .check_pre(
                if is_creating { crate::pep::PepId::ApiDataObjCreatePre } else { crate::pep::PepId::AcPreprocForDataObjOpen },
                0,
                || {
                    let mut ctx = conn.base_pep_ctx(state);
                    ctx.obj_path = path.clone();
                    ctx.open_flags = open_flags;
                    ctx.write_flag = 1;
                    ctx.cond_input = kvp.clone();
                    ctx
                },
            )
            .await
        {
            return Ok(Err((code, reason)));
        }
    }

    let Some((coll_path, obj_name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(Err((USER_FILE_DOES_NOT_EXIST, String::new())));
    };
    let coll_path = if coll_path.is_empty() { "/" } else { coll_path };

    let Some(coll_id) = crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, coll_path)
    .await?
    else {
        return Ok(Err((USER_FILE_DOES_NOT_EXIST, String::new())));
    };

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
    let Some(row) = existing else {
        if secondary {
            return Ok(Err((SYS_REPLICA_ACCESS_TOKEN_INVALID, "replica token does not match this object".into())));
        }
        return Ok(Err((USER_FILE_DOES_NOT_EXIST, String::new())));
    };

    if conn.open_files.len() >= MAX_OPEN_FILES {
        return Ok(Err((SYS_INTERNAL_ERR, String::new())));
    }

    let object_id: Uuid = row.get(0);
    let replica_id: Uuid = row.get(1);
    let physical_path: String = row.get(2);
    let mover_url: String = row.get(3);
    let existing_size: i64 = row.get(4);
    let req_perm = if writable { PermissionLevel::ModifyObject } else { PermissionLevel::ReadObject };
    if !claims.is_admin
        && acl::effective_permission(&state.pool, &claims, TargetKind::Object, object_id)
            .await
            .unwrap_or(PermissionLevel::Null)
            < req_perm
        // A session ticket (iget -t) grants reads; write tickets are not supported here.
        && (writable || !super::ticket::ticket_allows(state, conn, &path, Some(object_id), false, true).await?)
    {
        return Ok(Err((CAT_NO_ACCESS_PERMISSION, String::new())));
    }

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
            size: existing_size.max(0) as u64,
            writable,
            // The other streams of a multi-threaded transfer never truncate what the first
            // one (and each other) wrote, and leave finalizing to it.
            dirty: is_create,
            replica_token: None,
            secondary,
            verify_chksum: None,
            write_behind: None,
            write_error: None,
            read_ahead: None,
            write: None,
        },
    );
    Ok(Ok(fd))
}

/// A service-layer error as the `(code, message)` an open answers with; server-side
/// failures (database) take the connection's usual error path.
fn wire_op_error<T>(e: crate::error::OpError) -> Result<std::result::Result<T, (i32, String)>> {
    use crate::error::OpError;
    match e {
        OpError::Internal(_) => Err(e.into()),
        OpError::Policy { code, reason } => Ok(Err((code, reason))),
        OpError::Mover(ref err) => {
            tracing::error!(error = %format!("{err:#}"), "preparing the replica failed");
            Ok(Err((e.irods_code(), format!("{err:#}"))))
        }
        other => Ok(Err((other.irods_code(), String::new()))),
    }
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
    let want = (len as u64).min(f.size - f.offset);
    let loc = f.loc();
    let prefetched = match f.read_ahead.take() {
        Some(ra) if ra.offset == f.offset && ra.len == want => Some(ra.take().await),
        _ => None, // dropping a read-ahead that does not match cancels it
    };
    let slice = match prefetched {
        Some(r) => r,
        None => state.mover.read_range(&loc, f.offset, want).await.map_err(|e| format!("{e:#}")),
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
        f.read_ahead = Some(fd_io::ReadAhead::start(state.mover.clone(), loc, f.offset, next));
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
        let n = bs.len() as u64;
        let loc = f.loc();
        let wb = f.write_behind.get_or_insert_with(|| fd_io::WriteBehind::new(state.mover.clone(), loc));
        if wb.queue(f.offset, bs).await.is_err() {
            crate::best_effort::log_and_continue(flush_writes(f).await, "flush after failed write");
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
        return Err(IrodsError::code(SYS_INTERNAL_ERR).into());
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
    let Some(mut f) = conn.open_files.remove(&fd) else {
        return Ok(0);
    };
    if let Some(tok) = f.replica_token.take() {
        replica_tokens::release(&tok);
    }
    f.read_ahead = None;
    // Every queued write must be stored before the replica is finalized; a failed one
    // fails the close and leaves the replica stale rather than finalizing partial data.
    if let Err(e) = flush_writes(&mut f).await {
        tracing::error!(path = %f.logical_path, error = %e, "close: an earlier write failed");
        if !f.secondary {
            ops::write::abandon_replica(state, f.object_id, &f.loc(), false).await;
        }
        return Ok(SYS_INTERNAL_ERR);
    }
    // A descriptor opened with another descriptor's replica token (a python-irodsclient
    // transfer thread) has no write handle: finalizing is left to the one that owns the token.
    let Some(h) = f.write.as_ref().filter(|_| f.dirty) else {
        return Ok(0);
    };
    // Make sure a zero-byte object has a file before finalize, without touching data
    // that other connections may have written to the same replica.
    let fin = async {
        if f.size == 0 {
            mover::touch(&*state.mover, &h.replica).await?;
        }
        state.mover.finalize(&h.replica).await
    }
    .await;
    let written = match fin {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(path = %f.logical_path, error = %format!("{e:#}"), "finalize on close failed");
            ops::write::abandon_replica(state, f.object_id, &h.replica, false).await;
            return Ok(SYS_INTERNAL_ERR);
        }
    };
    let claims = require_auth(conn)?.clone();
    let ticket = conn.ticket.clone();
    let ctx = crate::ctx::OpCtx::from_wire(state, &claims, conn.native_prot, conn.pep_scope(), ticket.as_deref());
    match ops::write::commit(&ctx, h, &written, f.verify_chksum.as_deref()).await {
        Ok(_) => Ok(0),
        Err(crate::error::OpError::ChecksumMismatch) => Ok(USER_CHKSUM_MISMATCH),
        Err(e) => Err(e.into()),
    }
}

pub(super) async fn handle_data_obj_unlink(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.kvp)
    } else {
        (xml_tag(xml, "objPath").unwrap_or_default(), xml_kvp(xml))
    };
    use crate::ops::unlink::{unlink, UnlinkMode, UnlinkReq};
    let ctx = conn.op_ctx(state)?;
    let path = crate::path::LogicalPath::parse(&path)?;
    // Without -f the object goes to the trash; in the trash (irmtrash) it is deleted.
    let purge = ["forceFlag", "irodsRmTrash", "irodsAdminRmTrash"].iter().any(|k| kvp.contains_key(*k));
    let mode = if purge { UnlinkMode::Purge } else { UnlinkMode::Trash };
    unlink(&ctx, UnlinkReq { path, mode }).await?;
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
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            return Err(IrodsError::code(SYS_INTERNAL_ERR).into());
        }
        (paths[0].clone(), paths[1].clone())
    };
    let ctx = conn.op_ctx(state)?;
    let src = crate::path::LogicalPath::parse(&src_owned)?;
    let dst = crate::path::LogicalPath::parse(&dst_owned)?;
    crate::ops::rename::rename(&ctx, crate::ops::rename::RenameReq { src, dst }).await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_data_obj_truncate(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let ctx = conn.op_ctx(state)?;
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
    let Ok(path) = crate::path::LogicalPath::parse(&path) else {
        return Err(IrodsError::code(CAT_NO_ROWS_FOUND).into());
    };
    ops::truncate::truncate(&ctx, &path, new_size).await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

pub(super) async fn handle_data_obj_chksum(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let ctx = conn.op_ctx(state)?;
    let (path, kvp) = if conn.native_prot {
        let inp = parse_data_obj_inp_native(&mut NativeReader::new(raw));
        (inp.obj_path, inp.kvp)
    } else {
        (xml_tag(xml, "objPath").unwrap_or_default(), xml_kvp(xml))
    };
    let Ok(path) = crate::path::LogicalPath::parse(&path) else {
        return Err(IrodsError::new(USER_FILE_DOES_NOT_EXIST, "no such data object").into());
    };
    // ichksum -f recomputes, -K verifies the stored checksum against the replica.
    let req = ops::checksum::ChecksumReq {
        path,
        force: kvp.contains_key("forceChksum"),
        verify: kvp.contains_key("verifyChksum"),
    };
    let chksum = ops::checksum::checksum(&ctx, req).await?;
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

pub(super) async fn handle_data_obj_copy(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            return Err(IrodsError::code(SYS_INTERNAL_ERR).into());
        }
        (paths[0].clone(), paths[1].clone())
    };
    if src_owned.is_empty() || dst_owned.is_empty() {
        return Err(IrodsError::code(SYS_INTERNAL_ERR).into());
    }
    let (Ok(src), Ok(dst)) = (crate::path::LogicalPath::parse(&src_owned), crate::path::LogicalPath::parse(&dst_owned))
    else {
        return Err(IrodsError::code(USER_FILE_DOES_NOT_EXIST).into());
    };
    let ctx = conn.op_ctx(state)?;
    // DATA_OBJ_COPY has always ignored `destRescName`: a new destination goes to the
    // default resource.
    let req = ops::copy::CopyReq { src, dst, resource: None, force: true, parents: false };
    ops::copy::copy(&ctx, req).await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}
