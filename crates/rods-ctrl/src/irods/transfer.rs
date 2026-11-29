//! `DATA_OBJ_PUT_AN` / `DATA_OBJ_GET_AN` / `OPR_COMPLETE_AN`: the calls `iput`, `iget` and
//! `irsync` use (python-irodsclient uses open/read/write/close instead).
//!
//! Objects up to [`SINGLE_BUF_MAX`] travel inside the API message (`dataIncluded`). Larger
//! objects get a `PortalOprOut` with `numThreads = 0`: the client then streams the data over
//! this connection with `DATA_OBJ_WRITE`/`DATA_OBJ_READ` on the returned descriptor and ends
//! with `OPR_COMPLETE`. That is the iRODS single-stream fallback; no portal ports are opened.
use std::collections::HashMap;

use anyhow::Result;
use sqlx::Row;

use crate::irods_native::{parse_data_obj_inp_native, NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream};
use crate::AppState;

use super::data_obj::{close_data_obj, open_data_obj, read_fd, write_fd};
use super::*;

/// iRODS `MAX_SZ_FOR_SINGLE_BUF`: 32 MiB.
const SINGLE_BUF_MAX: i64 = 32 * 1024 * 1024;
/// `O_WRONLY | O_CREAT | O_TRUNC`.
const PUT_OPEN_FLAGS: i32 = O_WRONLY | O_CREAT | O_TRUNC;

pub(super) struct PutGetInp {
    pub(super) path: String,
    pub(super) data_size: i64,
    pub(super) kvp: HashMap<String, String>,
}

pub(super) fn parse_inp(conn: &ConnState, xml: &str, raw: &[u8]) -> PutGetInp {
    if conn.native_prot {
        let inp = parse_data_obj_inp_native(&mut NativeReader::new(raw));
        PutGetInp {
            path: inp.obj_path,
            data_size: inp.data_size,
            kvp: inp.kvp,
        }
    } else {
        PutGetInp {
            path: xml_tag(xml, "objPath").unwrap_or_default(),
            data_size: xml_tag(xml, "dataSize").and_then(|s| s.parse().ok()).unwrap_or(0),
            kvp: xml_kvp(xml),
        }
    }
}

/// `PortalOprOut_PI`: `int status; int l1descInx; int numThreads; str chksum[NAME_LEN];
/// struct PortList_PI;` with an empty port list (no parallel ports).
fn portal_opr_out(conn: &ConnState, l1desc: i32, chksum: &str) -> (Vec<u8>, String) {
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(0); // status
        b.put_i32(l1desc);
        b.put_i32(0); // numThreads
        b.put_cstr(chksum);
        // PortList_PI: int portNum; int cookie; int sock; int windowSize; str hostAddr;
        for _ in 0..4 {
            b.put_i32(0);
        }
        b.put_cstr("");
        (b.into_bytes(), String::new())
    } else {
        let xml = format!(
            "<PortalOprOut_PI>\n<status>0</status>\n<l1descInx>{l1desc}</l1descInx>\n<numThreads>0</numThreads>\n\
             <chksum>{}</chksum>\n<PortList_PI>\n<portNum>0</portNum>\n<cookie>0</cookie>\n<sock>0</sock>\n\
             <windowSize>0</windowSize>\n<hostAddr></hostAddr>\n</PortList_PI>\n</PortalOprOut_PI>\n",
            xml_escape(chksum)
        );
        (Vec::new(), xml)
    }
}

async fn write_reply(
    stream: &mut IrodsStream,
    conn: &ConnState,
    status: i32,
    body: (Vec<u8>, String),
    bs: &[u8],
) -> Result<()> {
    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", status, &body.0, &[], bs).await
    } else {
        write_msg(stream, "RODS_API_REPLY", status, &body.1, "", bs).await
    }
}

async fn object_exists(state: &AppState, path: &str) -> Result<bool> {
    let Some((coll, name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(false);
    };
    let coll = if coll.is_empty() { "/" } else { coll };
    Ok(sqlx::query(
        "SELECT 1 FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll)
    .bind(name)
    .fetch_optional(&state.pool)
    .await?
    .is_some())
}

async fn stored_checksum(state: &AppState, conn: &ConnState, fd: i32) -> Result<String> {
    let Some(f) = conn.open_files.get(&fd) else {
        return Ok(String::new());
    };
    Ok(sqlx::query("SELECT irods_checksum(checksum) FROM replicas WHERE replica_id = $1")
        .bind(f.replica_id)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get::<String, _>(0))
        .unwrap_or_default())
}

pub(super) async fn handle_data_obj_put(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
    bs: &[u8],
) -> Result<()> {
    if let Err((code, msg)) = require_auth(conn) {
        write_api_err(stream, conn, code, msg).await?;
        return Ok(());
    }
    let inp = parse_inp(conn, xml, raw);
    if !inp.kvp.contains_key("forceFlag") && object_exists(state, &inp.path).await? {
        write_api_err(stream, conn, OVERWRITE_WITHOUT_FORCE_FLAG, "object exists, use -f").await?;
        return Ok(());
    }
    let fd = match open_data_obj(state, conn, true, &inp.path, PUT_OPEN_FLAGS, &inp.kvp).await? {
        Ok(fd) => fd,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, &msg).await?;
            return Ok(());
        }
    };
    // iput -K: the client sends its checksum; close_data_obj compares it with the replica's.
    if let (Some(f), Some(want)) = (conn.open_files.get_mut(&fd), inp.kvp.get("verifyChksum")) {
        f.verify_chksum = Some(want.clone());
    }

    if inp.kvp.contains_key("dataIncluded") {
        let n = write_fd(state, conn, fd, bytes::Bytes::copy_from_slice(bs)).await?;
        if n < 0 {
            crate::best_effort::log_and_continue(close_data_obj(state, conn, fd).await, "close after failed put");
            write_api_err(stream, conn, n, "write failed").await?;
            return Ok(());
        }
        let status = close_data_obj(state, conn, fd).await?;
        if status < 0 {
            write_api_err(stream, conn, status, "put failed").await?;
        } else {
            write_api_ok(stream, conn).await?;
        }
        return Ok(());
    }
    let body = portal_opr_out(conn, fd, "");
    write_reply(stream, conn, 0, body, &[]).await
}

pub(super) async fn handle_data_obj_get(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    if let Err((code, msg)) = require_auth(conn) {
        write_api_err(stream, conn, code, msg).await?;
        return Ok(());
    }
    let inp = parse_inp(conn, xml, raw);
    let fd = match open_data_obj(state, conn, false, &inp.path, 0, &inp.kvp).await? {
        Ok(fd) => fd,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, &msg).await?;
            return Ok(());
        }
    };
    let size = conn.open_files.get(&fd).map(|f| f.size as i64).unwrap_or(0);
    let chksum = stored_checksum(state, conn, fd).await?;
    let _ = inp.data_size;
    if size <= SINGLE_BUF_MAX {
        let data = read_fd(state, conn, fd, size as usize).await?.unwrap_or_default();
        let _ = close_data_obj(state, conn, fd).await?;
        if (data.len() as i64) < size {
            write_api_err(stream, conn, SYS_INTERNAL_ERR, "short read from the mover").await?;
            return Ok(());
        }
        // Status 0 tells the client the data is in the reply's byte stream.
        let body = portal_opr_out(conn, 0, &chksum);
        return write_reply(stream, conn, 0, body, &data).await;
    }
    // A positive status and no data: the client reads with DATA_OBJ_READ on l1descInx.
    let body = portal_opr_out(conn, fd, &chksum);
    write_reply(stream, conn, fd, body, &[]).await
}

/// `OPR_COMPLETE_AN` (`INT_PI`): ends a streamed put/get. A negative value is the client's
/// error status; the descriptor is then unknown, so only an exact match is closed.
pub(super) async fn handle_opr_complete(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let v = if conn.native_prot {
        NativeReader::new(raw).get_i32().unwrap_or(-1)
    } else {
        xml_tag(xml, "myInt").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    if v < 0 || !conn.open_files.contains_key(&v) {
        write_api_ok(stream, conn).await?;
        return Ok(());
    }
    let status = close_data_obj(state, conn, v).await?;
    if status < 0 {
        write_api_err(stream, conn, status, "transfer failed").await?;
    } else {
        write_api_ok(stream, conn).await?;
    }
    Ok(())
}
