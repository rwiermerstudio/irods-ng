//! `DATA_OBJ_PUT_AN` / `DATA_OBJ_GET_AN` / `OPR_COMPLETE_AN`: the calls `iput`, `iget` and
//! `irsync` use (python-irodsclient uses open/read/write/close instead).
//!
//! Objects up to [`SINGLE_BUF_MAX`] travel inside the API message (`dataIncluded`). Larger
//! objects get a `PortalOprOut` with `numThreads = 0`: the client then streams the data over
//! this connection with `DATA_OBJ_WRITE`/`DATA_OBJ_READ` on the returned descriptor and ends
//! with `OPR_COMPLETE`. That is the iRODS single-stream fallback; no portal ports are opened.
use std::collections::HashMap;

use anyhow::Result;

use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::data_obj::{close_data_obj, open_data_obj, read_fd, write_fd};
use super::packed::{write_reply, write_reply_bs, Decode, IntInp, PortalOprOut};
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

pub(super) fn parse_inp(conn: &ConnState, xml: &str, raw: &[u8]) -> Result<PutGetInp, IrodsError> {
    use super::packed::{DataObjInp, Decode};
    let inp = DataObjInp::decode(conn, xml, raw)?;
    Ok(PutGetInp {
        path: inp.obj_path,
        data_size: inp.data_size,
        kvp: inp.kvp,
    })
}

pub(super) async fn object_exists(state: &AppState, path: &str) -> Result<bool> {
    let Some((coll, name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(false);
    };
    let coll = if coll.is_empty() { "/" } else { coll };
    Ok(
        crate::catalog::objects::find_id_raw(&mut *state.pool.acquire().await?, coll, name)
            .await?
            .is_some(),
    )
}

async fn stored_checksum(state: &AppState, conn: &ConnState, fd: i32) -> Result<String> {
    let Some(f) = conn.open_files.get(&fd) else {
        return Ok(String::new());
    };
    Ok(
        crate::catalog::replicas::irods_checksum(&mut *state.pool.acquire().await?, f.replica_id)
            .await?
            .unwrap_or_default(),
    )
}

pub(super) async fn handle_data_obj_put(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
    bs: &[u8],
) -> Result<()> {
    require_auth(conn)?;
    let inp = parse_inp(conn, xml, raw)?;
    if !inp.kvp.contains_key("forceFlag") && object_exists(state, &inp.path).await? {
        return Err(IrodsError::new(OVERWRITE_WITHOUT_FORCE_FLAG, "object exists, use -f").into());
    }
    let fd = open_data_obj(state, conn, true, &inp.path, PUT_OPEN_FLAGS, &inp.kvp).await?;
    // iput -K: the client sends its checksum; close_data_obj compares it with the replica's.
    if let (Some(f), Some(want)) = (conn.open_files.get_mut(&fd), inp.kvp.get("verifyChksum")) {
        f.verify_chksum = Some(want.clone());
    }

    if inp.kvp.contains_key("dataIncluded") {
        let n = write_fd(state, conn, fd, bytes::Bytes::copy_from_slice(bs)).await?;
        if n < 0 {
            crate::best_effort::log_and_continue(
                close_data_obj(state, conn, fd).await,
                "close after failed put",
            );
            return Err(IrodsError::new(n, "write failed").into());
        }
        let status = close_data_obj(state, conn, fd).await?;
        if status < 0 {
            return Err(IrodsError::new(status, "put failed").into());
        }
        return write_api_ok(stream, conn).await;
    }
    write_reply(
        stream,
        conn,
        0,
        &PortalOprOut {
            l1desc: fd,
            chksum: "",
        },
    )
    .await
}

pub(super) async fn handle_data_obj_get(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    require_auth(conn)?;
    let inp = parse_inp(conn, xml, raw)?;
    let fd = open_data_obj(state, conn, false, &inp.path, 0, &inp.kvp).await?;
    let size = conn.open_files.get(&fd).map(|f| f.size as i64).unwrap_or(0);
    let chksum = stored_checksum(state, conn, fd).await?;
    let _ = inp.data_size;
    if size <= SINGLE_BUF_MAX {
        // A failed read is reported as the short read below, after the close.
        let data = match read_fd(state, conn, fd, size as usize).await {
            Ok(d) => d,
            Err(e) if e.is::<IrodsError>() => bytes::Bytes::new(),
            Err(e) => return Err(e),
        };
        let _ = close_data_obj(state, conn, fd).await?;
        if (data.len() as i64) < size {
            return Err(IrodsError::new(SYS_INTERNAL_ERR, "short read from the mover").into());
        }
        // Status 0 tells the client the data is in the reply's byte stream.
        return write_reply_bs(
            stream,
            conn,
            0,
            &PortalOprOut {
                l1desc: 0,
                chksum: &chksum,
            },
            &data,
        )
        .await;
    }
    // A positive status and no data: the client reads with DATA_OBJ_READ on l1descInx.
    write_reply(
        stream,
        conn,
        fd,
        &PortalOprOut {
            l1desc: fd,
            chksum: &chksum,
        },
    )
    .await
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
    let IntInp(v) = IntInp::decode(conn, xml, raw)?;
    if v < 0 || !conn.open_files.contains_key(&v) {
        write_api_ok(stream, conn).await?;
        return Ok(());
    }
    let status = close_data_obj(state, conn, v).await?;
    if status < 0 {
        return Err(IrodsError::new(status, "transfer failed").into());
    }
    write_api_ok(stream, conn).await
}
