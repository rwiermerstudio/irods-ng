//! `GET_FILE_DESCRIPTOR_INFO_APN` (20000) and `REPLICA_CLOSE_APN` (20004): the two JSON APIs
//! python-irodsclient needs for multi-threaded put/get (its default above 32 MiB). See
//! `replica_tokens` for how the extra streams find the replica.
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_tag, IrodsStream};
use crate::AppState;

use super::data_obj::close_data_obj;
use super::replica_tokens;
use super::*;

/// The JSON document of a `BinBytesBuf_PI` request, in either protocol.
pub(super) fn json_input(conn: &ConnState, xml: &str, raw: &[u8]) -> serde_json::Value {
    let bytes: Vec<u8> = if conn.native_prot {
        let mut r = NativeReader::new(raw);
        let n = r.get_i32().unwrap_or(0).max(0) as usize;
        r.get_bytes(n).map(<[u8]>::to_vec).unwrap_or_default()
    } else {
        xml_tag(xml, "buf")
            .and_then(|b| B64.decode(b.trim()).ok())
            .unwrap_or_default()
    };
    let text = String::from_utf8_lossy(&bytes);
    serde_json::from_str(text.trim_end_matches('\0')).unwrap_or(serde_json::Value::Null)
}

async fn write_json_reply(
    stream: &mut IrodsStream,
    conn: &ConnState,
    v: &serde_json::Value,
) -> Result<()> {
    write_json_reply_status(stream, conn, 0, v).await
}

/// A `BinBytesBuf_PI` JSON reply with `status` as the message status.
pub(super) async fn write_json_reply_status(
    stream: &mut IrodsStream,
    conn: &ConnState,
    status: i32,
    v: &serde_json::Value,
) -> Result<()> {
    let json = v.to_string();
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_bin_bytes_buf(json.as_bytes());
        write_msg_bytes(stream, "RODS_API_REPLY", status, &b.into_bytes(), &[], &[]).await
    } else {
        let out = format!(
            "<BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BinBytesBuf_PI>\n",
            json.len(),
            B64.encode(json.as_bytes())
        );
        write_msg(stream, "RODS_API_REPLY", status, &out, "", &[]).await
    }
}

fn fd_of(v: &serde_json::Value) -> i32 {
    v.get("fd").and_then(|x| x.as_i64()).unwrap_or(-1) as i32
}

pub(super) async fn handle_get_file_descriptor_info(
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
    let fd = fd_of(&json_input(conn, xml, raw));
    match describe_fd(state, conn, fd).await? {
        Some(reply) => write_json_reply(stream, conn, &reply).await,
        None => write_api_err(stream, conn, SYS_FILE_DESC_OUT_OF_RANGE, "no such file descriptor").await,
    }
}

/// The file descriptor information iRODS returns for an open descriptor (issuing its
/// replica token on first use).
async fn describe_fd(state: &AppState, conn: &mut ConnState, fd: i32) -> Result<Option<serde_json::Value>> {
    let Some(f) = conn.open_files.get_mut(&fd) else {
        return Ok(None);
    };
    // The owning descriptor issues the token; a stream opened with a token reports it back.
    let token = match (&f.replica_token, f.secondary) {
        (Some(t), _) => t.clone(),
        (None, false) => {
            let t = replica_tokens::issue(f.replica_id);
            f.replica_token = Some(t.clone());
            t
        }
        (None, true) => String::new(),
    };
    let (replica_num, resc_name, data_id): (i32, String, i64) = sqlx::query_as(
        "SELECT r.replica_num, res.name, COALESCE(d.legacy_id, 0)::bigint \
         FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id WHERE r.replica_id = $1",
    )
    .bind(f.replica_id)
    .fetch_optional(&state.pool)
    .await?
    .unwrap_or((0, f.resc_name.clone(), 0));
    let reply = serde_json::json!({
        "l1desc_index": fd,
        "operation_type": if f.writable { 1 } else { 2 },
        "open_flags": if f.writable { 1 } else { 0 },
        "data_size": f.size,
        "replica_token": token,
        "data_object_info": {
            "object_path": f.logical_path,
            "data_id": data_id,
            "replica_number": replica_num,
            "resource_name": resc_name,
            "resource_hierarchy": resc_name,
            "file_path": f.physical_path,
            "data_size": f.size,
        },
    });
    Ok(Some(reply))
}

/// `REPLICA_OPEN_APN` (20003, `istream`): open like DATA_OBJ_OPEN; the status is the
/// descriptor and the body its file descriptor information.
pub(super) async fn handle_replica_open(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    if let Err((code, msg)) = require_auth(conn) {
        return write_api_err(stream, conn, code, msg).await;
    }
    let (path, flags, kvp) = if conn.native_prot {
        let inp = crate::irods_native::parse_data_obj_inp_native(&mut NativeReader::new(raw));
        (inp.obj_path, inp.open_flags, inp.kvp)
    } else {
        (
            xml_tag(xml, "objPath").unwrap_or_default(),
            xml_tag(xml, "openFlags").and_then(|v| v.parse().ok()).unwrap_or(0),
            crate::irods_wire::xml_kvp(xml),
        )
    };
    const O_CREAT: i32 = 0o100;
    let create = flags & O_CREAT != 0 && !super::transfer::object_exists(state, &path).await?;
    let fd = match super::data_obj::open_data_obj(state, conn, create, &path, flags, &kvp).await? {
        Ok(fd) => fd,
        Err((code, msg)) => return write_api_err(stream, conn, code, &msg).await,
    };
    let info = describe_fd(state, conn, fd).await?.unwrap_or(serde_json::Value::Null);
    write_json_reply_status(stream, conn, fd, &info).await
}

/// Close one stream of a multi-threaded transfer. Without `update_size`/`update_status`/
/// `compute_checksum` (what python-irodsclient sends for its extra streams) it only releases
/// the descriptor; otherwise it closes and finalizes like DATA_OBJ_CLOSE.
pub(super) async fn handle_replica_close(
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
    let inp = json_input(conn, xml, raw);
    let fd = fd_of(&inp);
    let flag = |k: &str| inp.get(k).and_then(|x| x.as_bool()).unwrap_or(true);
    let finalize = flag("update_size") || flag("update_status") || flag("compute_checksum");
    let Some(f) = conn.open_files.get_mut(&fd) else {
        write_api_err(
            stream,
            conn,
            SYS_FILE_DESC_OUT_OF_RANGE,
            "no such file descriptor",
        )
        .await?;
        return Ok(());
    };
    if !finalize {
        f.dirty = false;
    }
    let status = close_data_obj(state, conn, fd).await?;
    if status < 0 {
        write_api_err(stream, conn, status, "replica close failed").await?;
    } else {
        write_api_ok(stream, conn).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_bin_bytes_buf() {
        let conn = ConnState::new("tempZone", None);
        let json = r#"{"fd": 3, "update_size": false}"#;
        let xml = format!(
            "<BinBytesBuf_PI><buflen>{}</buflen><buf>{}</buf></BinBytesBuf_PI>",
            json.len(),
            B64.encode(json)
        );
        let v = json_input(&conn, &xml, &[]);
        assert_eq!(fd_of(&v), 3);
        assert_eq!(v["update_size"], serde_json::json!(false));
    }
}
