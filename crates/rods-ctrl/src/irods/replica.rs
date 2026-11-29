//! `DATA_OBJ_REPL_AN` (`irepl`), `DATA_OBJ_TRIM_AN` (`itrim`) and `DATA_OBJ_PHYMV_AN`
//! (`iphymv`), on top of the HTTP API's replicate and trim.
use anyhow::Result;
use axum::http::StatusCode;
use rods_core::{ReplicateRequest, TrimRequest};
use sqlx::Row;

use crate::irods_native::NativeBuf;
use crate::irods_wire::{write_msg, write_msg_bytes, IrodsStream};
use crate::{ApiError, AppState};

use super::transfer::parse_inp;
use super::*;

/// iRODS keywords in `DataObjInp.condInput`.
const DEST_RESC_NAME_KW: &str = "destRescName";
const RESC_NAME_KW: &str = "rescName";
const REPL_NUM_KW: &str = "replNum";
const COPIES_KW: &str = "copies";
const DEF_RESC_NAME_KW: &str = "defRescName";
const SYS_RESC_DOES_NOT_EXIST: i32 = -78000;

fn api_error_code(e: &ApiError) -> i32 {
    tracing::warn!(status = %e.0, error = %e.1, "replica operation failed");
    match e.0 {
        StatusCode::NOT_FOUND if e.1.starts_with("resource") => SYS_RESC_DOES_NOT_EXIST,
        StatusCode::NOT_FOUND => OBJ_PATH_DOES_NOT_EXIST,
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => CAT_NO_ACCESS_PERMISSION,
        StatusCode::BAD_REQUEST => CAT_INVALID_ARGUMENT,
        _ => SYS_INTERNAL_ERR,
    }
}

/// `TransferStat_PI`: `int numThreads; double bytesWritten; int flags;` ("double" is a
/// 64-bit integer in iRODS pack instructions).
async fn write_transfer_stat(stream: &mut IrodsStream, conn: &ConnState, bytes: i64) -> Result<()> {
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(0);
        b.put_i64(bytes);
        b.put_i32(0);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let xml = format!(
            "<TransferStat_PI>\n<numThreads>0</numThreads>\n<bytesWritten>{bytes}</bytesWritten>\n<flags>0</flags>\n</TransferStat_PI>\n"
        );
        write_msg(stream, "RODS_API_REPLY", 0, &xml, "", &[]).await
    }
}

fn kw<'a>(kvp: &'a std::collections::HashMap<String, String>, k: &str) -> Option<&'a str> {
    kvp.get(k).map(String::as_str).filter(|v| !v.is_empty())
}

/// Replicate to `dest` (or any other leaf). A good replica already on the target is a
/// no-op, as in iRODS. Returns the bytes copied.
async fn replicate(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    path: &str,
    dest: Option<&str>,
) -> Result<i64, ApiError> {
    let req = ReplicateRequest {
        logical_path: path.to_string(),
        target_resource: dest.map(str::to_string),
    };
    match crate::repl::replicate_inner(state, claims, &req).await {
        Ok(r) => Ok(r.size_bytes),
        Err(e) if e.0 == StatusCode::CONFLICT => Ok(0),
        Err(e) => Err(e),
    }
}

pub(super) async fn handle_data_obj_repl(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let inp = parse_inp(conn, xml, raw);
    let dest = kw(&inp.kvp, DEST_RESC_NAME_KW).or_else(|| kw(&inp.kvp, DEF_RESC_NAME_KW));
    match replicate(state, &claims, &inp.path, dest).await {
        Ok(bytes) => write_transfer_stat(stream, conn, bytes).await,
        Err(e) => write_api_err(stream, conn, api_error_code(&e), &e.1).await,
    }
}

/// `itrim [-S resc] [-n replNum] [-N copies]`: the status is the number of replicas trimmed.
pub(super) async fn handle_data_obj_trim(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let inp = parse_inp(conn, xml, raw);
    let replica_num = kw(&inp.kvp, REPL_NUM_KW).and_then(|v| v.parse().ok());
    let req = TrimRequest {
        logical_path: inp.path.clone(),
        resource_name: kw(&inp.kvp, RESC_NAME_KW).map(str::to_string),
        min_copies: kw(&inp.kvp, COPIES_KW).and_then(|v| v.parse().ok()),
    };
    match crate::repl::trim_inner(state, &claims, &req, replica_num).await {
        Ok(r) => {
            let n = r.trimmed_replicas.len() as i32;
            if conn.native_prot {
                write_msg_bytes(stream, "RODS_API_REPLY", n, &[], &[], &[]).await
            } else {
                write_msg(stream, "RODS_API_REPLY", n, "", "", &[]).await
            }
        }
        Err(e) => write_api_err(stream, conn, api_error_code(&e), &e.1).await,
    }
}

/// `iphymv -R dest [-S src | -n replNum]`: replicate to `dest`, then trim the source replica.
pub(super) async fn handle_data_obj_phymv(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let inp = parse_inp(conn, xml, raw);
    let Some(dest) = kw(&inp.kvp, DEST_RESC_NAME_KW).map(str::to_string) else {
        return write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "iphymv needs a destination resource").await;
    };
    // The source replica: -n, else -S, else the first good replica not on the destination.
    let rows = sqlx::query(
        "SELECT r.replica_num, res.name FROM replicas r JOIN resources res ON res.resource_id = r.resource_id \
         JOIN data_objects d ON d.object_id = r.object_id JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path || '/' || d.name = $1 AND r.status = 'good' ORDER BY r.replica_num",
    )
    .bind(&inp.path)
    .fetch_all(&state.pool)
    .await?;
    let want_num: Option<i32> = kw(&inp.kvp, REPL_NUM_KW).and_then(|v| v.parse().ok());
    let want_resc = kw(&inp.kvp, RESC_NAME_KW);
    let src = rows.iter().map(|r| (r.get::<i32, _>(0), r.get::<String, _>(1))).find(|(n, res)| match (want_num, want_resc) {
        (Some(w), _) => *n == w,
        (None, Some(w)) => res == w,
        (None, None) => *res != dest,
    });
    let Some((src_num, src_resc)) = src else {
        return write_api_err(stream, conn, CAT_NO_ROWS_FOUND, "no matching source replica").await;
    };
    if src_resc == dest {
        return write_transfer_stat(stream, conn, 0).await;
    }
    let bytes = match replicate(state, &claims, &inp.path, Some(&dest)).await {
        Ok(b) => b,
        Err(e) => return write_api_err(stream, conn, api_error_code(&e), &e.1).await,
    };
    let req = TrimRequest {
        logical_path: inp.path.clone(),
        resource_name: None,
        min_copies: Some(1),
    };
    match crate::repl::trim_inner(state, &claims, &req, Some(src_num)).await {
        Ok(_) => write_transfer_stat(stream, conn, bytes).await,
        Err(e) => write_api_err(stream, conn, api_error_code(&e), &e.1).await,
    }
}
