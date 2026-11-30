//! `/v1/transfers` and `/v1/objects/copy`: uploads, downloads and copies through the mover.

use anyhow::Result;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{
    verify_receipt, CompleteUploadRequest, InitiateDownloadRequest, InitiateDownloadResponse,
    InitiateUploadRequest, InitiateUploadResponse, TicketOp,
};
use serde::Deserialize;

use crate::{ctx, error, mover, ops, path};

use crate::{authenticate, ApiError, AppState};

/// Lifetime of an HTTP API transfer ticket. The client uses one ticket for every chunk of
/// the transfer, so it has to outlast the whole transfer: 15 minutes, plus enough for the
/// object at 1 MiB/s, capped at 7 days.
pub(crate) fn transfer_ticket_ttl_secs(size_bytes: u64) -> i64 {
    let at_slow_link = size_bytes / (1024 * 1024);
    (900 + at_slow_link).min(7 * 24 * 3600) as i64
}

pub(crate) async fn initiate_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InitiateUploadRequest>,
) -> Result<Json<InitiateUploadResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let ctx = ctx::OpCtx::from_http(&state, &claims);
    let h = ops::write::begin(
        &ctx,
        http_write_req(
            &req.logical_path,
            req.resource_name.clone(),
            req.force,
            req.size_bytes,
        )?,
    )
    .await?;
    let ticket = state
        .mover
        .client_ticket(
            &h.replica,
            TicketOp::Upload,
            req.size_bytes.max(1),
            transfer_ticket_ttl_secs(req.size_bytes),
        )
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(InitiateUploadResponse {
        replica_id: h.replica.replica_id,
        mover_url: h.replica.mover_url,
        ticket,
    }))
}

/// A `write::begin` request for an HTTP upload: the client sends the whole object, so an
/// existing replica is emptied first.
pub(crate) fn http_write_req(
    path: &str,
    resource: Option<String>,
    force: bool,
    size: u64,
) -> Result<ops::write::WriteReq, ApiError> {
    Ok(ops::write::WriteReq {
        path: path::LogicalPath::parse(path)?,
        purpose: ops::write::Purpose::Write,
        resource,
        create: true,
        truncate: true,
        parents: false,
        open_flags: 0,
        force,
        size_hint: size,
    })
}

pub(crate) async fn complete_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CompleteUploadRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let receipt = verify_receipt(&req.signed_receipt, &state.mover_vk).map_err(|e| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("invalid commit receipt: {e}"),
        )
    })?;
    let ctx = ctx::OpCtx::from_http(&state, &claims);
    let h = ops::write::resume(&ctx, receipt.replica_id).await?;
    let written = mover::Written {
        bytes: receipt.bytes_written,
        sha256_hex: receipt.sha256,
    };
    ops::write::commit(&ctx, &h, &written, None).await?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
pub(crate) struct CopyObjectRequest {
    pub src_path: String,
    pub dst_path: String,
    #[serde(default)]
    pub resource_name: Option<String>,
    #[serde(default)]
    pub force: bool,
}

/// `POST /v1/objects/copy`: server-side copy of one data object. The data streams from the
/// source replica's mover to the destination's in chunks; it does not pass through the
/// client. The same ACL, quota, lock and replication rules apply as for a download followed
/// by an upload (`initiate_download`, then the HTTP write lifecycle), and the destination
/// is committed only after the mover's receipt matches the bytes read.
pub(crate) async fn copy_object_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CopyObjectRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let ctx = ctx::OpCtx::from_http(&state, &claims);
    let copy = ops::copy::CopyReq {
        src: path::LogicalPath::parse(&req.src_path)?,
        dst: path::LogicalPath::parse(&req.dst_path)?,
        resource: req.resource_name,
        force: req.force,
        parents: false,
    };
    let out = match ops::copy::copy(&ctx, copy).await {
        Ok(out) => out,
        Err(error::OpError::Mover(e)) => {
            return Err(ApiError(
                StatusCode::BAD_GATEWAY,
                format!("copy failed: {e:#}"),
            ))
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Json(serde_json::json!({
        "bytes": out.bytes,
        "sha256": out.sha256_hex,
    })))
}

pub(crate) async fn initiate_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InitiateDownloadRequest>,
) -> Result<Json<InitiateDownloadResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let ctx = ctx::OpCtx::from_http(&state, &claims);
    let h = ops::read::open(
        &ctx,
        ops::read::ReadReq {
            path: path::LogicalPath::parse(&req.logical_path)?,
            resource: req.resource_name,
        },
    )
    .await?;
    let ticket = state
        .mover
        .client_ticket(
            &h.replica,
            TicketOp::Download,
            h.size,
            transfer_ticket_ttl_secs(h.size),
        )
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(InitiateDownloadResponse {
        replica_id: h.replica.replica_id,
        size_bytes: h.size,
        // The API promises hex sha256; the catalog holds the iRODS form.
        sha256: h
            .checksum
            .as_deref()
            .and_then(crate::mover::sha256_hex_from_catalog),
        mover_url: h.replica.mover_url,
        ticket,
    }))
}
