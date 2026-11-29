//! Checked, chunked data movement between rods-ctrl and rods-mover.
//!
//! Every helper here checks the mover's HTTP status and returns an error instead of carrying
//! on, and every write ends with a mover finalize whose signed receipt (size and sha256 of
//! what the mover actually stored) is what goes into the catalog. Bodies sent to the mover
//! are at most [`CHUNK_SIZE`], well under its request body limit, so objects of any size can
//! be written and copied without holding them in memory.
use rods_core::ReplicaStatus;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use futures::StreamExt;
use rods_core::{sign_payload, verify_receipt, CapabilityTicket, FinalizeMoverResponse, TicketOp};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::AppState;

/// Largest body sent to the mover in one request (the mover accepts up to 64 MiB).
pub const CHUNK_SIZE: usize = 8 * 1024 * 1024;
/// Chunk uploads in flight at once during a copy.
const COPY_PARALLEL_PUTS: usize = 4;
/// Lifetime of tickets minted here. Long operations re-sign before each request, so this
/// only has to cover one request.
const TICKET_TTL_SECS: i64 = 900;
/// Re-sign a cached ticket when it has less than this left.
pub const TICKET_REFRESH_MARGIN_SECS: i64 = 300;

/// One replica as the mover sees it.
#[derive(Clone, Debug)]
pub struct ReplicaLoc {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
}

impl ReplicaLoc {
    fn base(&self) -> &str {
        self.mover_url.trim_end_matches('/')
    }
}

/// What the mover reported after finalize.
#[derive(Clone, Debug)]
pub struct Written {
    pub bytes: u64,
    pub sha256_hex: String,
    /// The mover's signed commit receipt, for `/v1/transfers/upload/complete`.
    pub signed_receipt: String,
}

impl Written {
    /// The checksum in iRODS catalog form (`sha2:<base64>`).
    pub fn irods_checksum(&self) -> String {
        sha2_irods_from_hex(&self.sha256_hex)
    }
}

pub fn sha2_irods_from_hex(hex_digest: &str) -> String {
    format!(
        "sha2:{}",
        B64.encode(hex::decode(hex_digest).unwrap_or_default())
    )
}

pub fn ticket(state: &AppState, loc: &ReplicaLoc, op: TicketOp, ttl_secs: i64) -> Result<String> {
    sign_payload(
        &CapabilityTicket {
            replica_id: loc.replica_id,
            op,
            physical_path: loc.physical_path.clone(),
            max_bytes: u64::MAX,
            mover_url: loc.mover_url.clone(),
            exp: Utc::now().timestamp() + ttl_secs,
        },
        &state.ctrl_sk,
    )
}

/// A ticket that re-signs itself once it gets close to expiry, for transfers that outlive
/// a single ticket.
pub struct FreshTicket {
    loc: ReplicaLoc,
    op: TicketOp,
    token: String,
    exp: i64,
}

impl FreshTicket {
    pub fn new(state: &AppState, loc: &ReplicaLoc, op: TicketOp) -> Result<Self> {
        let exp = Utc::now().timestamp() + TICKET_TTL_SECS;
        Ok(Self {
            loc: loc.clone(),
            op,
            token: ticket(state, loc, op, TICKET_TTL_SECS)?,
            exp,
        })
    }

    pub fn get(&mut self, state: &AppState) -> Result<String> {
        if self.exp - Utc::now().timestamp() < TICKET_REFRESH_MARGIN_SECS {
            *self = Self::new(state, &self.loc, self.op)?;
        }
        Ok(self.token.clone())
    }
}

async fn check(resp: reqwest::Response, what: &str) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    bail!(
        "mover {what} failed: HTTP {status}: {}",
        body.chars().take(300).collect::<String>()
    )
}

/// Set the replica's length (`truncate(2)` on POSIX, the staged file on object stores).
pub async fn truncate(state: &AppState, loc: &ReplicaLoc, tok: &str, size: u64) -> Result<()> {
    let resp = state
        .http
        .post(format!(
            "{}/v1/objects/{}/truncate?size={size}",
            loc.base(),
            loc.replica_id
        ))
        .header("x-rods-ticket", tok)
        .send()
        .await
        .context("mover truncate request")?;
    check(resp, "truncate").await?;
    Ok(())
}

/// Write one body (at most [`CHUNK_SIZE`]) at `offset`.
pub async fn put_chunk(
    http: &reqwest::Client,
    loc: &ReplicaLoc,
    tok: &str,
    offset: u64,
    body: Bytes,
) -> Result<()> {
    let resp = http
        .put(format!(
            "{}/v1/chunks/{}?offset={offset}",
            loc.base(),
            loc.replica_id
        ))
        .header("x-rods-ticket", tok)
        .body(body)
        .send()
        .await
        .context("mover chunk request")?;
    check(resp, "chunk write").await?;
    Ok(())
}

/// Write `data` at `offset`, split into chunks no larger than [`CHUNK_SIZE`].
pub async fn put_bytes(
    state: &AppState,
    loc: &ReplicaLoc,
    tok: &mut FreshTicket,
    offset: u64,
    data: &Bytes,
) -> Result<()> {
    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + CHUNK_SIZE).min(data.len());
        put_chunk(
            &state.http,
            loc,
            &tok.get(state)?,
            offset + pos as u64,
            data.slice(pos..end),
        )
        .await?;
        pos = end;
    }
    Ok(())
}

/// Make sure the replica's file exists without changing its contents (an empty chunk write).
pub async fn touch(state: &AppState, loc: &ReplicaLoc, tok: &str) -> Result<()> {
    put_chunk(&state.http, loc, tok, 0, Bytes::new()).await
}

/// Finalize an upload: the mover hashes what it stored and signs a receipt.
pub async fn finalize(state: &AppState, loc: &ReplicaLoc, tok: &str) -> Result<Written> {
    let resp = state
        .http
        .post(format!(
            "{}/v1/uploads/{}/finalize",
            loc.base(),
            loc.replica_id
        ))
        .header("x-rods-ticket", tok)
        .send()
        .await
        .context("mover finalize request")?;
    let fin: FinalizeMoverResponse = check(resp, "finalize").await?.json().await?;
    let receipt = verify_receipt(&fin.signed_receipt, &state.mover_vk)?;
    if receipt.replica_id != loc.replica_id {
        bail!(
            "mover receipt is for replica {}, expected {}",
            receipt.replica_id,
            loc.replica_id
        );
    }
    Ok(Written {
        bytes: receipt.bytes_written,
        sha256_hex: receipt.sha256,
        signed_receipt: fin.signed_receipt,
    })
}

/// Replace the replica's contents with `data`: truncate, chunked writes, finalize. The
/// returned size and checksum come from the mover and are checked against `data`.
pub async fn write_all(state: &AppState, loc: &ReplicaLoc, data: Bytes) -> Result<Written> {
    let mut tok = FreshTicket::new(state, loc, TicketOp::Upload)?;
    truncate(state, loc, &tok.get(state)?, 0).await?;
    if data.is_empty() {
        touch(state, loc, &tok.get(state)?).await?;
    } else {
        put_bytes(state, loc, &mut tok, 0, &data).await?;
    }
    let written = finalize(state, loc, &tok.get(state)?).await?;
    let want_sha = hex::encode(Sha256::digest(&data));
    if written.bytes != data.len() as u64 || written.sha256_hex != want_sha {
        bail!(
            "mover stored {} bytes (sha256 {}), expected {} bytes (sha256 {want_sha})",
            written.bytes,
            written.sha256_hex,
            data.len()
        );
    }
    Ok(written)
}

/// Read `len` bytes at `offset` (fewer at end of file).
pub async fn read_range(
    state: &AppState,
    loc: &ReplicaLoc,
    offset: u64,
    len: u64,
) -> Result<Bytes> {
    if len == 0 {
        return Ok(Bytes::new());
    }
    let tok = ticket(state, loc, TicketOp::Download, TICKET_TTL_SECS)?;
    let resp = state
        .http
        .get(format!("{}/v1/objects/{}", loc.base(), loc.replica_id))
        .header("x-rods-ticket", tok)
        .header("range", format!("bytes={offset}-{}", offset + len - 1))
        .send()
        .await
        .context("mover read request")?;
    if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
        return Ok(Bytes::new());
    }
    Ok(check(resp, "read").await?.bytes().await?)
}

/// Stream the source replica into the destination replica in [`CHUNK_SIZE`] pieces, with a
/// few chunk uploads in flight, then finalize the destination. Memory use is bounded by
/// about `COPY_PARALLEL_PUTS + 1` chunks whatever the object size. Fails unless the mover's
/// receipt for the destination matches the bytes read from the source.
pub async fn copy_replica(state: &AppState, src: &ReplicaLoc, dst: &ReplicaLoc) -> Result<Written> {
    let dl = ticket(state, src, TicketOp::Download, TICKET_TTL_SECS)?;
    let resp = state
        .http
        .get(format!("{}/v1/objects/{}", src.base(), src.replica_id))
        .header("x-rods-ticket", dl)
        .send()
        .await
        .context("mover source read request")?;
    let resp = check(resp, "source read").await?;
    if resp.status() != reqwest::StatusCode::OK {
        // e.g. 202 when a Glacier restore was started instead of returning data
        bail!(
            "source replica is not readable now (mover returned HTTP {})",
            resp.status()
        );
    }
    let expected_len = resp.content_length();

    let mut up = FreshTicket::new(state, dst, TicketOp::Upload)?;
    truncate(state, dst, &up.get(state)?, 0).await?;

    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let mut buf = BytesMut::with_capacity(CHUNK_SIZE);
    let mut in_flight: JoinSet<Result<()>> = JoinSet::new();
    let mut body = resp.bytes_stream();

    let spawn_put = |in_flight: &mut JoinSet<Result<()>>, tok: String, off: u64, chunk: Bytes| {
        let http = state.http.clone();
        let dst = dst.clone();
        in_flight.spawn(async move { put_chunk(&http, &dst, &tok, off, chunk).await });
    };

    loop {
        let next = tokio::time::timeout(Duration::from_secs(300), body.next())
            .await
            .map_err(|_| anyhow!("source read stalled for 300 s"))?;
        let piece = match next {
            Some(p) => p.context("source read")?,
            None => break,
        };
        hasher.update(&piece);
        let mut piece = piece;
        while !piece.is_empty() {
            let take = (CHUNK_SIZE - buf.len()).min(piece.len());
            buf.extend_from_slice(&piece.split_to(take));
            if buf.len() == CHUNK_SIZE {
                while in_flight.len() >= COPY_PARALLEL_PUTS {
                    in_flight.join_next().await.expect("non-empty")??;
                }
                let chunk =
                    std::mem::replace(&mut buf, BytesMut::with_capacity(CHUNK_SIZE)).freeze();
                let len = chunk.len() as u64;
                spawn_put(&mut in_flight, up.get(state)?, offset, chunk);
                offset += len;
            }
        }
    }
    if !buf.is_empty() {
        let chunk = buf.freeze();
        let len = chunk.len() as u64;
        spawn_put(&mut in_flight, up.get(state)?, offset, chunk);
        offset += len;
    }
    while let Some(res) = in_flight.join_next().await {
        res??;
    }
    if offset == 0 {
        touch(state, dst, &up.get(state)?).await?;
    }
    if let Some(n) = expected_len {
        if n != offset {
            bail!("source read ended after {offset} of {n} bytes");
        }
    }

    let written = finalize(state, dst, &up.get(state)?).await?;
    let read_sha = hex::encode(hasher.finalize());
    if written.bytes != offset || written.sha256_hex != read_sha {
        bail!(
            "copy verification failed: read {offset} bytes (sha256 {read_sha}), mover stored {} bytes (sha256 {})",
            written.bytes,
            written.sha256_hex
        );
    }
    Ok(written)
}

/// Best-effort removal of a replica's file, after a failed write or once its catalog rows
/// are gone: a file left behind is an orphan, not an error, so failures are only logged.
pub async fn delete_quietly(state: &AppState, loc: &ReplicaLoc) {
    if loc.mover_url.is_empty() {
        return;
    }
    let Ok(tok) = ticket(state, loc, TicketOp::Delete, 120) else {
        return;
    };
    if let Err(e) = state
        .http
        .delete(format!("{}/v1/objects/{}", loc.base(), loc.replica_id))
        .header("x-rods-ticket", tok)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        tracing::warn!(replica = %loc.replica_id, error = %e, "could not delete the replica file");
    }
}

/// Undo the catalog side of a failed write. A destination created for this write is removed
/// (catalog rows and any partial file); an existing replica whose old contents were already
/// truncated is marked stale so nobody reads it as good data.
pub async fn abandon_write(state: &AppState, object_id: Uuid, loc: &ReplicaLoc, created: bool) {
    if created {
        if let Err(e) = sqlx::query("DELETE FROM data_objects WHERE object_id = $1")
            .bind(object_id)
            .execute(&state.pool)
            .await
        {
            tracing::warn!(object = %object_id, error = %e, "could not remove the catalog entry of a failed write");
        }
        delete_quietly(state, loc).await;
    } else if let Err(e) = sqlx::query(
        "UPDATE replicas SET status = $2, modified_at = NOW() WHERE replica_id = $1",
    )
    .bind(loc.replica_id)
    .bind(ReplicaStatus::Stale)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(replica = %loc.replica_id, error = %e, "could not mark the replica of a failed write stale");
    }
}

/// sha256 of the stored bytes, computed by the mover, in catalog form (`sha2:<base64>`).
pub async fn vault_checksum(state: &AppState, loc: &ReplicaLoc) -> Result<String> {
    let tok = sign_payload(
        &CapabilityTicket {
            replica_id: loc.replica_id,
            op: TicketOp::Vault,
            physical_path: loc.physical_path.clone(),
            max_bytes: 0,
            mover_url: loc.mover_url.clone(),
            exp: Utc::now().timestamp() + TICKET_TTL_SECS,
        },
        &state.ctrl_sk,
    )?;
    let resp = state
        .http
        .get(format!("{}/v1/vault/checksum", loc.base()))
        .header("x-rods-ticket", tok)
        .send()
        .await
        .context("mover checksum request")?;
    let v: serde_json::Value = check(resp, "checksum").await?.json().await?;
    let hex_s = v
        .get("sha256_hex")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("mover checksum reply has no sha256_hex"))?;
    Ok(sha2_irods_from_hex(hex_s))
}
