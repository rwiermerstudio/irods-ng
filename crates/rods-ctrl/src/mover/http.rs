//! [`HttpMover`]: the rods-mover HTTP API.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures::StreamExt;
use rods_core::{sign_payload, verify_receipt, CapabilityTicket, FinalizeMoverResponse, TicketOp};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{sha2_irods_from_hex, Mover, MoverReply, ReplicaLoc, VaultOp, Written, CHUNK_SIZE};

/// Chunk uploads in flight at once during a copy.
const COPY_PARALLEL_PUTS: usize = 4;
/// Lifetime of the ticket signed for one request.
const REQUEST_TICKET_TTL_SECS: i64 = 900;
/// A source read that delivers nothing for this long fails the copy.
const COPY_STALL: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub(crate) struct HttpMover {
    http: reqwest::Client,
    /// Signs capability tickets (the control plane's key).
    ticket_key: SigningKey,
    /// Verifies the movers' commit receipts.
    receipt_key: VerifyingKey,
}

impl HttpMover {
    pub(crate) fn new(
        http: reqwest::Client,
        ticket_key: SigningKey,
        receipt_key: VerifyingKey,
    ) -> Self {
        Self {
            http,
            ticket_key,
            receipt_key,
        }
    }

    fn sign(
        &self,
        replica_id: Uuid,
        op: TicketOp,
        physical_path: &str,
        mover_url: &str,
        max_bytes: u64,
        ttl_secs: i64,
    ) -> Result<String> {
        sign_payload(
            &CapabilityTicket {
                replica_id,
                op,
                physical_path: physical_path.to_string(),
                max_bytes,
                mover_url: mover_url.to_string(),
                exp: Utc::now().timestamp() + ttl_secs,
            },
            &self.ticket_key,
        )
    }

    /// A ticket for one request on `loc` that writes up to `max_bytes` (the end offset
    /// of a chunk, the size of a truncate, 0 for anything that writes nothing).
    fn ticket(&self, loc: &ReplicaLoc, op: TicketOp, max_bytes: u64) -> Result<String> {
        self.sign(
            loc.replica_id,
            op,
            &loc.physical_path,
            &loc.mover_url,
            max_bytes,
            REQUEST_TICKET_TTL_SECS,
        )
    }

    fn request(
        &self,
        method: reqwest::Method,
        url: String,
        tok: String,
    ) -> reqwest::RequestBuilder {
        self.http.request(method, url).header("x-rods-ticket", tok)
    }

    async fn restore_call(
        &self,
        method: reqwest::Method,
        loc: &ReplicaLoc,
        query: String,
    ) -> Result<MoverReply> {
        let tok = self.ticket(loc, TicketOp::Download, 0)?;
        let url = format!(
            "{}/v1/objects/{}/restore{query}",
            loc.base(),
            loc.replica_id
        );
        let resp = self.request(method, url, tok).send().await?;
        let status = resp.status().as_u16();
        let body = resp.json::<serde_json::Value>().await.ok();
        Ok(MoverReply { status, body })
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

#[async_trait]
impl Mover for HttpMover {
    async fn truncate(&self, loc: &ReplicaLoc, size: u64) -> Result<()> {
        let tok = self.ticket(loc, TicketOp::Upload, size)?;
        let url = format!(
            "{}/v1/objects/{}/truncate?size={size}",
            loc.base(),
            loc.replica_id
        );
        let resp = self
            .request(reqwest::Method::POST, url, tok)
            .send()
            .await
            .context("mover truncate request")?;
        check(resp, "truncate").await?;
        Ok(())
    }

    async fn put_chunk(&self, loc: &ReplicaLoc, offset: u64, body: Bytes) -> Result<()> {
        let end = offset
            .checked_add(body.len() as u64)
            .context("chunk end offset overflows")?;
        let tok = self.ticket(loc, TicketOp::Upload, end)?;
        let url = format!(
            "{}/v1/chunks/{}?offset={offset}",
            loc.base(),
            loc.replica_id
        );
        let resp = self
            .request(reqwest::Method::PUT, url, tok)
            .body(body)
            .send()
            .await
            .context("mover chunk request")?;
        check(resp, "chunk write").await?;
        Ok(())
    }

    async fn read_range(&self, loc: &ReplicaLoc, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let tok = self.ticket(loc, TicketOp::Download, 0)?;
        let url = format!("{}/v1/objects/{}", loc.base(), loc.replica_id);
        let resp = self
            .request(reqwest::Method::GET, url, tok)
            .header("range", format!("bytes={offset}-{}", offset + len - 1))
            .send()
            .await
            .context("mover read request")?;
        if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            return Ok(Bytes::new());
        }
        Ok(check(resp, "read")
            .await?
            .bytes()
            .await
            .context("mover read body")?)
    }

    async fn finalize(&self, loc: &ReplicaLoc) -> Result<Written> {
        let tok = self.ticket(loc, TicketOp::Upload, 0)?;
        let url = format!("{}/v1/uploads/{}/finalize", loc.base(), loc.replica_id);
        let resp = self
            .request(reqwest::Method::POST, url, tok)
            .send()
            .await
            .context("mover finalize request")?;
        let fin: FinalizeMoverResponse = check(resp, "finalize").await?.json().await?;
        let receipt = verify_receipt(&fin.signed_receipt, &self.receipt_key)?;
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
        })
    }

    /// Streams the source in [`CHUNK_SIZE`] pieces with a few chunk uploads in flight, so
    /// memory use is about `COPY_PARALLEL_PUTS + 1` chunks whatever the object size.
    async fn copy(&self, src: &ReplicaLoc, dst: &ReplicaLoc) -> Result<Written> {
        let dl = self.ticket(src, TicketOp::Download, 0)?;
        let url = format!("{}/v1/objects/{}", src.base(), src.replica_id);
        let resp = self
            .request(reqwest::Method::GET, url, dl)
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

        self.truncate(dst, 0).await?;

        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let mut buf = BytesMut::with_capacity(CHUNK_SIZE);
        let mut in_flight: JoinSet<Result<()>> = JoinSet::new();
        let mut body = resp.bytes_stream();

        let spawn_put = |in_flight: &mut JoinSet<Result<()>>, off: u64, chunk: Bytes| {
            let this = self.clone();
            let dst = dst.clone();
            in_flight.spawn(async move { this.put_chunk(&dst, off, chunk).await });
        };

        loop {
            let next = tokio::time::timeout(COPY_STALL, body.next())
                .await
                .map_err(|_| anyhow!("source read stalled for {} s", COPY_STALL.as_secs()))?;
            let mut piece = match next {
                Some(p) => p.context("source read")?,
                None => break,
            };
            hasher.update(&piece);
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
                    spawn_put(&mut in_flight, offset, chunk);
                    offset += len;
                }
            }
        }
        if !buf.is_empty() {
            let chunk = buf.freeze();
            let len = chunk.len() as u64;
            spawn_put(&mut in_flight, offset, chunk);
            offset += len;
        }
        while let Some(res) = in_flight.join_next().await {
            res??;
        }
        if offset == 0 {
            self.put_chunk(dst, 0, Bytes::new()).await?;
        }
        if let Some(n) = expected_len {
            if n != offset {
                bail!("source read ended after {offset} of {n} bytes");
            }
        }

        let written = self.finalize(dst).await?;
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

    async fn checksum(&self, loc: &ReplicaLoc) -> Result<String> {
        let tok = self.ticket(loc, TicketOp::Vault, 0)?;
        let url = format!("{}/v1/vault/checksum", loc.base());
        let resp = self
            .request(reqwest::Method::GET, url, tok)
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

    async fn delete(&self, loc: &ReplicaLoc) -> Result<()> {
        if loc.mover_url.is_empty() {
            return Ok(());
        }
        let tok = self.ticket(loc, TicketOp::Delete, 0)?;
        let url = format!("{}/v1/objects/{}", loc.base(), loc.replica_id);
        let resp = self
            .request(reqwest::Method::DELETE, url, tok)
            .send()
            .await
            .context("mover delete request")?;
        check(resp, "delete").await?;
        Ok(())
    }

    async fn restore(
        &self,
        loc: &ReplicaLoc,
        days: Option<u32>,
        tier: Option<&str>,
    ) -> Result<MoverReply> {
        let mut query = String::new();
        let mut sep = '?';
        if let Some(days) = days {
            query.push_str(&format!("{sep}days={days}"));
            sep = '&';
        }
        if let Some(tier) = tier {
            query.push_str(&format!("{sep}tier={tier}"));
        }
        self.restore_call(reqwest::Method::POST, loc, query).await
    }

    async fn restore_status(&self, loc: &ReplicaLoc) -> Result<MoverReply> {
        self.restore_call(reqwest::Method::GET, loc, String::new())
            .await
    }

    async fn vault(&self, mover_url: &str, op: VaultOp, path: &str) -> Result<serde_json::Value> {
        // Vault tickets name a physical path, not a replica.
        let tok = self.sign(Uuid::new_v4(), TicketOp::Vault, path, mover_url, 0, 120)?;
        let url = format!(
            "{}/v1/vault/{}",
            mover_url.trim_end_matches('/'),
            op.endpoint()
        );
        let resp = self.request(reqwest::Method::GET, url, tok).send().await?;
        Ok(resp.json().await.unwrap_or_else(|_| serde_json::json!({})))
    }

    fn client_ticket(
        &self,
        loc: &ReplicaLoc,
        op: TicketOp,
        max_bytes: u64,
        ttl_secs: i64,
    ) -> Result<String> {
        self.sign(
            loc.replica_id,
            op,
            &loc.physical_path,
            &loc.mover_url,
            max_bytes,
            ttl_secs,
        )
    }
}
