//! The mover client: every request rods-ctrl sends to a rods-mover goes through [`Mover`].
//!
//! `AppState` holds one `Arc<dyn Mover>`. [`HttpMover`] is the real client; `FakeMover`
//! (tests only) keeps replicas in memory so ops can be tested without a mover process.
//! Capability tickets are signed only here: callers pass a [`ReplicaLoc`] and the client
//! signs a ticket for each request, so nobody else needs the control-plane signing key for
//! data movement. [`Mover::client_ticket`] is the one exception, for HTTP API clients that
//! talk to the mover themselves.
//!
//! Every call checks the mover's HTTP status, and every write ends with a finalize whose
//! signed receipt (size and sha256 of what the mover actually stored) is what goes into the
//! catalog. Bodies are at most [`CHUNK_SIZE`], so objects of any size can be written and
//! copied without holding them in memory.

use anyhow::{bail, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use rods_core::TicketOp;
use sha2::{Digest, Sha256};
use uuid::Uuid;

mod http;
pub(crate) use http::HttpMover;

#[cfg(test)]
mod fake;
#[cfg(test)]
pub(crate) use fake::FakeMover;

/// Largest body sent to the mover in one request (the mover accepts up to 64 MiB).
pub(crate) const CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// One replica as the mover sees it.
#[derive(Clone, Debug)]
pub(crate) struct ReplicaLoc {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub mover_url: String,
}

impl ReplicaLoc {
    pub(crate) fn base(&self) -> &str {
        self.mover_url.trim_end_matches('/')
    }
}

/// What the mover reported after finalize.
#[derive(Clone, Debug)]
pub(crate) struct Written {
    pub bytes: u64,
    pub sha256_hex: String,
}

impl Written {
    /// The checksum in iRODS catalog form (`sha2:<base64>`).
    pub(crate) fn irods_checksum(&self) -> String {
        sha2_irods_from_hex(&self.sha256_hex)
    }
}

pub(crate) fn sha2_irods_from_hex(hex_digest: &str) -> String {
    format!(
        "sha2:{}",
        B64.encode(hex::decode(hex_digest).unwrap_or_default())
    )
}

/// A catalog checksum (`sha2:<base64>`, or hex from before every front end stored the iRODS
/// form) as lowercase hex sha256; `None` if it is neither.
pub(crate) fn sha256_hex_from_catalog(sum: &str) -> Option<String> {
    match sum.trim().strip_prefix("sha2:") {
        Some(b64) => B64.decode(b64).ok().map(hex::encode),
        None => hex::decode(sum.trim()).ok().map(hex::encode),
    }
}

/// A mover reply passed through to an HTTP client as it is (Glacier restore).
#[derive(Clone, Debug)]
pub(crate) struct MoverReply {
    pub status: u16,
    /// `None` when the body was not JSON.
    pub body: Option<serde_json::Value>,
}

/// The admin vault endpoints (`msi_vault_*`), which work on physical paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VaultOp {
    Stat,
    Checksum,
    DirList,
}

impl VaultOp {
    pub(crate) fn endpoint(self) -> &'static str {
        match self {
            VaultOp::Stat => "stat",
            VaultOp::Checksum => "checksum",
            VaultOp::DirList => "dir_list",
        }
    }
}

#[async_trait]
pub(crate) trait Mover: Send + Sync {
    /// Set the replica's length (`truncate(2)` on POSIX, the staged file on object stores).
    async fn truncate(&self, loc: &ReplicaLoc, size: u64) -> Result<()>;
    /// Write one body (at most [`CHUNK_SIZE`]) at `offset`. An empty body creates the file
    /// without changing its contents.
    async fn put_chunk(&self, loc: &ReplicaLoc, offset: u64, body: Bytes) -> Result<()>;
    /// Read `len` bytes at `offset` (fewer at end of file, none past it).
    async fn read_range(&self, loc: &ReplicaLoc, offset: u64, len: u64) -> Result<Bytes>;
    /// Finish an upload: the mover hashes what it stored and signs a receipt, which is
    /// checked here.
    async fn finalize(&self, loc: &ReplicaLoc) -> Result<Written>;
    /// Stream `src` into `dst` and finalize `dst`. Fails unless the receipt matches the
    /// bytes read from `src`.
    async fn copy(&self, src: &ReplicaLoc, dst: &ReplicaLoc) -> Result<Written>;
    /// sha256 of the stored bytes, computed by the mover, in catalog form (`sha2:<base64>`).
    async fn checksum(&self, loc: &ReplicaLoc) -> Result<String>;
    /// Remove the replica's file. A replica without a mover URL has no file: `Ok`.
    async fn delete(&self, loc: &ReplicaLoc) -> Result<()>;
    /// Start a restore from cold storage.
    async fn restore(
        &self,
        loc: &ReplicaLoc,
        days: Option<u32>,
        tier: Option<&str>,
    ) -> Result<MoverReply>;
    /// State of a restore started with [`Mover::restore`].
    async fn restore_status(&self, loc: &ReplicaLoc) -> Result<MoverReply>;
    /// An admin vault request on a physical path; a reply that is not JSON reads as `{}`.
    async fn vault(&self, mover_url: &str, op: VaultOp, path: &str) -> Result<serde_json::Value>;
    /// A ticket for a client that talks to the mover itself (HTTP API transfers).
    fn client_ticket(
        &self,
        loc: &ReplicaLoc,
        op: TicketOp,
        max_bytes: u64,
        ttl_secs: i64,
    ) -> Result<String>;
}

/// Make sure the replica's file exists without changing its contents (an empty chunk write).
pub(crate) async fn touch(m: &dyn Mover, loc: &ReplicaLoc) -> Result<()> {
    m.put_chunk(loc, 0, Bytes::new()).await
}

/// Write `data` at `offset`, split into chunks no larger than [`CHUNK_SIZE`].
pub(crate) async fn put_bytes(
    m: &dyn Mover,
    loc: &ReplicaLoc,
    offset: u64,
    data: &Bytes,
) -> Result<()> {
    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + CHUNK_SIZE).min(data.len());
        m.put_chunk(loc, offset + pos as u64, data.slice(pos..end))
            .await?;
        pos = end;
    }
    Ok(())
}

/// Replace the replica's contents with `data`: truncate, chunked writes, finalize. The
/// returned size and checksum come from the mover and are checked against `data`.
pub(crate) async fn write_all(m: &dyn Mover, loc: &ReplicaLoc, data: Bytes) -> Result<Written> {
    m.truncate(loc, 0).await?;
    if data.is_empty() {
        touch(m, loc).await?;
    } else {
        put_bytes(m, loc, 0, &data).await?;
    }
    let written = m.finalize(loc).await?;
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

/// Best-effort removal of a replica's file, after a failed write or once its catalog rows
/// are gone: a file left behind is an orphan, not an error, so failures are only logged.
pub(crate) async fn delete_quietly(m: &dyn Mover, loc: &ReplicaLoc) {
    if let Err(e) = m.delete(loc).await {
        tracing::warn!(replica = %loc.replica_id, error = %format!("{e:#}"), "could not delete the replica file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> ReplicaLoc {
        ReplicaLoc {
            replica_id: Uuid::new_v4(),
            physical_path: "/z/a".into(),
            mover_url: "fake://m".into(),
        }
    }

    #[tokio::test]
    async fn write_all_truncates_writes_and_checks_the_receipt() {
        let m = FakeMover::default();
        let l = loc();
        m.put(&l, b"old contents that are longer");
        let w = write_all(&m, &l, Bytes::from_static(b"hello"))
            .await
            .unwrap();
        assert_eq!(w.bytes, 5);
        assert_eq!(w.sha256_hex, hex::encode(Sha256::digest(b"hello")));
        assert_eq!(m.get(&l).unwrap(), b"hello");
        // An empty write still leaves a file.
        let w = write_all(&m, &l, Bytes::new()).await.unwrap();
        assert_eq!(w.bytes, 0);
        assert_eq!(m.get(&l).unwrap(), b"");
    }

    #[tokio::test]
    async fn write_all_splits_into_chunks() {
        let m = FakeMover::default();
        let l = loc();
        let data = Bytes::from(vec![7u8; CHUNK_SIZE + 10]);
        write_all(&m, &l, data.clone()).await.unwrap();
        assert_eq!(m.chunk_writes(&l), 2);
        assert_eq!(m.get(&l).unwrap(), data);
    }

    #[tokio::test]
    async fn write_all_fails_when_the_mover_does() {
        let m = FakeMover::default();
        m.fail_next("put_chunk");
        assert!(write_all(&m, &loc(), Bytes::from_static(b"x"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn copy_read_range_checksum_and_delete() {
        let m = FakeMover::default();
        let (src, dst) = (loc(), loc());
        m.put(&src, b"0123456789");
        let w = m.copy(&src, &dst).await.unwrap();
        assert_eq!(w.bytes, 10);
        assert_eq!(m.get(&dst).unwrap(), b"0123456789");
        assert_eq!(
            m.read_range(&dst, 8, 5).await.unwrap(),
            Bytes::from_static(b"89")
        );
        assert_eq!(m.read_range(&dst, 20, 5).await.unwrap(), Bytes::new());
        assert_eq!(m.checksum(&dst).await.unwrap(), w.irods_checksum());
        m.delete(&dst).await.unwrap();
        assert!(m.get(&dst).is_none());
        assert_eq!(m.deleted(), vec![dst.replica_id]);
        // delete_quietly swallows failures.
        m.fail_next("delete");
        delete_quietly(&m, &src).await;
        assert!(m.get(&src).is_some());
    }

    #[test]
    fn irods_checksum_form() {
        let hex = "4c799b92b730ed3f452738b3de3d5120e3eb26174ecd5ced686801a18ed728d7";
        assert_eq!(
            sha2_irods_from_hex(hex),
            "sha2:THmbkrcw7T9FJziz3j1RIOPrJhdOzVztaGgBoY7XKNc="
        );
        assert_eq!(
            sha256_hex_from_catalog(&sha2_irods_from_hex(hex)).as_deref(),
            Some(hex)
        );
        assert_eq!(
            sha256_hex_from_catalog(&hex.to_ascii_uppercase()).as_deref(),
            Some(hex)
        );
        assert_eq!(sha256_hex_from_catalog("md5:abc"), None);
    }
}
