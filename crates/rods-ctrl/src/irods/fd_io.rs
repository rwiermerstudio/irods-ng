//! Per-descriptor pipelining between rods-ctrl and rods-mover.
//!
//! Without it, every client `DATA_OBJ_WRITE`/`DATA_OBJ_READ` waits for its own ctrl → mover
//! HTTP round trip before the client can send the next one, so a single stream spends much
//! of its time idle, and many concurrent streams cannot keep the mover busy.
//!
//! * [`WriteBehind`]: a write is acknowledged once it is queued for the mover. One task per
//!   descriptor sends the chunks in order (so the mover can keep hashing them as they
//!   arrive), with at most [`WRITE_BEHIND_DEPTH`] chunks waiting. A mover failure is
//!   returned by the next write, read or close of the descriptor, and close never finalizes
//!   a replica whose writes did not all succeed, so an error is never lost: it is reported
//!   one call later, as with buffered writes on a local file system.
//! * [`ReadAhead`]: after a read that did not reach end of file, the next range of the same
//!   length is fetched in the background, so a sequential reader gets it from memory.
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::mover_io::{self, ReplicaLoc};

/// Chunks queued per descriptor before a write waits for the mover.
pub(super) const WRITE_BEHIND_DEPTH: usize = 2;

struct Chunk {
    offset: u64,
    body: Bytes,
    ticket: String,
}

pub(crate) struct WriteBehind {
    tx: mpsc::Sender<Chunk>,
    task: JoinHandle<Result<(), String>>,
}

impl WriteBehind {
    pub(super) fn new(http: reqwest::Client, loc: ReplicaLoc) -> Self {
        let (tx, mut rx) = mpsc::channel::<Chunk>(WRITE_BEHIND_DEPTH);
        let task = tokio::spawn(async move {
            while let Some(c) = rx.recv().await {
                if let Err(e) = mover_io::put_chunk(&http, &loc, &c.ticket, c.offset, c.body).await {
                    // Dropping `rx` makes every later `queue` fail, so the error surfaces.
                    return Err(format!("{e:#}"));
                }
            }
            Ok(())
        });
        Self { tx, task }
    }

    /// Queue a chunk; waits only while [`WRITE_BEHIND_DEPTH`] chunks are already queued.
    /// `Err` means an earlier chunk failed: call [`WriteBehind::finish`] for the reason.
    pub(super) async fn queue(&self, offset: u64, body: Bytes, ticket: String) -> Result<(), ()> {
        self.tx.send(Chunk { offset, body, ticket }).await.map_err(|_| ())
    }

    /// Wait until every queued chunk is stored, and return the first failure.
    pub(super) async fn finish(self) -> Result<(), String> {
        drop(self.tx);
        match self.task.await {
            Ok(r) => r,
            Err(e) => Err(format!("write-behind task failed: {e}")),
        }
    }
}

pub(crate) struct ReadAhead {
    pub offset: u64,
    pub len: u64,
    task: Option<JoinHandle<Result<Bytes, String>>>,
}

impl ReadAhead {
    pub(super) fn start(
        http: reqwest::Client,
        url: String,
        ticket: String,
        offset: u64,
        len: u64,
    ) -> Self {
        let task = tokio::spawn(async move { fetch_range(&http, &url, &ticket, offset, len).await });
        Self { offset, len, task: Some(task) }
    }

    pub(super) async fn take(mut self) -> Result<Bytes, String> {
        let Some(task) = self.task.take() else {
            return Err("read-ahead already taken".into());
        };
        match task.await {
            Ok(r) => r,
            Err(e) => Err(format!("read-ahead task failed: {e}")),
        }
    }
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        // A prefetch nobody will use (seek, close) need not finish.
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// `GET` one byte range from the mover.
pub(super) async fn fetch_range(
    http: &reqwest::Client,
    url: &str,
    ticket: &str,
    offset: u64,
    len: u64,
) -> Result<Bytes, String> {
    let resp = http
        .get(url)
        .header("x-rods-ticket", ticket)
        .header("range", format!("bytes={offset}-{}", offset + len - 1))
        .send()
        .await
        .map_err(|e| format!("mover read request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("mover read failed: HTTP {}", resp.status()));
    }
    resp.bytes().await.map_err(|e| format!("mover read body failed: {e}"))
}
