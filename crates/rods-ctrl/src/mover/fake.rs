//! [`FakeMover`]: replicas in memory, keyed by replica id, for tests without a mover process.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use anyhow::{bail, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rods_core::TicketOp;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{sha2_irods_from_hex, Mover, MoverReply, ReplicaLoc, VaultOp, Written};

#[derive(Default)]
pub(crate) struct FakeMover {
    files: Mutex<HashMap<Uuid, Vec<u8>>>,
    chunk_writes: Mutex<HashMap<Uuid, usize>>,
    deleted: Mutex<Vec<Uuid>>,
    /// Operations whose next call fails (by trait method name).
    fail: Mutex<HashSet<&'static str>>,
}

impl FakeMover {
    /// Store `data` as the replica's file.
    pub(crate) fn put(&self, loc: &ReplicaLoc, data: &[u8]) {
        self.files
            .lock()
            .unwrap()
            .insert(loc.replica_id, data.to_vec());
    }

    pub(crate) fn get(&self, loc: &ReplicaLoc) -> Option<Vec<u8>> {
        self.get_id(loc.replica_id)
    }

    pub(crate) fn get_id(&self, replica_id: Uuid) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(&replica_id).cloned()
    }

    /// Non-empty chunk writes the replica received.
    pub(crate) fn chunk_writes(&self, loc: &ReplicaLoc) -> usize {
        self.chunk_writes
            .lock()
            .unwrap()
            .get(&loc.replica_id)
            .copied()
            .unwrap_or(0)
    }

    /// Replicas whose file was deleted, in order.
    pub(crate) fn deleted(&self) -> Vec<Uuid> {
        self.deleted.lock().unwrap().clone()
    }

    /// Make the next call of `op` (a trait method name) fail.
    pub(crate) fn fail_next(&self, op: &'static str) {
        self.fail.lock().unwrap().insert(op);
    }

    fn maybe_fail(&self, op: &'static str) -> Result<()> {
        if self.fail.lock().unwrap().remove(op) {
            bail!("fake mover: {op} failed");
        }
        Ok(())
    }

    fn stored(&self, loc: &ReplicaLoc) -> Result<Vec<u8>> {
        match self.get(loc) {
            Some(d) => Ok(d),
            None => bail!("fake mover: no file for replica {}", loc.replica_id),
        }
    }

    fn written(&self, loc: &ReplicaLoc) -> Result<Written> {
        let data = self.stored(loc)?;
        Ok(Written {
            bytes: data.len() as u64,
            sha256_hex: hex::encode(Sha256::digest(&data)),
        })
    }
}

#[async_trait]
impl Mover for FakeMover {
    async fn truncate(&self, loc: &ReplicaLoc, size: u64) -> Result<()> {
        self.maybe_fail("truncate")?;
        self.files
            .lock()
            .unwrap()
            .entry(loc.replica_id)
            .or_default()
            .resize(size as usize, 0);
        Ok(())
    }

    async fn put_chunk(&self, loc: &ReplicaLoc, offset: u64, body: Bytes) -> Result<()> {
        self.maybe_fail("put_chunk")?;
        let mut files = self.files.lock().unwrap();
        let f = files.entry(loc.replica_id).or_default();
        if !body.is_empty() {
            let end = offset as usize + body.len();
            if f.len() < end {
                f.resize(end, 0);
            }
            f[offset as usize..end].copy_from_slice(&body);
            *self
                .chunk_writes
                .lock()
                .unwrap()
                .entry(loc.replica_id)
                .or_default() += 1;
        }
        Ok(())
    }

    async fn read_range(&self, loc: &ReplicaLoc, offset: u64, len: u64) -> Result<Bytes> {
        self.maybe_fail("read_range")?;
        let data = self.stored(loc)?;
        let start = (offset as usize).min(data.len());
        let end = (offset.saturating_add(len) as usize).min(data.len());
        Ok(Bytes::copy_from_slice(&data[start..end]))
    }

    async fn finalize(&self, loc: &ReplicaLoc) -> Result<Written> {
        self.maybe_fail("finalize")?;
        self.written(loc)
    }

    async fn copy(&self, src: &ReplicaLoc, dst: &ReplicaLoc) -> Result<Written> {
        self.maybe_fail("copy")?;
        let data = self.stored(src)?;
        self.put(dst, &data);
        self.written(dst)
    }

    async fn checksum(&self, loc: &ReplicaLoc) -> Result<String> {
        self.maybe_fail("checksum")?;
        Ok(sha2_irods_from_hex(&self.written(loc)?.sha256_hex))
    }

    async fn delete(&self, loc: &ReplicaLoc) -> Result<()> {
        self.maybe_fail("delete")?;
        if loc.mover_url.is_empty() {
            return Ok(());
        }
        self.files.lock().unwrap().remove(&loc.replica_id);
        self.deleted.lock().unwrap().push(loc.replica_id);
        Ok(())
    }

    async fn restore(
        &self,
        _loc: &ReplicaLoc,
        _days: Option<u32>,
        _tier: Option<&str>,
    ) -> Result<MoverReply> {
        self.maybe_fail("restore")?;
        Ok(MoverReply {
            status: 200,
            body: Some(serde_json::json!({ "status": "available" })),
        })
    }

    async fn restore_status(&self, _loc: &ReplicaLoc) -> Result<MoverReply> {
        self.maybe_fail("restore_status")?;
        Ok(MoverReply {
            status: 200,
            body: Some(serde_json::json!({ "status": "available" })),
        })
    }

    async fn vault(
        &self,
        _mover_url: &str,
        _op: VaultOp,
        _path: &str,
    ) -> Result<serde_json::Value> {
        self.maybe_fail("vault")?;
        Ok(serde_json::json!({}))
    }

    fn client_ticket(
        &self,
        loc: &ReplicaLoc,
        op: TicketOp,
        max_bytes: u64,
        _ttl_secs: i64,
    ) -> Result<String> {
        Ok(format!("fake-ticket:{}:{op:?}:{max_bytes}", loc.replica_id))
    }
}
