//! [`PosixBackend`]: a vault on a POSIX filesystem (ext4/XFS/ZFS/NFS/Lustre/GPFS/CephFS/
//! BeeGFS), written and read in place with pwrite/pread/ftruncate.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use async_trait::async_trait;
use axum::body::Bytes;
#[cfg(test)]
use axum::http::StatusCode;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[cfg(test)]
use super::parse_range_header;
use super::{
    normalize_rel_key, BackendInfo, ObjectStream, ResponseRange, StorageBackend, StorageError,
    StorageResult, VaultStat, SUPPORTED_BACKENDS,
};

pub fn resolve_safe_path(vault_root: &Path, rel: &str) -> StorageResult<PathBuf> {
    let key = normalize_rel_key(vault_root.to_str(), rel)?;
    if key.is_empty() {
        return Ok(vault_root.to_path_buf());
    }
    Ok(vault_root.join(key))
}

pub struct PosixBackend {
    vault_root: PathBuf,
    upload_hashes: Arc<UploadHashes>,
}

impl PosixBackend {
    pub fn new(vault_root: PathBuf) -> Self {
        PosixBackend {
            vault_root,
            upload_hashes: Arc::default(),
        }
    }

    fn path(&self, physical_path: &str) -> StorageResult<PathBuf> {
        resolve_safe_path(&self.vault_root, physical_path)
    }
}

#[async_trait]
impl StorageBackend for PosixBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            backend: "posix".into(),
            scheme: "posix".into(),
            root: self.vault_root.display().to_string(),
            glacier_enabled: false,
            supported_backends: SUPPORTED_BACKENDS,
        }
    }

    async fn put_chunk(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        offset: u64,
        body: Bytes,
    ) -> StorageResult<()> {
        let full_path = self.path(physical_path)?;
        let hashes = self.upload_hashes.clone();
        tokio::task::spawn_blocking(move || -> StorageResult<()> {
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent).context("create vault parent dirs")?;
            }
            hashes.track_write(replica_id, offset, &body);
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&full_path)
                .with_context(|| format!("open {}", full_path.display()));
            let res = file.and_then(|f| {
                f.write_all_at(&body, offset)
                    .with_context(|| format!("pwrite at offset {offset}"))
            });
            if res.is_err() {
                hashes.forget(replica_id);
            }
            res.map_err(StorageError::from)
        })
        .await?
    }

    async fn finalize_upload(
        &self,
        replica_id: Uuid,
        physical_path: &str,
    ) -> StorageResult<(u64, String)> {
        let full_path = self.path(physical_path)?;
        let partial = self.upload_hashes.forget(replica_id);
        tokio::task::spawn_blocking(move || -> StorageResult<(u64, String)> {
            use std::io::{Seek, SeekFrom};
            let mut file = fs::File::open(&full_path)
                .with_context(|| format!("open {} for hashing", full_path.display()))?;
            // Continue from the bytes hashed as they arrived, if any.
            let (mut hasher, mut total) = match partial {
                Some(h) if h.upto <= file.metadata()?.len() => (h.hasher, h.upto),
                _ => (Sha256::new(), 0),
            };
            file.seek(SeekFrom::Start(total))?;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            Ok((total, hex::encode(hasher.finalize())))
        })
        .await?
    }

    async fn stream_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> StorageResult<ObjectStream> {
        const CHUNK: usize = 256 * 1024;
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let full_path = self.path(physical_path)?;
        let mut file = tokio::fs::File::open(&full_path)
            .await
            .with_context(|| format!("open {} for read", full_path.display()))?;
        let file_len = file.metadata().await?.len();
        if file_len == 0 {
            return Ok(ObjectStream::empty());
        }
        let range = ResponseRange::new(range_hdr, file_len)?;
        if range.start > 0 {
            file.seek(std::io::SeekFrom::Start(range.start)).await?;
        }
        let limited = file.take(range.len);
        let stream = tokio_util::io::ReaderStream::with_capacity(limited, CHUNK);
        Ok(ObjectStream {
            status: range.status,
            content_length: range.len,
            content_range: range.content_range,
            body: axum::body::Body::from_stream(stream),
        })
    }

    #[cfg(test)]
    async fn read_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> StorageResult<(StatusCode, Vec<u8>, Option<String>)> {
        let full_path = self.path(physical_path)?;
        let range_owned = range_hdr.map(|s| s.to_string());
        tokio::task::spawn_blocking(move || -> StorageResult<_> {
            let file = fs::File::open(&full_path)
                .with_context(|| format!("open {} for read", full_path.display()))?;
            let file_len = file.metadata()?.len();
            if file_len == 0 {
                return Ok((StatusCode::OK, Vec::new(), None));
            }
            if let Some(ref rh) = range_owned {
                let (start, end) = parse_range_header(rh, file_len)?;
                let len = (end - start + 1) as usize;
                let mut buf = vec![0u8; len];
                file.read_exact_at(&mut buf, start)?;
                let cr = format!("bytes {start}-{end}/{file_len}");
                Ok((StatusCode::PARTIAL_CONTENT, buf, Some(cr)))
            } else {
                let mut buf = vec![0u8; file_len as usize];
                file.read_exact_at(&mut buf, 0)?;
                Ok((StatusCode::OK, buf, None))
            }
        })
        .await?
    }

    async fn delete_object(&self, replica_id: Uuid, physical_path: &str) -> StorageResult<()> {
        let full_path = self.path(physical_path)?;
        self.upload_hashes.forget(replica_id);
        tokio::task::spawn_blocking(move || -> StorageResult<()> {
            match fs::remove_file(&full_path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(anyhow::Error::new(e)
                    .context(format!("remove {}", full_path.display()))
                    .into()),
            }
        })
        .await?
    }

    async fn truncate_object(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        size: u64,
    ) -> StorageResult<()> {
        let full_path = self.path(physical_path)?;
        let hashes = self.upload_hashes.clone();
        tokio::task::spawn_blocking(move || -> StorageResult<()> {
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&full_path)?;
            file.set_len(size)?;
            if size == 0 {
                hashes.reset(replica_id);
            } else {
                hashes.forget(replica_id);
            }
            Ok(())
        })
        .await?
    }

    async fn vault_stat(&self, physical_path: &str) -> StorageResult<VaultStat> {
        let full_path = self.path(physical_path)?;
        let stat = tokio::task::spawn_blocking(move || match fs::metadata(&full_path) {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                VaultStat {
                    exists: true,
                    is_file: meta.is_file(),
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                    mtime,
                    ..VaultStat::missing()
                }
            }
            Err(_) => VaultStat::missing(),
        })
        .await?;
        Ok(stat)
    }

    async fn vault_checksum(&self, physical_path: &str) -> StorageResult<(String, u64)> {
        let full_path = self.path(physical_path)?;
        tokio::task::spawn_blocking(move || -> StorageResult<(String, u64)> {
            let mut file = fs::File::open(&full_path)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            Ok((hex::encode(hasher.finalize()), total))
        })
        .await?
    }

    async fn vault_dir_list(&self, physical_path: &str) -> StorageResult<Vec<String>> {
        let full_path = self.path(physical_path)?;
        tokio::task::spawn_blocking(move || -> StorageResult<Vec<String>> {
            let mut out = Vec::new();
            for entry in fs::read_dir(&full_path)? {
                let entry = entry?;
                if let Some(name) = entry.file_name().to_str() {
                    out.push(name.to_string());
                }
            }
            out.sort();
            Ok(out)
        })
        .await?
    }
}

/// sha256 of a POSIX upload computed while the chunks arrive, so finalize does not have to
/// read the whole file back. Only an in-order prefix is hashed: `upto` is the end of the
/// bytes hashed so far, and finalize hashes the rest from the file. Any write that could
/// overlap hashed bytes, or bytes still to be hashed from memory, drops the state and
/// finalize falls back to hashing the whole file, so the result is always the hash of what
/// is on disk.
struct UploadHash {
    hasher: Sha256,
    upto: u64,
    /// Lowest offset written out of order (ahead of `upto`) so far.
    ahead_min: u64,
}

/// At most this many uploads are tracked; past it the table is cleared (those uploads just
/// rehash at finalize). Bounds memory if clients abandon uploads.
const MAX_TRACKED_UPLOADS: usize = 4096;

/// The uploads whose hash is being computed as they arrive, by replica id. No entry means
/// "unknown, rehash at finalize".
#[derive(Default)]
struct UploadHashes(Mutex<HashMap<Uuid, UploadHash>>);

impl UploadHashes {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, UploadHash>> {
        self.0.lock().expect("upload hash table poisoned")
    }

    /// Account for a write of `body` at `offset`, before it is written to the file.
    fn track_write(&self, replica_id: Uuid, offset: u64, body: &[u8]) {
        let mut map = self.lock();
        let Some(h) = map.get_mut(&replica_id) else {
            return;
        };
        let end = offset + body.len() as u64;
        if offset == h.upto && h.ahead_min >= end {
            h.hasher.update(body);
            h.upto = end;
        } else if offset < h.upto || (offset == h.upto && h.ahead_min < end) {
            map.remove(&replica_id);
        } else {
            h.ahead_min = h.ahead_min.min(offset);
        }
    }

    /// The upload starts over from an empty file (truncate to 0). Only truncate starts
    /// tracking: the caller truncates before handing out the upload, so no write can race
    /// with it.
    fn reset(&self, replica_id: Uuid) {
        let mut map = self.lock();
        if map.len() >= MAX_TRACKED_UPLOADS {
            map.clear();
        }
        map.insert(
            replica_id,
            UploadHash {
                hasher: Sha256::new(),
                upto: 0,
                ahead_min: u64::MAX,
            },
        );
    }

    fn forget(&self, replica_id: Uuid) -> Option<UploadHash> {
        self.lock().remove(&replica_id)
    }
}

#[cfg(test)]
mod upload_hash_tests {
    use super::*;

    fn sha(b: &[u8]) -> Vec<u8> {
        Sha256::digest(b).to_vec()
    }

    #[test]
    fn in_order_writes_are_hashed_as_they_arrive() {
        let hashes = UploadHashes::default();
        let rid = Uuid::new_v4();
        hashes.reset(rid);
        hashes.track_write(rid, 0, b"hello ");
        hashes.track_write(rid, 6, b"world");
        let h = hashes.forget(rid).expect("tracked");
        assert_eq!(h.upto, 11);
        assert_eq!(h.hasher.finalize().to_vec(), sha(b"hello world"));
    }

    #[test]
    fn writes_ahead_stop_the_prefix_but_keep_it_valid() {
        let hashes = UploadHashes::default();
        let rid = Uuid::new_v4();
        hashes.reset(rid);
        hashes.track_write(rid, 4, b"5678"); // another stream, ahead
        hashes.track_write(rid, 0, b"1234"); // ends exactly where the other starts
        hashes.track_write(rid, 8, b"9"); // still not contiguous with upto=4? it is ahead
        let h = hashes.forget(rid).expect("tracked");
        assert_eq!(
            h.upto, 4,
            "only the in-order prefix is hashed; the rest comes from the file"
        );
        assert_eq!(h.hasher.finalize().to_vec(), sha(b"1234"));
    }

    #[test]
    fn overlapping_writes_drop_the_state() {
        let hashes = UploadHashes::default();
        let rid = Uuid::new_v4();
        hashes.reset(rid);
        hashes.track_write(rid, 0, b"abcd");
        hashes.track_write(rid, 2, b"XY"); // rewrite of hashed bytes
        assert!(hashes.forget(rid).is_none());

        let rid = Uuid::new_v4();
        hashes.reset(rid);
        hashes.track_write(rid, 2, b"XY"); // ahead
        hashes.track_write(rid, 0, b"abcd"); // in order, but overlaps the write ahead
        assert!(hashes.forget(rid).is_none());
    }

    #[test]
    fn untracked_uploads_stay_untracked() {
        let hashes = UploadHashes::default();
        let rid = Uuid::new_v4();
        hashes.track_write(rid, 0, b"abc");
        assert!(hashes.forget(rid).is_none());
    }

    #[test]
    fn table_is_bounded() {
        let hashes = UploadHashes::default();
        for _ in 0..MAX_TRACKED_UPLOADS {
            hashes.reset(Uuid::new_v4());
        }
        let rid = Uuid::new_v4();
        hashes.reset(rid);
        assert_eq!(hashes.lock().len(), 1);
        assert!(hashes.forget(rid).is_some());
    }

    #[tokio::test]
    async fn each_backend_has_its_own_table() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_posix_hashes_{}", Uuid::new_v4()));
        let a = PosixBackend::new(root.clone());
        let b = PosixBackend::new(root.clone());
        let rid = Uuid::new_v4();
        a.truncate_object(rid, "f.bin", 0).await.unwrap();
        assert!(a.upload_hashes.lock().contains_key(&rid));
        assert!(!b.upload_hashes.lock().contains_key(&rid));
        let _ = fs::remove_dir_all(&root);
    }
}
