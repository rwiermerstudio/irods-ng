//! [`OpenDalBackend`]: object stores and remote filesystems through Apache OpenDAL
//! (S3/MinIO/Ceph RGW/R2, GCS, Azure Blob/ADLS/Files, OpenStack Swift, SFTP, WebDAV, FTP,
//! WebHDFS, OSS, B2, FS, Memory). Uploads are staged in a local file so chunks can arrive at
//! any offset, and S3 objects in Glacier can be restored.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use anyhow::Context;
use async_trait::async_trait;
use axum::body::Bytes;
#[cfg(test)]
use axum::http::StatusCode;
use opendal::{ErrorKind, Operator};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[cfg(test)]
use super::parse_range_header;
use super::{
    normalize_rel_key, BackendInfo, ObjectStream, ResponseRange, StorageBackend, StorageError,
    StorageResult, VaultStat, SUPPORTED_BACKENDS,
};
use crate::glacier::{GlacierRestoreResult, GlacierStatus, S3GlacierClient};

/// `with_context` for OpenDAL results that keeps an archived-object error recognisable.
trait DalContext<T> {
    fn dal_context<C, F>(self, f: F) -> StorageResult<T>
    where
        C: Display + Send + Sync + 'static,
        F: FnOnce() -> C;
}

impl<T> DalContext<T> for Result<T, opendal::Error> {
    fn dal_context<C, F>(self, f: F) -> StorageResult<T>
    where
        C: Display + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.map_err(|e| StorageError::from_backend(anyhow::Error::new(e).context(f())))
    }
}

pub struct OpenDalBackend {
    kind: String,
    root_display: String,
    op: Operator,
    staging_dir: PathBuf,
    glacier: Option<Box<S3GlacierClient>>,
}

impl OpenDalBackend {
    pub fn new(
        kind: String,
        root_display: String,
        op: Operator,
        staging_dir: PathBuf,
        glacier: Option<Box<S3GlacierClient>>,
    ) -> Self {
        OpenDalBackend {
            kind,
            root_display,
            op,
            staging_dir,
            glacier,
        }
    }

    fn stage_path(&self, replica_id: Uuid) -> PathBuf {
        self.staging_dir.join(format!("{replica_id}.part"))
    }
}

#[async_trait]
impl StorageBackend for OpenDalBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            backend: self.kind.clone(),
            scheme: self.op.info().scheme().to_string(),
            root: self.root_display.clone(),
            glacier_enabled: self.glacier.is_some(),
            supported_backends: SUPPORTED_BACKENDS,
        }
    }

    fn auto_restore_on_read(&self) -> bool {
        self.glacier
            .as_ref()
            .is_some_and(|g| g.auto_restore_on_read)
    }

    async fn restore_object(
        &self,
        physical_path: &str,
        days: Option<u32>,
        tier: Option<&str>,
    ) -> anyhow::Result<GlacierRestoreResult> {
        let key = normalize_rel_key(None, physical_path)?;
        match &self.glacier {
            Some(g) => g.restore_object(&key, days, tier).await,
            None => anyhow::bail!("Glacier RestoreObject is only supported on S3 storage backends"),
        }
    }

    async fn glacier_status(&self, physical_path: &str) -> anyhow::Result<GlacierStatus> {
        let key = normalize_rel_key(None, physical_path)?;
        match &self.glacier {
            Some(g) => g.head_glacier_status(&key).await,
            None => anyhow::bail!("Glacier status is only supported on S3 storage backends"),
        }
    }

    async fn put_chunk(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        offset: u64,
        body: Bytes,
    ) -> StorageResult<()> {
        // Validate physical_path early so traversal fails immediately on PUT
        normalize_rel_key(None, physical_path)?;
        let stage_file = self.stage_path(replica_id);
        let staging_dir = self.staging_dir.clone();
        tokio::task::spawn_blocking(move || -> StorageResult<()> {
            fs::create_dir_all(&staging_dir).context("create staging dir")?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&stage_file)
                .with_context(|| format!("open staged {}", stage_file.display()))?;
            file.write_all_at(&body, offset)
                .with_context(|| format!("pwrite staged at offset {offset}"))?;
            Ok(())
        })
        .await?
    }

    async fn finalize_upload(
        &self,
        replica_id: Uuid,
        physical_path: &str,
    ) -> StorageResult<(u64, String)> {
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        if key.is_empty() {
            return Err(StorageError::InvalidPath("empty object key".into()));
        }
        let stage_file = self.stage_path(replica_id);
        if !stage_file.exists() {
            // Zero-byte object upload
            let empty_sha = hex::encode(Sha256::digest([]));
            op.write(&key, Bytes::new())
                .await
                .dal_context(|| format!("write empty object '{key}'"))?;
            return Ok((0, empty_sha));
        }

        let mut file = tokio::fs::File::open(&stage_file)
            .await
            .with_context(|| format!("open staged file {}", stage_file.display()))?;
        let cap = op.info().capability();
        let mut writer = if cap.write_can_multi {
            op.writer_with(&key)
                .concurrent(8)
                .chunk(8 * 1024 * 1024)
                .await
                .dal_context(|| format!("open concurrent multipart writer for '{key}'"))?
        } else {
            op.writer(&key)
                .await
                .dal_context(|| format!("open writer for '{key}'"))?
        };

        use tokio::io::AsyncReadExt;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer.write(Bytes::copy_from_slice(&buf[..n])).await?;
            total += n as u64;
        }
        writer
            .close()
            .await
            .dal_context(|| format!("close writer for '{key}'"))?;
        let _ = tokio::fs::remove_file(&stage_file).await;

        Ok((total, hex::encode(hasher.finalize())))
    }

    /// Reads the first chunk eagerly so S3 Glacier `InvalidObjectState` errors are caught
    /// before sending HTTP 200/206.
    async fn stream_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> StorageResult<ObjectStream> {
        const CHUNK: u64 = 256 * 1024;
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        let meta = op
            .stat(&key)
            .await
            .dal_context(|| format!("stat '{key}'"))?;
        let file_len = meta.content_length();
        if file_len == 0 {
            return Ok(ObjectStream::empty());
        }
        let range = ResponseRange::new(range_hdr, file_len)?;
        let start = range.start;
        let end = start + range.len;
        let reader = op
            .reader(&key)
            .await
            .dal_context(|| format!("open reader for '{key}'"))?;
        // Probe first chunk eagerly so Glacier InvalidObjectState surfaces before HTTP 200
        let first_end = (start + CHUNK).min(end);
        let first_chunk = reader
            .read(start..first_end)
            .await
            .dal_context(|| format!("read '{key}' {start}..{first_end}"))?
            .to_bytes();
        let next_pos = start + first_chunk.len() as u64;

        let stream = futures::stream::try_unfold(
            (Some(first_chunk), reader, next_pos, end),
            |(first, reader, pos, end)| async move {
                if let Some(buf) = first {
                    return Ok::<_, std::io::Error>(Some((buf, (None, reader, pos, end))));
                }
                if pos >= end {
                    return Ok(None);
                }
                let chunk_end = (pos + CHUNK).min(end);
                let data = reader
                    .read(pos..chunk_end)
                    .await
                    .map_err(std::io::Error::other)?
                    .to_bytes();
                if data.is_empty() {
                    return Ok(None);
                }
                let new_pos = pos + data.len() as u64;
                Ok(Some((data, (None, reader, new_pos, end))))
            },
        );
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
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        let meta = op
            .stat(&key)
            .await
            .dal_context(|| format!("stat '{key}'"))?;
        let file_len = meta.content_length();
        if file_len == 0 {
            return Ok((StatusCode::OK, Vec::new(), None));
        }
        if let Some(rh) = range_hdr {
            let (start, end) = parse_range_header(rh, file_len)?;
            let data = op
                .read_with(&key)
                .range(start..=end)
                .await
                .dal_context(|| format!("range read '{key}' {start}..={end}"))?;
            let cr = format!("bytes {start}-{end}/{file_len}");
            Ok((StatusCode::PARTIAL_CONTENT, data.to_vec(), Some(cr)))
        } else {
            let data = op
                .read(&key)
                .await
                .dal_context(|| format!("read '{key}'"))?;
            Ok((StatusCode::OK, data.to_vec(), None))
        }
    }

    async fn delete_object(&self, replica_id: Uuid, physical_path: &str) -> StorageResult<()> {
        let key = normalize_rel_key(None, physical_path)?;
        let _ = tokio::fs::remove_file(self.stage_path(replica_id)).await;
        match self.op.delete(&key).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).dal_context(|| format!("delete '{key}'")),
        }
    }

    async fn truncate_object(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        size: u64,
    ) -> StorageResult<()> {
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        let _ = tokio::fs::remove_file(self.stage_path(replica_id)).await;
        if size == 0 {
            op.write(&key, Bytes::new())
                .await
                .dal_context(|| format!("truncate '{key}' to 0"))?;
            return Ok(());
        }
        let mut existing = match op.read(&key).await {
            Ok(buf) => buf.to_vec(),
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).dal_context(|| format!("read '{key}' for truncate")),
        };
        existing.resize(size as usize, 0u8);
        op.write(&key, existing)
            .await
            .dal_context(|| format!("write truncated '{key}'"))?;
        Ok(())
    }

    async fn vault_stat(&self, physical_path: &str) -> StorageResult<VaultStat> {
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        if key.is_empty() {
            return Ok(VaultStat::directory());
        }
        match op.stat(&key).await {
            Ok(meta) => {
                let mtime = meta
                    .last_modified()
                    .map(|ts| ts.into_inner().as_second().max(0) as u64)
                    .unwrap_or(0);
                let gs = match &self.glacier {
                    Some(g) if meta.is_file() => g.head_glacier_status(&key).await.ok(),
                    _ => None,
                };
                Ok(VaultStat {
                    exists: true,
                    is_file: meta.is_file(),
                    is_dir: meta.is_dir(),
                    size: meta.content_length(),
                    mtime,
                    storage_class: gs.as_ref().map(|s| s.storage_class.clone()),
                    restore_ongoing: gs.as_ref().map(|s| s.restore_ongoing),
                    restored: gs.as_ref().map(|s| s.restored),
                    restore_expiry: gs.and_then(|s| s.restore_expiry),
                })
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Object stores represent directories as virtual prefixes ending with `/`
                let dir_key = format!("{key}/");
                match op.list(&dir_key).await {
                    Ok(entries) if !entries.is_empty() => Ok(VaultStat::directory()),
                    _ => Ok(VaultStat::missing()),
                }
            }
            Err(e) => Err(e).dal_context(|| format!("vault stat '{key}'")),
        }
    }

    async fn vault_checksum(&self, physical_path: &str) -> StorageResult<(String, u64)> {
        let op = &self.op;
        let key = normalize_rel_key(None, physical_path)?;
        let meta = op
            .stat(&key)
            .await
            .dal_context(|| format!("stat '{key}' for checksum"))?;
        let total = meta.content_length();
        if total == 0 {
            return Ok((hex::encode(Sha256::digest([])), 0));
        }
        let reader = op
            .reader(&key)
            .await
            .dal_context(|| format!("open reader for '{key}'"))?;
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let chunk_size = 4 * 1024 * 1024u64;
        while offset < total {
            let end = (offset + chunk_size).min(total);
            let chunk = reader.read(offset..end).await?;
            let bytes = chunk.to_bytes();
            if bytes.is_empty() {
                break;
            }
            hasher.update(&bytes);
            offset += bytes.len() as u64;
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    async fn vault_dir_list(&self, physical_path: &str) -> StorageResult<Vec<String>> {
        let key = normalize_rel_key(None, physical_path)?;
        let dir_key = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };
        let entries = self
            .op
            .list(&dir_key)
            .await
            .dal_context(|| format!("list '{dir_key}'"))?;
        let mut names = BTreeSet::new();
        for ent in entries {
            let p = ent.path();
            if p == dir_key || p == key {
                continue;
            }
            let rel = p.strip_prefix(&dir_key).unwrap_or(p);
            let clean = rel.trim_end_matches('/');
            if !clean.is_empty() && !clean.contains('/') {
                names.insert(clean.to_string());
            }
        }
        Ok(names.into_iter().collect())
    }
}
