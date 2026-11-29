use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Bytes;
use axum::http::StatusCode;
use opendal::layers::RetryLayer;
use opendal::{ErrorKind, Operator};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::glacier::{GlacierRestoreResult, GlacierStatus, S3GlacierClient};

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

fn upload_hashes() -> &'static std::sync::Mutex<HashMap<Uuid, UploadHash>> {
    static H: std::sync::OnceLock<std::sync::Mutex<HashMap<Uuid, UploadHash>>> = std::sync::OnceLock::new();
    H.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Account for a write of `body` at `offset`, before it is written to the file. `None`
/// in the table means "unknown, rehash at finalize".
fn track_upload_write(replica_id: Uuid, offset: u64, body: &[u8]) {
    let mut map = upload_hashes().lock().expect("upload hash table poisoned");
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

/// The upload starts over from an empty file (truncate to 0). Only truncate starts tracking:
/// the caller truncates before handing out the upload, so no write can race with it.
fn reset_upload_hash(replica_id: Uuid) {
    let mut map = upload_hashes().lock().expect("upload hash table poisoned");
    if map.len() >= MAX_TRACKED_UPLOADS {
        map.clear();
    }
    map.insert(
        replica_id,
        UploadHash { hasher: Sha256::new(), upto: 0, ahead_min: u64::MAX },
    );
}

fn forget_upload_hash(replica_id: Uuid) -> Option<UploadHash> {
    upload_hashes().lock().expect("upload hash table poisoned").remove(&replica_id)
}

pub const SUPPORTED_BACKENDS: &[&str] = &[
    "posix",
    "unixfilesystem",
    "fs",
    "memory",
    #[cfg(feature = "backend-s3")]
    "s3",
    #[cfg(feature = "backend-gcs")]
    "gcs",
    #[cfg(feature = "backend-azure")]
    "azblob",
    #[cfg(feature = "backend-azure")]
    "azdls",
    #[cfg(feature = "backend-azure")]
    "azfile",
    #[cfg(feature = "backend-swift")]
    "swift",
    #[cfg(feature = "backend-sftp")]
    "sftp",
    #[cfg(feature = "backend-webdav")]
    "webdav",
    #[cfg(feature = "backend-ftp")]
    "ftp",
    #[cfg(feature = "backend-webhdfs")]
    "webhdfs",
    #[cfg(feature = "backend-oss")]
    "oss",
    #[cfg(feature = "backend-b2")]
    "b2",
];

#[derive(Debug, Clone, Serialize)]
pub struct VaultStat {
    pub exists: bool,
    pub is_file: bool,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_ongoing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_expiry: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendInfo {
    pub backend: String,
    pub scheme: String,
    pub root: String,
    pub glacier_enabled: bool,
    pub supported_backends: &'static [&'static str],
}

pub struct ObjectStream {
    pub status: StatusCode,
    pub content_length: u64,
    pub content_range: Option<String>,
    pub body: axum::body::Body,
}

#[derive(Clone)]
pub enum StorageBackend {
    /// Direct POSIX filesystem (ext4/XFS/ZFS/NFS/Lustre/GPFS/CephFS/BeeGFS)
    /// with zero-copy pwrite/pread/ftruncate random-access I/O.
    Posix { vault_root: Arc<PathBuf> },
    /// Unified async object & remote filesystem storage via Apache OpenDAL
    /// (S3/MinIO/Ceph RGW/R2, GCS, Azure Blob/ADLS/Files, OpenStack Swift,
    /// SFTP, WebDAV, FTP, WebHDFS, OSS, B2, FS, Memory) with local chunk staging
    /// for arbitrary-offset parallel uploads and S3 Glacier RestoreObject support.
    OpenDal {
        kind: String,
        root_display: String,
        op: Operator,
        staging_dir: Arc<PathBuf>,
        glacier: Option<Box<S3GlacierClient>>,
    },
}

/// Normalize a logical/physical path into a clean relative key without leading `/`
/// and reject any `..` path traversal components.
pub fn normalize_rel_key(vault_root_hint: Option<&str>, rel: &str) -> Result<String> {
    let mut trimmed = rel.trim();
    if let Some(vr) = vault_root_hint {
        let vr_clean = vr.trim_end_matches('/');
        if !vr_clean.is_empty() {
            if let Some(rest) = trimmed.strip_prefix(vr_clean) {
                trimmed = rest;
            }
        }
    }
    for prefix in ["/var/lib/irods/Vault", "/var/lib/irods/iRODS/Vault"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            trimmed = rest;
            break;
        }
    }
    let rel_path = Path::new(trimmed.trim_start_matches('/'));
    let mut parts: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(c) => parts.push(c.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => bail!("invalid physical_path traversal: {rel}"),
        }
    }
    Ok(parts.join("/"))
}

pub fn resolve_safe_path(vault_root: &Path, rel: &str) -> Result<PathBuf> {
    let key = normalize_rel_key(vault_root.to_str(), rel)?;
    if key.is_empty() {
        return Ok(vault_root.to_path_buf());
    }
    Ok(vault_root.join(key))
}

pub fn parse_range_header(range: &str, file_len: u64) -> Result<(u64, u64)> {
    let spec = range
        .strip_prefix("bytes=")
        .ok_or_else(|| anyhow!("unsupported range unit"))?;
    let (s, e) = spec
        .split_once('-')
        .ok_or_else(|| anyhow!("malformed range"))?;
    let start: u64 = s.parse()?;
    let end: u64 = if e.is_empty() {
        file_len.saturating_sub(1)
    } else {
        e.parse::<u64>()?.min(file_len.saturating_sub(1))
    };
    if start > end || start >= file_len {
        bail!("range out of bounds");
    }
    Ok((start, end))
}

/// Build an OpenDAL `StorageBackend` from a backend kind, key-value options map,
/// and local staging directory.
/// OpenDAL option names that carry credentials (never taken from env vars).
fn is_secret_backend_opt(key: &str) -> bool {
    const MARKERS: [&str; 5] = ["secret", "password", "token", "credential", "sas"];
    (MARKERS.iter().any(|m| key.contains(m)) && key != "credential_path")
        || key.ends_with("_key")
        || key == "key"
}

pub fn build_storage_backend(
    backend: &str,
    vault_root: &Path,
    staging_dir: &Path,
    mut opts: HashMap<String, String>,
) -> Result<StorageBackend> {
    let kind = backend.trim().to_ascii_lowercase();
    if kind.is_empty() || kind == "posix" || kind == "unixfilesystem" {
        fs::create_dir_all(vault_root)
            .with_context(|| format!("create vault root {}", vault_root.display()))?;
        return Ok(StorageBackend::Posix {
            vault_root: Arc::new(vault_root.to_path_buf()),
        });
    }

    if !SUPPORTED_BACKENDS.contains(&kind.as_str()) {
        bail!(
            "unsupported storage backend '{kind}'; supported backends: {}",
            SUPPORTED_BACKENDS.join(", ")
        );
    }

    // Also pull any `RODS_BACKEND_OPT_<KEY>=<VALUE>` environment variables (lowest precedence
    // so explicit CLI flags override env vars). Credentials are refused here: they belong
    // in 0600 files (`--access-key-file`, `--secret-key-file`, `--password-file`).
    for (env_k, env_v) in std::env::vars() {
        if let Some(suffix) = env_k.strip_prefix("RODS_BACKEND_OPT_") {
            let key = suffix.to_ascii_lowercase();
            if is_secret_backend_opt(&key) {
                bail!(
                    "{env_k} looks like a credential and is not accepted from the environment; \
                     use --access-key-file, --secret-key-file or --password-file instead"
                );
            }
            if !key.is_empty() && !env_v.is_empty() {
                opts.entry(key).or_insert(env_v);
            }
        }
    }

    // For `fs` backend, default `root` to `vault_root` if unset.
    if kind == "fs" && !opts.contains_key("root") {
        fs::create_dir_all(vault_root)
            .with_context(|| format!("create fs root {}", vault_root.display()))?;
        opts.insert("root".into(), vault_root.to_string_lossy().into_owned());
    }

    fs::create_dir_all(staging_dir)
        .with_context(|| format!("create staging dir {}", staging_dir.display()))?;

    let root_display = opts
        .get("bucket")
        .or_else(|| opts.get("container"))
        .or_else(|| opts.get("endpoint"))
        .or_else(|| opts.get("root"))
        .cloned()
        .unwrap_or_else(|| format!("{kind}://"));

    let glacier = if kind == "s3" {
        S3GlacierClient::from_opts(&opts).map(Box::new)
    } else {
        None
    };

    // Strip rods-mover-specific glacier_* keys before passing to OpenDAL
    let mut opendal_opts = opts;
    opendal_opts.retain(|k, _| !k.starts_with("glacier_"));

    let op = Operator::via_iter(&kind, opendal_opts)
        .with_context(|| format!("initialize OpenDAL backend '{kind}'"))?
        .layer(RetryLayer::new());

    Ok(StorageBackend::OpenDal {
        kind,
        root_display,
        op,
        staging_dir: Arc::new(staging_dir.to_path_buf()),
        glacier,
    })
}

impl StorageBackend {
    pub fn info(&self) -> BackendInfo {
        match self {
            StorageBackend::Posix { vault_root } => BackendInfo {
                backend: "posix".into(),
                scheme: "posix".into(),
                root: vault_root.display().to_string(),
                glacier_enabled: false,
                supported_backends: SUPPORTED_BACKENDS,
            },
            StorageBackend::OpenDal {
                kind,
                root_display,
                op,
                glacier,
                ..
            } => BackendInfo {
                backend: kind.clone(),
                scheme: op.info().scheme().to_string(),
                root: root_display.clone(),
                glacier_enabled: glacier.is_some(),
                supported_backends: SUPPORTED_BACKENDS,
            },
        }
    }

    pub fn auto_restore_on_read(&self) -> bool {
        match self {
            StorageBackend::OpenDal {
                glacier: Some(g), ..
            } => g.auto_restore_on_read,
            _ => false,
        }
    }

    pub async fn restore_object(
        &self,
        physical_path: &str,
        days: Option<u32>,
        tier: Option<&str>,
    ) -> Result<GlacierRestoreResult> {
        let key = normalize_rel_key(None, physical_path)?;
        match self {
            StorageBackend::OpenDal {
                glacier: Some(g), ..
            } => g.restore_object(&key, days, tier).await,
            _ => bail!("Glacier RestoreObject is only supported on S3 storage backends"),
        }
    }

    pub async fn glacier_status(&self, physical_path: &str) -> Result<GlacierStatus> {
        let key = normalize_rel_key(None, physical_path)?;
        match self {
            StorageBackend::OpenDal {
                glacier: Some(g), ..
            } => g.head_glacier_status(&key).await,
            _ => bail!("Glacier status is only supported on S3 storage backends"),
        }
    }

    fn stage_path(staging_dir: &Path, replica_id: Uuid) -> PathBuf {
        staging_dir.join(format!("{replica_id}.part"))
    }

    pub async fn put_chunk(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        offset: u64,
        body: Bytes,
    ) -> Result<()> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                tokio::task::spawn_blocking(move || -> Result<()> {
                    if let Some(parent) = full_path.parent() {
                        fs::create_dir_all(parent).context("create vault parent dirs")?;
                    }
                    track_upload_write(replica_id, offset, &body);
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
                        forget_upload_hash(replica_id);
                    }
                    res
                })
                .await??;
                Ok(())
            }
            StorageBackend::OpenDal { staging_dir, .. } => {
                // Validate physical_path early so traversal fails immediately on PUT
                let _ = normalize_rel_key(None, physical_path)?;
                let stage_file = Self::stage_path(staging_dir, replica_id);
                let staging_dir_owned = staging_dir.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    fs::create_dir_all(&*staging_dir_owned).context("create staging dir")?;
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
                .await??;
                Ok(())
            }
        }
    }

    pub async fn finalize_upload(
        &self,
        replica_id: Uuid,
        physical_path: &str,
    ) -> Result<(u64, String)> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                let partial = forget_upload_hash(replica_id);
                let (total, sha256) =
                    tokio::task::spawn_blocking(move || -> Result<(u64, String)> {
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
                    .await??;
                Ok((total, sha256))
            }
            StorageBackend::OpenDal {
                op, staging_dir, ..
            } => {
                let key = normalize_rel_key(None, physical_path)?;
                if key.is_empty() {
                    bail!("empty object key");
                }
                let stage_file = Self::stage_path(staging_dir, replica_id);
                if !stage_file.exists() {
                    // Zero-byte object upload
                    let empty_sha = hex::encode(Sha256::digest([]));
                    op.write(&key, Bytes::new())
                        .await
                        .with_context(|| format!("write empty object '{key}'"))?;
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
                        .with_context(|| format!("open concurrent multipart writer for '{key}'"))?
                } else {
                    op.writer(&key)
                        .await
                        .with_context(|| format!("open writer for '{key}'"))?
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
                    .with_context(|| format!("close writer for '{key}'"))?;
                let _ = tokio::fs::remove_file(&stage_file).await;

                Ok((total, hex::encode(hasher.finalize())))
            }
        }
    }

    /// Stream an object (or byte range) with O(1) constant memory (~256 KiB buffer)
    /// regardless of file size. For OpenDAL/S3, reads the first chunk eagerly so
    /// S3 Glacier `InvalidObjectState` errors are caught before sending HTTP 200/206.
    pub async fn stream_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> Result<ObjectStream> {
        const CHUNK: u64 = 256 * 1024;
        match self {
            StorageBackend::Posix { vault_root } => {
                use tokio::io::{AsyncReadExt, AsyncSeekExt};
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                let mut file = tokio::fs::File::open(&full_path)
                    .await
                    .with_context(|| format!("open {} for read", full_path.display()))?;
                let file_len = file.metadata().await?.len();
                if file_len == 0 {
                    return Ok(ObjectStream {
                        status: StatusCode::OK,
                        content_length: 0,
                        content_range: None,
                        body: axum::body::Body::empty(),
                    });
                }
                let (status, start, len, content_range) = if let Some(rh) = range_hdr {
                    let (s, e) = parse_range_header(rh, file_len)?;
                    (
                        StatusCode::PARTIAL_CONTENT,
                        s,
                        e - s + 1,
                        Some(format!("bytes {s}-{e}/{file_len}")),
                    )
                } else {
                    (StatusCode::OK, 0, file_len, None)
                };
                if start > 0 {
                    file.seek(std::io::SeekFrom::Start(start)).await?;
                }
                let limited = file.take(len);
                let stream = tokio_util::io::ReaderStream::with_capacity(limited, CHUNK as usize);
                Ok(ObjectStream {
                    status,
                    content_length: len,
                    content_range,
                    body: axum::body::Body::from_stream(stream),
                })
            }
            StorageBackend::OpenDal { op, .. } => {
                let key = normalize_rel_key(None, physical_path)?;
                let meta = op
                    .stat(&key)
                    .await
                    .with_context(|| format!("stat '{key}'"))?;
                let file_len = meta.content_length();
                if file_len == 0 {
                    return Ok(ObjectStream {
                        status: StatusCode::OK,
                        content_length: 0,
                        content_range: None,
                        body: axum::body::Body::empty(),
                    });
                }
                let (status, start, len, content_range) = if let Some(rh) = range_hdr {
                    let (s, e) = parse_range_header(rh, file_len)?;
                    (
                        StatusCode::PARTIAL_CONTENT,
                        s,
                        e - s + 1,
                        Some(format!("bytes {s}-{e}/{file_len}")),
                    )
                } else {
                    (StatusCode::OK, 0, file_len, None)
                };
                let end = start + len;
                let reader = op
                    .reader(&key)
                    .await
                    .with_context(|| format!("open reader for '{key}'"))?;
                // Probe first chunk eagerly so Glacier InvalidObjectState surfaces before HTTP 200
                let first_end = (start + CHUNK).min(end);
                let first_chunk = reader
                    .read(start..first_end)
                    .await
                    .with_context(|| format!("read '{key}' {start}..{first_end}"))?
                    .to_bytes();
                let next_pos = start + first_chunk.len() as u64;

                let stream = futures::stream::try_unfold(
                    (Some(first_chunk), reader, next_pos, end),
                    |(first, reader, pos, end)| async move {
                        if let Some(buf) = first {
                            return Ok::<_, std::io::Error>(Some((
                                buf,
                                (None, reader, pos, end),
                            )));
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
                    status,
                    content_length: len,
                    content_range,
                    body: axum::body::Body::from_stream(stream),
                })
            }
        }
    }

    #[cfg(test)]
    pub async fn read_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> Result<(StatusCode, Vec<u8>, Option<String>)> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                let range_owned = range_hdr.map(|s| s.to_string());
                let res = tokio::task::spawn_blocking(move || -> Result<_> {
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
                .await??;
                Ok(res)
            }
            StorageBackend::OpenDal { op, .. } => {
                let key = normalize_rel_key(None, physical_path)?;
                let meta = op
                    .stat(&key)
                    .await
                    .with_context(|| format!("stat '{key}'"))?;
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
                        .with_context(|| format!("range read '{key}' {start}..={end}"))?;
                    let cr = format!("bytes {start}-{end}/{file_len}");
                    Ok((StatusCode::PARTIAL_CONTENT, data.to_vec(), Some(cr)))
                } else {
                    let data = op
                        .read(&key)
                        .await
                        .with_context(|| format!("read '{key}'"))?;
                    Ok((StatusCode::OK, data.to_vec(), None))
                }
            }
        }
    }

    pub async fn delete_object(&self, replica_id: Uuid, physical_path: &str) -> Result<()> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                forget_upload_hash(replica_id);
                tokio::task::spawn_blocking(move || -> Result<()> {
                    match fs::remove_file(&full_path) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(e) => Err(e).with_context(|| format!("remove {}", full_path.display())),
                    }
                })
                .await??;
                Ok(())
            }
            StorageBackend::OpenDal {
                op, staging_dir, ..
            } => {
                let key = normalize_rel_key(None, physical_path)?;
                let stage_file = Self::stage_path(staging_dir, replica_id);
                let _ = tokio::fs::remove_file(&stage_file).await;
                match op.delete(&key).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("delete '{key}'")),
                }
            }
        }
    }

    pub async fn truncate_object(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        size: u64,
    ) -> Result<()> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                tokio::task::spawn_blocking(move || -> Result<()> {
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
                        reset_upload_hash(replica_id);
                    } else {
                        forget_upload_hash(replica_id);
                    }
                    Ok(())
                })
                .await??;
                Ok(())
            }
            StorageBackend::OpenDal {
                op, staging_dir, ..
            } => {
                let key = normalize_rel_key(None, physical_path)?;
                let stage_file = Self::stage_path(staging_dir, replica_id);
                let _ = tokio::fs::remove_file(&stage_file).await;
                if size == 0 {
                    op.write(&key, Bytes::new())
                        .await
                        .with_context(|| format!("truncate '{key}' to 0"))?;
                    return Ok(());
                }
                let mut existing = match op.read(&key).await {
                    Ok(buf) => buf.to_vec(),
                    Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(e).with_context(|| format!("read '{key}' for truncate")),
                };
                existing.resize(size as usize, 0u8);
                op.write(&key, existing)
                    .await
                    .with_context(|| format!("write truncated '{key}'"))?;
                Ok(())
            }
        }
    }

    pub async fn vault_stat(&self, physical_path: &str) -> Result<VaultStat> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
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
                            storage_class: None,
                            restore_ongoing: None,
                            restored: None,
                            restore_expiry: None,
                        }
                    }
                    Err(_) => VaultStat {
                        exists: false,
                        is_file: false,
                        is_dir: false,
                        size: 0,
                        mtime: 0,
                        storage_class: None,
                        restore_ongoing: None,
                        restored: None,
                        restore_expiry: None,
                    },
                })
                .await?;
                Ok(stat)
            }
            StorageBackend::OpenDal { op, glacier, .. } => {
                let key = normalize_rel_key(None, physical_path)?;
                if key.is_empty() {
                    return Ok(VaultStat {
                        exists: true,
                        is_file: false,
                        is_dir: true,
                        size: 0,
                        mtime: 0,
                        storage_class: None,
                        restore_ongoing: None,
                        restored: None,
                        restore_expiry: None,
                    });
                }
                match op.stat(&key).await {
                    Ok(meta) => {
                        let mtime = meta
                            .last_modified()
                            .map(|ts| ts.into_inner().as_second().max(0) as u64)
                            .unwrap_or(0);
                        let gs = if meta.is_file() {
                            if let Some(g) = glacier {
                                g.head_glacier_status(&key).await.ok()
                            } else {
                                None
                            }
                        } else {
                            None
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
                            Ok(entries) if !entries.is_empty() => Ok(VaultStat {
                                exists: true,
                                is_file: false,
                                is_dir: true,
                                size: 0,
                                mtime: 0,
                                storage_class: None,
                                restore_ongoing: None,
                                restored: None,
                                restore_expiry: None,
                            }),
                            _ => Ok(VaultStat {
                                exists: false,
                                is_file: false,
                                is_dir: false,
                                size: 0,
                                mtime: 0,
                                storage_class: None,
                                restore_ongoing: None,
                                restored: None,
                                restore_expiry: None,
                            }),
                        }
                    }
                    Err(e) => Err(e).with_context(|| format!("vault stat '{key}'")),
                }
            }
        }
    }

    pub async fn vault_checksum(&self, physical_path: &str) -> Result<(String, u64)> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                let res = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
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
                .await??;
                Ok(res)
            }
            StorageBackend::OpenDal { op, .. } => {
                let key = normalize_rel_key(None, physical_path)?;
                let meta = op
                    .stat(&key)
                    .await
                    .with_context(|| format!("stat '{key}' for checksum"))?;
                let total = meta.content_length();
                if total == 0 {
                    return Ok((hex::encode(Sha256::digest([])), 0));
                }
                let reader = op
                    .reader(&key)
                    .await
                    .with_context(|| format!("open reader for '{key}'"))?;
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
        }
    }

    pub async fn vault_dir_list(&self, physical_path: &str) -> Result<Vec<String>> {
        match self {
            StorageBackend::Posix { vault_root } => {
                let full_path = resolve_safe_path(vault_root, physical_path)?;
                let entries = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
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
                .await??;
                Ok(entries)
            }
            StorageBackend::OpenDal { op, .. } => {
                let key = normalize_rel_key(None, physical_path)?;
                let dir_key = if key.is_empty() {
                    String::new()
                } else {
                    format!("{key}/")
                };
                let entries = op
                    .list(&dir_key)
                    .await
                    .with_context(|| format!("list '{dir_key}'"))?;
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_opt_env_rejects_credentials() {
        for k in [
            "secret_access_key",
            "session_token",
            "password",
            "account_key",
            "application_key",
            "sas_token",
            "credential",
            "key",
        ] {
            assert!(is_secret_backend_opt(k), "{k} should be treated as a secret");
        }
        for k in ["access_key_id", "region", "credential_path", "enable_virtual_host_style", "root"] {
            assert!(!is_secret_backend_opt(k), "{k} should be allowed");
        }
    }

    async fn exercise_backend(backend: &StorageBackend) {
        let rid = Uuid::new_v4();
        let path = "home/alice/subdir/test.bin";

        // Out-of-order chunked upload
        backend
            .put_chunk(rid, path, 6, Bytes::from_static(b"world!"))
            .await
            .unwrap();
        backend
            .put_chunk(rid, path, 0, Bytes::from_static(b"hello "))
            .await
            .unwrap();

        let expected_sha = hex::encode(Sha256::digest(b"hello world!"));
        let (size, sha) = backend.finalize_upload(rid, path).await.unwrap();
        assert_eq!(size, 12);
        assert_eq!(sha, expected_sha);

        // Full read
        let (st, data, cr) = backend.read_object(path, None).await.unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(data, b"hello world!");
        assert!(cr.is_none());

        // Range read
        let (st, part, cr) = backend.read_object(path, Some("bytes=6-10")).await.unwrap();
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(part, b"world");
        assert_eq!(cr.as_deref(), Some("bytes 6-10/12"));

        // Stat & checksum & dir_list
        let stat = backend.vault_stat(path).await.unwrap();
        assert!(stat.exists && stat.is_file && stat.size == 12);
        let (csum, csize) = backend.vault_checksum(path).await.unwrap();
        assert_eq!(csum, expected_sha);
        assert_eq!(csize, 12);
        let entries = backend.vault_dir_list("home/alice/subdir").await.unwrap();
        assert_eq!(entries, vec!["test.bin".to_string()]);

        // Truncate down & up
        backend.truncate_object(rid, path, 5).await.unwrap();
        let (_, truncated, _) = backend.read_object(path, None).await.unwrap();
        assert_eq!(truncated, b"hello");

        backend.truncate_object(rid, path, 0).await.unwrap();
        let (_, empty, _) = backend.read_object(path, None).await.unwrap();
        assert!(empty.is_empty());

        // Path traversal rejected
        assert!(backend
            .put_chunk(rid, "../escape.bin", 0, Bytes::from_static(b"x"))
            .await
            .is_err());

        // Delete & idempotent second delete
        backend.delete_object(rid, path).await.unwrap();
        backend.delete_object(rid, path).await.unwrap();
        let stat_after = backend.vault_stat(path).await.unwrap();
        assert!(!stat_after.exists);
    }

    #[tokio::test]
    async fn posix_backend_full_lifecycle() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_storage_posix_{}", Uuid::new_v4()));
        let stage = root.join(".stage");
        let b = build_storage_backend("posix", &root, &stage, HashMap::new()).unwrap();
        assert_eq!(b.info().backend, "posix");
        exercise_backend(&b).await;
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn opendal_memory_backend_full_lifecycle() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_storage_mem_{}", Uuid::new_v4()));
        let stage = root.join(".stage");
        let b = build_storage_backend("memory", &root, &stage, HashMap::new()).unwrap();
        assert_eq!(b.info().backend, "memory");
        exercise_backend(&b).await;
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn opendal_fs_backend_full_lifecycle() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_storage_fs_{}", Uuid::new_v4()));
        let stage = root.join(".stage");
        let b = build_storage_backend("fs", &root, &stage, HashMap::new()).unwrap();
        assert_eq!(b.info().backend, "fs");
        exercise_backend(&b).await;
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn s3_and_optional_backend_configs_construct() {
        let root = PathBuf::from("/tmp/rods-test-cfg");
        let stage = PathBuf::from("/tmp/rods-test-stage");

        #[cfg(feature = "backend-s3")]
        {
            let s3 = build_storage_backend(
                "s3",
                &root,
                &stage,
                HashMap::from([
                    ("bucket".into(), "rods-vault".into()),
                    ("region".into(), "us-east-1".into()),
                    ("endpoint".into(), "http://127.0.0.1:9000".into()),
                    ("access_key_id".into(), "minioadmin".into()),
                    ("secret_access_key".into(), "minioadmin".into()),
                ]),
            )
            .unwrap();
            assert_eq!(s3.info().scheme, "s3");
        }

        #[cfg(feature = "backend-gcs")]
        {
            let gcs = build_storage_backend(
                "gcs",
                &root,
                &stage,
                HashMap::from([
                    ("bucket".into(), "rods-gcs-vault".into()),
                    ("allow_anonymous".into(), "true".into()),
                ]),
            )
            .unwrap();
            assert_eq!(gcs.info().scheme, "gcs");
        }

        #[cfg(feature = "backend-azure")]
        {
            let azblob = build_storage_backend(
                "azblob",
                &root,
                &stage,
                HashMap::from([
                    ("container".into(), "rods-vault".into()),
                    ("endpoint".into(), "http://127.0.0.1:10000/devstoreaccount1".into()),
                    ("account_name".into(), "devstoreaccount1".into()),
                    ("account_key".into(), "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==".into()),
                ]),
            )
            .unwrap();
            assert_eq!(azblob.info().scheme, "azblob");
        }

        #[cfg(feature = "backend-webdav")]
        {
            let webdav = build_storage_backend(
                "webdav",
                &root,
                &stage,
                HashMap::from([("endpoint".into(), "http://127.0.0.1:8080/dav".into())]),
            )
            .unwrap();
            assert_eq!(webdav.info().scheme, "webdav");
        }

        #[cfg(feature = "backend-swift")]
        {
            let swift = build_storage_backend(
                "swift",
                &root,
                &stage,
                HashMap::from([
                    ("endpoint".into(), "http://127.0.0.1:8080/v1/AUTH_test".into()),
                    ("container".into(), "rods-vault".into()),
                    ("token".into(), "test-token".into()),
                ]),
            )
            .unwrap();
            assert_eq!(swift.info().scheme, "swift");
        }

        assert!(build_storage_backend("invalid_backend", &root, &stage, HashMap::new()).is_err());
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
        let rid = Uuid::new_v4();
        reset_upload_hash(rid);
        track_upload_write(rid, 0, b"hello ");
        track_upload_write(rid, 6, b"world");
        let h = forget_upload_hash(rid).expect("tracked");
        assert_eq!(h.upto, 11);
        assert_eq!(h.hasher.finalize().to_vec(), sha(b"hello world"));
    }

    #[test]
    fn writes_ahead_stop_the_prefix_but_keep_it_valid() {
        let rid = Uuid::new_v4();
        reset_upload_hash(rid);
        track_upload_write(rid, 4, b"5678"); // another stream, ahead
        track_upload_write(rid, 0, b"1234"); // ends exactly where the other starts
        track_upload_write(rid, 8, b"9"); // still not contiguous with upto=4? it is ahead
        let h = forget_upload_hash(rid).expect("tracked");
        assert_eq!(h.upto, 4, "only the in-order prefix is hashed; the rest comes from the file");
        assert_eq!(h.hasher.finalize().to_vec(), sha(b"1234"));
    }

    #[test]
    fn overlapping_writes_drop_the_state() {
        let rid = Uuid::new_v4();
        reset_upload_hash(rid);
        track_upload_write(rid, 0, b"abcd");
        track_upload_write(rid, 2, b"XY"); // rewrite of hashed bytes
        assert!(forget_upload_hash(rid).is_none());

        let rid = Uuid::new_v4();
        reset_upload_hash(rid);
        track_upload_write(rid, 2, b"XY"); // ahead
        track_upload_write(rid, 0, b"abcd"); // in order, but overlaps the write ahead
        assert!(forget_upload_hash(rid).is_none());
    }

    #[test]
    fn untracked_uploads_stay_untracked() {
        let rid = Uuid::new_v4();
        track_upload_write(rid, 0, b"abc");
        assert!(forget_upload_hash(rid).is_none());
    }
}
