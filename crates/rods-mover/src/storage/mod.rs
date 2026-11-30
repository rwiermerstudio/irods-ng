//! Storage backends of the mover.
//!
//! [`StorageBackend`] is the interface the HTTP handlers use. There are two implementations:
//! [`PosixBackend`] for a local or mounted POSIX filesystem, and [`OpenDalBackend`] for every
//! object store and remote filesystem that Apache OpenDAL supports. Errors are reported as a
//! [`StorageError`], whose variant tells the handler which HTTP status to answer with.

mod dal;
mod posix;

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context};
use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::StatusCode;
use opendal::layers::RetryLayer;
use opendal::Operator;
use serde::Serialize;
use uuid::Uuid;

use crate::glacier::{GlacierRestoreResult, GlacierStatus, S3GlacierClient};

pub use dal::OpenDalBackend;
pub use posix::PosixBackend;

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

/// Why a storage operation failed. The variant decides the HTTP status; the message is
/// what the client sees.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// The physical path or object key is not acceptable (`..` traversal, empty key).
    #[error("{0}")]
    InvalidPath(String),
    /// The requested byte range lies outside the object or is malformed.
    #[error("{0}")]
    RangeNotSatisfiable(String),
    /// S3 refused to read the object because it is archived in Glacier
    /// (`InvalidObjectState`); it has to be restored first.
    #[error("{0:#}")]
    Archived(anyhow::Error),
    /// Anything else: I/O errors, backend errors, missing objects.
    #[error("{0:#}")]
    Other(anyhow::Error),
}

pub type StorageResult<T> = std::result::Result<T, StorageError>;

impl StorageError {
    /// Classify an error that came from a storage service. S3 reports a read of an archived
    /// object with the error code `InvalidObjectState`, which OpenDAL passes through in the
    /// error message rather than as an error kind.
    fn from_backend(err: anyhow::Error) -> Self {
        if format!("{err:#}").contains("InvalidObjectState") {
            StorageError::Archived(err)
        } else {
            StorageError::Other(err)
        }
    }
}

impl From<anyhow::Error> for StorageError {
    fn from(err: anyhow::Error) -> Self {
        StorageError::Other(err)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        StorageError::Other(err.into())
    }
}

impl From<tokio::task::JoinError> for StorageError {
    fn from(err: tokio::task::JoinError) -> Self {
        StorageError::Other(err.into())
    }
}

impl From<opendal::Error> for StorageError {
    fn from(err: opendal::Error) -> Self {
        StorageError::from_backend(err.into())
    }
}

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

impl VaultStat {
    /// Nothing exists at the path.
    fn missing() -> Self {
        VaultStat {
            exists: false,
            is_file: false,
            is_dir: false,
            size: 0,
            mtime: 0,
            storage_class: None,
            restore_ongoing: None,
            restored: None,
            restore_expiry: None,
        }
    }

    /// A directory (or, on an object store, a key prefix) without size or mtime.
    fn directory() -> Self {
        VaultStat {
            exists: true,
            is_dir: true,
            ..Self::missing()
        }
    }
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

impl ObjectStream {
    fn empty() -> Self {
        ObjectStream {
            status: StatusCode::OK,
            content_length: 0,
            content_range: None,
            body: axum::body::Body::empty(),
        }
    }
}

/// A place where the mover keeps replica bytes.
///
/// `replica_id` identifies an upload across `truncate_object`, `put_chunk`,
/// `finalize_upload` and `delete_object`; `physical_path` is the vault-relative path from
/// the capability ticket and is checked for traversal by every implementation.
#[async_trait]
pub trait StorageBackend: Send + Sync {
    fn info(&self) -> BackendInfo;

    /// Whether a GET of an archived object should start a Glacier restore.
    fn auto_restore_on_read(&self) -> bool {
        false
    }

    async fn restore_object(
        &self,
        physical_path: &str,
        _days: Option<u32>,
        _tier: Option<&str>,
    ) -> anyhow::Result<GlacierRestoreResult> {
        normalize_rel_key(None, physical_path)?;
        bail!("Glacier RestoreObject is only supported on S3 storage backends")
    }

    async fn glacier_status(&self, physical_path: &str) -> anyhow::Result<GlacierStatus> {
        normalize_rel_key(None, physical_path)?;
        bail!("Glacier status is only supported on S3 storage backends")
    }

    /// Write `body` at `offset`. Chunks of one upload may arrive in any order and in
    /// parallel.
    async fn put_chunk(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        offset: u64,
        body: Bytes,
    ) -> StorageResult<()>;

    /// Complete an upload; returns its size and sha256 (hex).
    async fn finalize_upload(
        &self,
        replica_id: Uuid,
        physical_path: &str,
    ) -> StorageResult<(u64, String)>;

    /// Stream an object (or byte range) with constant memory regardless of its size.
    async fn stream_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> StorageResult<ObjectStream>;

    /// Read a whole object (or byte range) into memory.
    #[cfg(test)]
    async fn read_object(
        &self,
        physical_path: &str,
        range_hdr: Option<&str>,
    ) -> StorageResult<(StatusCode, Vec<u8>, Option<String>)>;

    /// Delete an object; deleting one that does not exist succeeds.
    async fn delete_object(&self, replica_id: Uuid, physical_path: &str) -> StorageResult<()>;

    /// Set an object's size, creating it if needed. Truncating to 0 starts an upload over.
    async fn truncate_object(
        &self,
        replica_id: Uuid,
        physical_path: &str,
        size: u64,
    ) -> StorageResult<()>;

    async fn vault_stat(&self, physical_path: &str) -> StorageResult<VaultStat>;

    /// sha256 (hex) and size of an object.
    async fn vault_checksum(&self, physical_path: &str) -> StorageResult<(String, u64)>;

    /// Names of the direct children of a directory, sorted.
    async fn vault_dir_list(&self, physical_path: &str) -> StorageResult<Vec<String>>;
}

/// Normalize a logical/physical path into a clean relative key without leading `/`
/// and reject any `..` path traversal components.
pub fn normalize_rel_key(vault_root_hint: Option<&str>, rel: &str) -> StorageResult<String> {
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
            _ => {
                return Err(StorageError::InvalidPath(format!(
                    "invalid physical_path traversal: {rel}"
                )))
            }
        }
    }
    Ok(parts.join("/"))
}

/// Parse an HTTP `Range` header against an object of `file_len` bytes into an inclusive
/// `(start, end)`.
///
/// Only an out-of-bounds or dash-less range is `RangeNotSatisfiable`; another unit or
/// non-numeric bounds are `Other`, which is what the mover has always answered for them.
pub fn parse_range_header(range: &str, file_len: u64) -> StorageResult<(u64, u64)> {
    let unsatisfiable = |msg: &str| StorageError::RangeNotSatisfiable(msg.to_string());
    let spec = range
        .strip_prefix("bytes=")
        .ok_or_else(|| anyhow!("unsupported range unit"))?;
    let (s, e) = spec
        .split_once('-')
        .ok_or_else(|| unsatisfiable("malformed range"))?;
    let start: u64 = s.parse().map_err(anyhow::Error::from)?;
    let end: u64 = if e.is_empty() {
        file_len.saturating_sub(1)
    } else {
        e.parse::<u64>()
            .map_err(anyhow::Error::from)?
            .min(file_len.saturating_sub(1))
    };
    if start > end || start >= file_len {
        return Err(unsatisfiable("range out of bounds"));
    }
    Ok((start, end))
}

/// What to send for an optional `Range` header on a non-empty object of `file_len` bytes.
struct ResponseRange {
    status: StatusCode,
    start: u64,
    len: u64,
    content_range: Option<String>,
}

impl ResponseRange {
    fn new(range_hdr: Option<&str>, file_len: u64) -> StorageResult<Self> {
        Ok(match range_hdr {
            Some(rh) => {
                let (s, e) = parse_range_header(rh, file_len)?;
                ResponseRange {
                    status: StatusCode::PARTIAL_CONTENT,
                    start: s,
                    len: e - s + 1,
                    content_range: Some(format!("bytes {s}-{e}/{file_len}")),
                }
            }
            None => ResponseRange {
                status: StatusCode::OK,
                start: 0,
                len: file_len,
                content_range: None,
            },
        })
    }
}

/// OpenDAL option names that carry credentials (never taken from env vars).
fn is_secret_backend_opt(key: &str) -> bool {
    const MARKERS: [&str; 5] = ["secret", "password", "token", "credential", "sas"];
    (MARKERS.iter().any(|m| key.contains(m)) && key != "credential_path")
        || key.ends_with("_key")
        || key == "key"
}

/// Build the storage backend from a backend kind, key-value options map, and local staging
/// directory.
pub fn build_storage_backend(
    backend: &str,
    vault_root: &Path,
    staging_dir: &Path,
    mut opts: HashMap<String, String>,
) -> anyhow::Result<Arc<dyn StorageBackend>> {
    let kind = backend.trim().to_ascii_lowercase();
    if kind.is_empty() || kind == "posix" || kind == "unixfilesystem" {
        fs::create_dir_all(vault_root)
            .with_context(|| format!("create vault root {}", vault_root.display()))?;
        return Ok(Arc::new(PosixBackend::new(vault_root.to_path_buf())));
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

    Ok(Arc::new(OpenDalBackend::new(
        kind,
        root_display,
        op,
        staging_dir.to_path_buf(),
        glacier,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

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
            assert!(
                is_secret_backend_opt(k),
                "{k} should be treated as a secret"
            );
        }
        for k in [
            "access_key_id",
            "region",
            "credential_path",
            "enable_virtual_host_style",
            "root",
        ] {
            assert!(!is_secret_backend_opt(k), "{k} should be allowed");
        }
    }

    #[test]
    fn errors_are_typed() {
        assert!(matches!(
            normalize_rel_key(None, "a/../b"),
            Err(StorageError::InvalidPath(m)) if m == "invalid physical_path traversal: a/../b"
        ));
        assert!(matches!(
            parse_range_header("bytes=20-30", 10),
            Err(StorageError::RangeNotSatisfiable(m)) if m == "range out of bounds"
        ));
        assert!(matches!(
            parse_range_header("bytes=5", 10),
            Err(StorageError::RangeNotSatisfiable(m)) if m == "malformed range"
        ));
        assert!(matches!(
            parse_range_header("items=0-1", 10),
            Err(StorageError::Other(_))
        ));
        assert!(matches!(
            parse_range_header("bytes=x-1", 10),
            Err(StorageError::Other(_))
        ));
        assert_eq!(parse_range_header("bytes=2-", 10).unwrap(), (2, 9));

        let archived =
            anyhow!("S3Error {{ code: \"InvalidObjectState\" }}").context("read 'k' 0..10");
        assert!(matches!(
            StorageError::from_backend(archived),
            StorageError::Archived(_)
        ));
        let other = StorageError::from_backend(anyhow!("NotFound").context("stat 'k'"));
        assert_eq!(other.to_string(), "stat 'k': NotFound");
    }

    async fn exercise_backend(backend: &dyn StorageBackend) {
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

        // Range past the end
        assert!(matches!(
            backend.read_object(path, Some("bytes=20-30")).await,
            Err(StorageError::RangeNotSatisfiable(_))
        ));
        assert!(matches!(
            backend.stream_object(path, Some("bytes=20-30")).await,
            Err(StorageError::RangeNotSatisfiable(_))
        ));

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
        assert!(matches!(
            backend
                .put_chunk(rid, "../escape.bin", 0, Bytes::from_static(b"x"))
                .await,
            Err(StorageError::InvalidPath(_))
        ));

        // Delete & idempotent second delete
        backend.delete_object(rid, path).await.unwrap();
        backend.delete_object(rid, path).await.unwrap();
        let stat_after = backend.vault_stat(path).await.unwrap();
        assert!(!stat_after.exists);

        // Glacier is S3-only; traversal is still reported as such
        assert!(backend.restore_object(path, None, None).await.is_err());
        let err = backend.glacier_status("../x").await.unwrap_err();
        assert_eq!(format!("{err:#}"), "invalid physical_path traversal: ../x");
    }

    #[tokio::test]
    async fn posix_backend_full_lifecycle() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_storage_posix_{}", Uuid::new_v4()));
        let stage = root.join(".stage");
        let b = build_storage_backend("posix", &root, &stage, HashMap::new()).unwrap();
        assert_eq!(b.info().backend, "posix");
        exercise_backend(b.as_ref()).await;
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
        exercise_backend(b.as_ref()).await;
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
        exercise_backend(b.as_ref()).await;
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
                    (
                        "endpoint".into(),
                        "http://127.0.0.1:8080/v1/AUTH_test".into(),
                    ),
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
