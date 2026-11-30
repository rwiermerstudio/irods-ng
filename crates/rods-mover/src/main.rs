mod glacier;
mod storage;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rods_core::{
    sign_payload, signing_key_from_b64, verify_ticket, verifying_key_from_b64, CapabilityTicket,
    CommitReceipt, FinalizeMoverResponse, TicketOp,
};
use serde::Deserialize;
use tower_http::trace::TraceLayer;
use tracing::info;
use uuid::Uuid;

use crate::glacier::{GlacierRestoreResult, GlacierStatus};
use crate::storage::{build_storage_backend, BackendInfo, StorageBackend, StorageError};

#[derive(Parser, Debug)]
#[command(
    name = "rods-mover",
    about = "Stateless high-throughput multi-backend storage mover (POSIX, S3 + Glacier, GCS, Azure, Swift, SFTP, WebDAV, FTP, WebHDFS, OSS, B2, Memory)"
)]
struct Args {
    #[arg(long, env = "RODS_MOVER_BIND", default_value = "0.0.0.0:8443")]
    bind: SocketAddr,

    /// Storage backend kind: posix (default), fs, s3, gcs, azblob, azdls, azfile,
    /// swift, sftp, webdav, ftp, webhdfs, oss, b2, memory
    #[arg(long, env = "RODS_STORAGE_BACKEND", default_value = "posix")]
    backend: String,

    /// Local POSIX vault directory (used for `posix` and default root for `fs`)
    #[arg(long, env = "RODS_VAULT_ROOT", default_value = "/var/lib/rods/vault")]
    vault_root: PathBuf,

    /// Local staging directory for arbitrary-offset parallel chunk uploads on object/remote backends
    #[arg(
        long,
        env = "RODS_STAGING_DIR",
        default_value = "/tmp/rods-mover-stage"
    )]
    staging_dir: PathBuf,

    /// Base64url-encoded Ed25519 public key of rods-ctrl (for local ticket verification)
    #[arg(long, env = "RODS_CTRL_PUBLIC_KEY")]
    ctrl_public_key: Option<String>,

    /// Path to file containing rods-ctrl Ed25519 public key
    #[arg(long, env = "RODS_CTRL_PUBLIC_KEY_FILE")]
    ctrl_public_key_file: Option<String>,

    /// Path to 0600 file containing this mover's Ed25519 private key (also checks $CREDENTIALS_DIRECTORY/mover_private_key)
    #[arg(long, env = "RODS_MOVER_PRIVATE_KEY_FILE")]
    mover_private_key_file: Option<String>,

    // --- Common cloud / remote backend convenience options ---
    /// Bucket (S3, GCS, OSS, B2) or container (Azure Blob, Swift)
    #[arg(long, env = "RODS_BACKEND_BUCKET")]
    bucket: Option<String>,

    /// Service endpoint URL (S3/MinIO/Ceph RGW/R2, Azure, Swift, WebDAV, SFTP, FTP, WebHDFS, OSS)
    #[arg(long, env = "RODS_BACKEND_ENDPOINT")]
    endpoint: Option<String>,

    /// Region (S3, OSS)
    #[arg(long, env = "RODS_BACKEND_REGION")]
    region: Option<String>,

    /// Root prefix inside the bucket/container/remote filesystem
    #[arg(long, env = "RODS_BACKEND_ROOT")]
    root: Option<String>,

    /// Path to 0600 file containing backend access key ID (S3, OSS, B2) or account name (Azure)
    #[arg(long, env = "RODS_BACKEND_ACCESS_KEY_FILE")]
    access_key_file: Option<String>,

    /// Path to 0600 file containing backend secret access key (S3, OSS, B2) or account key (Azure)
    #[arg(long, env = "RODS_BACKEND_SECRET_KEY_FILE")]
    secret_key_file: Option<String>,

    /// Username (WebDAV, SFTP, FTP, WebHDFS)
    #[arg(long, env = "RODS_BACKEND_USERNAME")]
    username: Option<String>,

    /// Path to 0600 file containing backend password or auth token (WebDAV, FTP, Swift)
    #[arg(long, env = "RODS_BACKEND_PASSWORD_FILE")]
    password_file: Option<String>,

    /// Credential file path (GCS service account JSON, SFTP private key)
    #[arg(long, env = "RODS_BACKEND_CREDENTIAL_PATH")]
    credential_path: Option<String>,

    /// Default S3 storage class (e.g. STANDARD, GLACIER_IR, GLACIER, DEEP_ARCHIVE)
    #[arg(long, env = "RODS_S3_STORAGE_CLASS")]
    s3_storage_class: Option<String>,

    /// Default S3 Glacier restore retention duration in days (default: 7)
    #[arg(long, env = "RODS_GLACIER_RESTORE_DAYS")]
    glacier_restore_days: Option<u32>,

    /// Default S3 Glacier restore tier: Expedited, Standard, or Bulk (default: Standard)
    #[arg(long, env = "RODS_GLACIER_RESTORE_TIER")]
    glacier_restore_tier: Option<String>,

    /// Automatically initiate S3 Glacier RestoreObject on GET when an object is archived
    #[arg(long, env = "RODS_GLACIER_AUTO_RESTORE", default_value_t = false)]
    glacier_auto_restore: bool,

    /// Generic backend option in KEY=VALUE form (repeatable; also accepts RODS_BACKEND_OPT_<KEY> env vars)
    #[arg(long = "backend-opt", value_name = "KEY=VALUE")]
    backend_opts: Vec<String>,
}

impl Args {
    fn collect_backend_opts(&self) -> Result<HashMap<String, String>> {
        let mut opts = HashMap::new();
        let kind = self.backend.trim().to_ascii_lowercase();

        if let Some(ref b) = self.bucket {
            match kind.as_str() {
                "azblob" | "swift" => {
                    opts.insert("container".into(), b.clone());
                }
                "azdls" => {
                    opts.insert("filesystem".into(), b.clone());
                }
                "azfile" => {
                    opts.insert("share_name".into(), b.clone());
                }
                _ => {
                    opts.insert("bucket".into(), b.clone());
                }
            }
        }
        if let Some(ref ep) = self.endpoint {
            opts.insert("endpoint".into(), ep.clone());
        }
        if let Some(ref r) = self.region {
            opts.insert("region".into(), r.clone());
        }
        if let Some(ref root) = self.root {
            opts.insert("root".into(), root.clone());
        }
        if let Some(ak) = rods_core::resolve_secret(rods_core::SecretSpec {
            cred_name: "backend_access_key",
            file_path: self.access_key_file.as_deref(),
            legacy_env: "RODS_BACKEND_ACCESS_KEY",
        })? {
            match kind.as_str() {
                "azblob" | "azdls" | "azfile" => {
                    opts.insert("account_name".into(), ak.to_string());
                }
                "b2" => {
                    opts.insert("application_key_id".into(), ak.to_string());
                }
                _ => {
                    opts.insert("access_key_id".into(), ak.to_string());
                }
            }
        }
        if let Some(sk) = rods_core::resolve_secret(rods_core::SecretSpec {
            cred_name: "backend_secret_key",
            file_path: self.secret_key_file.as_deref(),
            legacy_env: "RODS_BACKEND_SECRET_KEY",
        })? {
            match kind.as_str() {
                "azblob" | "azdls" | "azfile" => {
                    opts.insert("account_key".into(), sk.to_string());
                }
                "b2" => {
                    opts.insert("application_key".into(), sk.to_string());
                }
                _ => {
                    opts.insert("secret_access_key".into(), sk.to_string());
                }
            }
        }
        if let Some(ref u) = self.username {
            match kind.as_str() {
                "sftp" | "ftp" | "webhdfs" => {
                    opts.insert("user".into(), u.clone());
                }
                _ => {
                    opts.insert("username".into(), u.clone());
                }
            }
        }
        if let Some(p) = rods_core::resolve_secret(rods_core::SecretSpec {
            cred_name: "backend_password",
            file_path: self.password_file.as_deref(),
            legacy_env: "RODS_BACKEND_PASSWORD",
        })? {
            match kind.as_str() {
                "swift" => {
                    opts.insert("token".into(), p.to_string());
                }
                _ => {
                    opts.insert("password".into(), p.to_string());
                }
            }
        }
        if let Some(ref cp) = self.credential_path {
            match kind.as_str() {
                "sftp" => {
                    opts.insert("key".into(), cp.clone());
                }
                _ => {
                    opts.insert("credential_path".into(), cp.clone());
                }
            }
        }
        if let Some(ref sc) = self.s3_storage_class {
            opts.insert("default_storage_class".into(), sc.clone());
        }
        if let Some(days) = self.glacier_restore_days {
            opts.insert("glacier_restore_days".into(), days.to_string());
        }
        if let Some(ref tier) = self.glacier_restore_tier {
            opts.insert("glacier_restore_tier".into(), tier.clone());
        }
        if self.glacier_auto_restore {
            opts.insert("glacier_auto_restore".into(), "true".into());
        }

        // Explicit --backend-opt KEY=VALUE overrides convenience flags
        for kv in &self.backend_opts {
            let Some((k, v)) = kv.split_once('=') else {
                bail!("invalid --backend-opt '{kv}', expected KEY=VALUE");
            };
            opts.insert(k.trim().to_ascii_lowercase(), v.to_string());
        }
        Ok(opts)
    }
}

#[derive(Clone)]
struct AppState {
    storage: Arc<dyn StorageBackend>,
    ctrl_vk: VerifyingKey,
    mover_sk: SigningKey,
}

#[derive(Deserialize)]
struct ChunkQuery {
    offset: u64,
}

#[derive(Deserialize)]
struct RestoreQuery {
    days: Option<u32>,
    tier: Option<String>,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

/// The HTTP answer for a failed storage operation. `fallback_status` is used for errors
/// that are not the client's fault in a way the mover can tell (I/O errors, missing
/// objects, backend failures); each handler picks what fits its operation.
fn map_storage_err(err: StorageError, fallback_status: StatusCode) -> ApiError {
    match err {
        StorageError::InvalidPath(msg) => ApiError(StatusCode::BAD_REQUEST, msg),
        StorageError::RangeNotSatisfiable(msg) => ApiError(StatusCode::RANGE_NOT_SATISFIABLE, msg),
        StorageError::Archived(_) => ApiError(
            StatusCode::CONFLICT,
            "object is archived in S3 Glacier (InvalidObjectState); call restore first".into(),
        ),
        StorageError::Other(e) => ApiError(fallback_status, format!("{e:#}")),
    }
}

fn extract_and_verify_ticket(
    headers: &HeaderMap,
    vk: &VerifyingKey,
    expected_replica: Uuid,
    expected_op: TicketOp,
) -> Result<CapabilityTicket, ApiError> {
    let raw = headers
        .get("x-rods-ticket")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::UNAUTHORIZED,
                "missing X-Rods-Ticket header".into(),
            )
        })?;

    let ticket = verify_ticket(raw, vk)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("invalid ticket: {e}")))?;

    if ticket.replica_id != expected_replica {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "ticket replica_id mismatch".into(),
        ));
    }
    if ticket.op != expected_op {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "ticket operation mismatch".into(),
        ));
    }
    Ok(ticket)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn backend_info(State(state): State<AppState>) -> Json<BackendInfo> {
    Json(state.storage.info())
}

async fn put_chunk(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    Query(q): Query<ChunkQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let ticket = extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Upload)?;

    let end_offset = q
        .offset
        .checked_add(body.len() as u64)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "offset overflow".into()))?;
    if end_offset > ticket.max_bytes {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("chunk exceeds ticket max_bytes ({})", ticket.max_bytes),
        ));
    }

    state
        .storage
        .put_chunk(replica_id, &ticket.physical_path, q.offset, body)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::INTERNAL_SERVER_ERROR))?;

    Ok(StatusCode::NO_CONTENT)
}

async fn finalize_upload(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Json<FinalizeMoverResponse>, ApiError> {
    let ticket = extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Upload)?;

    let (bytes_written, sha256) = state
        .storage
        .finalize_upload(replica_id, &ticket.physical_path)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::INTERNAL_SERVER_ERROR))?;

    let receipt = CommitReceipt {
        replica_id,
        physical_path: ticket.physical_path,
        bytes_written,
        sha256: sha256.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let signed_receipt = sign_payload(&receipt, &state.mover_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(FinalizeMoverResponse {
        signed_receipt,
        bytes_written,
        sha256,
    }))
}

async fn get_object(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ticket =
        extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Download)?;

    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());

    match state
        .storage
        .stream_object(&ticket.physical_path, range_hdr)
        .await
    {
        Ok(obj) => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(cl) = header::HeaderValue::from_str(&obj.content_length.to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, cl);
            }
            if let Some(cr) = obj.content_range {
                if let Ok(val) = header::HeaderValue::from_str(&cr) {
                    resp_headers.insert(header::CONTENT_RANGE, val);
                }
            }
            Ok((obj.status, resp_headers, obj.body).into_response())
        }
        Err(e) => {
            if matches!(e, StorageError::Archived(_)) && state.storage.auto_restore_on_read() {
                let restore = state
                    .storage
                    .restore_object(&ticket.physical_path, None, None)
                    .await
                    .map_err(|re| ApiError(StatusCode::BAD_GATEWAY, re.to_string()))?;
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(serde_json::json!({
                        "code": "GLACIER_RESTORE_INITIATED",
                        "message": "object is archived in S3 Glacier; restore has been initiated",
                        "restore": restore,
                    })),
                )
                    .into_response());
            }
            Err(map_storage_err(e, StatusCode::NOT_FOUND))
        }
    }
}

async fn restore_object_handler(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    Query(q): Query<RestoreQuery>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<GlacierRestoreResult>), ApiError> {
    let ticket =
        extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Download)?;
    let res = state
        .storage
        .restore_object(&ticket.physical_path, q.days, q.tier.as_deref())
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    let status = if res.status == "already_restored" {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(res)))
}

async fn get_restore_status_handler(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Json<GlacierStatus>, ApiError> {
    let ticket =
        extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Download)?;
    let st = state
        .storage
        .glacier_status(&ticket.physical_path)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(st))
}

async fn delete_object(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let ticket = extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Delete)?;

    state
        .storage
        .delete_object(replica_id, &ticket.physical_path)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::INTERNAL_SERVER_ERROR))?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct TruncateQuery {
    size: u64,
}

async fn truncate_object(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    Query(q): Query<TruncateQuery>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let ticket = extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Upload)?;
    if q.size > ticket.max_bytes {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "truncate size exceeds ticket max_bytes ({})",
                ticket.max_bytes
            ),
        ));
    }

    state
        .storage
        .truncate_object(replica_id, &ticket.physical_path, q.size)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::INTERNAL_SERVER_ERROR))?;

    Ok(StatusCode::NO_CONTENT)
}

fn verify_vault_ticket(
    headers: &HeaderMap,
    vk: &VerifyingKey,
) -> Result<CapabilityTicket, ApiError> {
    let raw = headers
        .get("x-rods-ticket")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::UNAUTHORIZED,
                "missing X-Rods-Ticket header".into(),
            )
        })?;
    let ticket = verify_ticket(raw, vk)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("invalid ticket: {e}")))?;
    if ticket.op != TicketOp::Vault {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "expected vault ticket".into(),
        ));
    }
    Ok(ticket)
}

async fn vault_stat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = verify_vault_ticket(&headers, &state.ctrl_vk)?;
    let stat = state
        .storage
        .vault_stat(&ticket.physical_path)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(serde_json::to_value(stat).unwrap()))
}

async fn vault_checksum(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = verify_vault_ticket(&headers, &state.ctrl_vk)?;
    let (sha256_hex, size) = state
        .storage
        .vault_checksum(&ticket.physical_path)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::NOT_FOUND))?;
    Ok(Json(serde_json::json!({
        "sha256_hex": sha256_hex,
        "size": size,
    })))
}

async fn vault_dir_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = verify_vault_ticket(&headers, &state.ctrl_vk)?;
    let entries = state
        .storage
        .vault_dir_list(&ticket.physical_path)
        .await
        .map_err(|e| map_storage_err(e, StatusCode::NOT_FOUND))?;
    Ok(Json(serde_json::json!({ "entries": entries })))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rods_mover=info,tower_http=info".into()),
        )
        .init();

    let args = Args::parse();
    let opts = args.collect_backend_opts()?;
    let storage = build_storage_backend(&args.backend, &args.vault_root, &args.staging_dir, opts)?;
    let binfo = storage.info();

    let ctrl_pub_str = if let Some(ref p) = args.ctrl_public_key_file {
        std::fs::read_to_string(p)
            .with_context(|| format!("read ctrl public key file {p}"))?
            .trim()
            .to_string()
    } else if let Some(ref k) = args.ctrl_public_key {
        k.clone()
    } else {
        anyhow::bail!("missing ctrl public key: pass --ctrl-public-key or --ctrl-public-key-file");
    };
    let mover_priv = rods_core::require_secret(rods_core::SecretSpec {
        cred_name: "mover_private_key",
        file_path: args.mover_private_key_file.as_deref(),
        legacy_env: "RODS_MOVER_PRIVATE_KEY",
    })?;

    let ctrl_vk = verifying_key_from_b64(&ctrl_pub_str)?;
    let mover_sk = signing_key_from_b64(&mover_priv)?;

    let state = AppState {
        storage,
        ctrl_vk,
        mover_sk,
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/backend", get(backend_info))
        .route("/v1/chunks/:replica_id", put(put_chunk))
        .route("/v1/uploads/:replica_id/finalize", post(finalize_upload))
        .route(
            "/v1/objects/:replica_id",
            get(get_object).delete(delete_object),
        )
        .route(
            "/v1/objects/:replica_id/restore",
            post(restore_object_handler).get(get_restore_status_handler),
        )
        .route("/v1/objects/:replica_id/truncate", post(truncate_object))
        .route("/v1/vault/stat", get(vault_stat))
        .route("/v1/vault/checksum", get(vault_checksum))
        .route("/v1/vault/dir_list", get(vault_dir_list))
        // Allow up to 64 MiB per parallel chunk
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    info!(
        bind = %args.bind,
        backend = %binfo.backend,
        scheme = %binfo.scheme,
        root = %binfo.root,
        "starting rods-mover"
    );
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    // TCP_NODELAY: hyper writes the response head and a streamed body in separate writes. With
    // Nagle on, the body (e.g. a 4 KiB ranged GET) waits for the peer's delayed ACK of the head,
    // which stalls every small read through rods-ctrl by ~40 ms on Linux.
    axum::serve(listener, app).tcp_nodelay(true).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn test_state(vault_root: PathBuf) -> (AppState, SigningKey) {
        let ctrl_sk = SigningKey::from_bytes(&[11u8; 32]);
        let mover_sk = SigningKey::from_bytes(&[22u8; 32]);
        let state = AppState {
            storage: Arc::new(storage::PosixBackend::new(vault_root)),
            ctrl_vk: ctrl_sk.verifying_key(),
            mover_sk,
        };
        (state, ctrl_sk)
    }

    #[test]
    fn storage_errors_map_to_statuses() {
        let fallback = StatusCode::NOT_FOUND;
        let cases = [
            (
                StorageError::InvalidPath("empty object key".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                StorageError::RangeNotSatisfiable("range out of bounds".into()),
                StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                StorageError::Archived(anyhow::anyhow!("InvalidObjectState")),
                StatusCode::CONFLICT,
            ),
            (
                StorageError::Other(anyhow::anyhow!("gone").context("stat 'k'")),
                fallback,
            ),
        ];
        for (err, status) in cases {
            assert_eq!(map_storage_err(err, fallback).0, status);
        }
        let ApiError(_, msg) = map_storage_err(
            StorageError::Other(anyhow::anyhow!("gone").context("stat 'k'")),
            fallback,
        );
        assert_eq!(msg, "stat 'k': gone");
    }

    #[tokio::test]
    async fn delete_object_removes_file_and_is_idempotent() {
        let vault_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_mover_delete_{}", Uuid::new_v4()));
        fs::create_dir_all(vault_root.join("home/alice")).unwrap();
        let file_path = vault_root.join("home/alice/sample.bin");
        fs::write(&file_path, b"hello world").unwrap();
        assert!(file_path.exists());

        let (state, ctrl_sk) = test_state(vault_root.clone());
        let replica_id = Uuid::new_v4();

        // Wrong op (Download) must be rejected with 403 FORBIDDEN
        let wrong_ticket = CapabilityTicket {
            replica_id,
            op: TicketOp::Download,
            physical_path: "home/alice/sample.bin".into(),
            max_bytes: 0,
            mover_url: "http://127.0.0.1:8443".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let mut wrong_headers = HeaderMap::new();
        wrong_headers.insert(
            "x-rods-ticket",
            sign_payload(&wrong_ticket, &ctrl_sk)
                .unwrap()
                .parse()
                .unwrap(),
        );
        let err = delete_object(State(state.clone()), AxumPath(replica_id), wrong_headers)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(file_path.exists());

        // Mismatched replica_id must be rejected with 403 FORBIDDEN
        let mismatch_ticket = CapabilityTicket {
            replica_id: Uuid::new_v4(),
            op: TicketOp::Delete,
            physical_path: "home/alice/sample.bin".into(),
            max_bytes: 0,
            mover_url: "http://127.0.0.1:8443".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let mut mismatch_headers = HeaderMap::new();
        mismatch_headers.insert(
            "x-rods-ticket",
            sign_payload(&mismatch_ticket, &ctrl_sk)
                .unwrap()
                .parse()
                .unwrap(),
        );
        let err_mismatch =
            delete_object(State(state.clone()), AxumPath(replica_id), mismatch_headers)
                .await
                .unwrap_err();
        assert_eq!(err_mismatch.0, StatusCode::FORBIDDEN);
        assert!(file_path.exists());

        // Path traversal (../) must be rejected with 400 BAD_REQUEST
        let traversal_ticket = CapabilityTicket {
            replica_id,
            op: TicketOp::Delete,
            physical_path: "../escape.bin".into(),
            max_bytes: 0,
            mover_url: "http://127.0.0.1:8443".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let mut traversal_headers = HeaderMap::new();
        traversal_headers.insert(
            "x-rods-ticket",
            sign_payload(&traversal_ticket, &ctrl_sk)
                .unwrap()
                .parse()
                .unwrap(),
        );
        let err_traversal = delete_object(
            State(state.clone()),
            AxumPath(replica_id),
            traversal_headers,
        )
        .await
        .unwrap_err();
        assert_eq!(err_traversal.0, StatusCode::BAD_REQUEST);
        assert!(file_path.exists());

        // Valid Delete ticket removes the file and returns 204 NO_CONTENT
        let del_ticket = CapabilityTicket {
            replica_id,
            op: TicketOp::Delete,
            physical_path: "home/alice/sample.bin".into(),
            max_bytes: 0,
            mover_url: "http://127.0.0.1:8443".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let token = sign_payload(&del_ticket, &ctrl_sk).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-rods-ticket", token.parse().unwrap());

        let status = delete_object(State(state.clone()), AxumPath(replica_id), headers.clone())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!file_path.exists());

        // Second delete is idempotent (NotFound -> 204 NO_CONTENT)
        let status2 = delete_object(State(state), AxumPath(replica_id), headers)
            .await
            .unwrap();
        assert_eq!(status2, StatusCode::NO_CONTENT);

        let _ = fs::remove_dir_all(&vault_root);
    }

    #[tokio::test]
    async fn truncate_is_bounded_by_ticket_max_bytes() {
        let vault_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test_mover_truncate_{}", Uuid::new_v4()));
        fs::create_dir_all(vault_root.join("home/alice")).unwrap();
        let file_path = vault_root.join("home/alice/t.bin");
        fs::write(&file_path, b"hello").unwrap();
        let (state, ctrl_sk) = test_state(vault_root.clone());
        let replica_id = Uuid::new_v4();
        let headers = |max_bytes: u64| {
            let t = CapabilityTicket {
                replica_id,
                op: TicketOp::Upload,
                physical_path: "home/alice/t.bin".into(),
                max_bytes,
                mover_url: "http://127.0.0.1:8443".into(),
                exp: Utc::now().timestamp() + 300,
            };
            let mut h = HeaderMap::new();
            h.insert(
                "x-rods-ticket",
                sign_payload(&t, &ctrl_sk).unwrap().parse().unwrap(),
            );
            h
        };
        let err = truncate_object(
            State(state.clone()),
            AxumPath(replica_id),
            Query(TruncateQuery { size: 1 << 40 }),
            headers(3),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(fs::metadata(&file_path).unwrap().len(), 5);
        truncate_object(
            State(state),
            AxumPath(replica_id),
            Query(TruncateQuery { size: 3 }),
            headers(3),
        )
        .await
        .unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"hel");
        let _ = fs::remove_dir_all(vault_root);
    }
}
