use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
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
use sha2::{Digest, Sha256};
use tower_http::trace::TraceLayer;
use tracing::info;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "rods-mover", about = "Stateless high-throughput POSIX storage mover")]
struct Args {
    #[arg(long, env = "RODS_MOVER_BIND", default_value = "0.0.0.0:8443")]
    bind: SocketAddr,

    #[arg(long, env = "RODS_VAULT_ROOT", default_value = "/var/lib/rods/vault")]
    vault_root: PathBuf,

    /// Base64url-encoded Ed25519 public key of rods-ctrl (for local ticket verification)
    #[arg(long, env = "RODS_CTRL_PUBLIC_KEY")]
    ctrl_public_key: String,

    /// Base64url-encoded Ed25519 private key of this mover (for signing commit receipts)
    #[arg(long, env = "RODS_MOVER_PRIVATE_KEY")]
    mover_private_key: String,
}

#[derive(Clone)]
struct AppState {
    vault_root: Arc<PathBuf>,
    ctrl_vk: VerifyingKey,
    mover_sk: SigningKey,
}

#[derive(Deserialize)]
struct ChunkQuery {
    offset: u64,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

fn resolve_safe_path(vault_root: &Path, rel: &str) -> Result<PathBuf> {
    let mut trimmed = rel.trim();
    if let Some(vr_str) = vault_root.to_str() {
        let vr_clean = vr_str.trim_end_matches('/');
        if let Some(rest) = trimmed.strip_prefix(vr_clean) {
            trimmed = rest;
        }
    }
    for prefix in ["/var/lib/irods/Vault", "/var/lib/irods/iRODS/Vault"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            trimmed = rest;
            break;
        }
    }
    let rel_path = Path::new(trimmed.trim_start_matches('/'));
    let mut clean = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            _ => bail!("invalid physical_path traversal: {rel}"),
        }
    }
    if clean.as_os_str().is_empty() {
        return Ok(vault_root.to_path_buf());
    }
    Ok(vault_root.join(clean))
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
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing X-Rods-Ticket header".into()))?;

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

    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;

    let offset = q.offset;
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent).context("create vault parent dirs")?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&full_path)
            .with_context(|| format!("open {}", full_path.display()))?;
        file.write_all_at(&body, offset)
            .with_context(|| format!("pwrite at offset {offset}"))?;
        Ok(())
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StatusCode::NO_CONTENT)
}

async fn finalize_upload(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Json<FinalizeMoverResponse>, ApiError> {
    let ticket = extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Upload)?;
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;

    let (bytes_written, sha256) = tokio::task::spawn_blocking(move || -> Result<(u64, String)> {
        let mut file = fs::File::open(&full_path)
            .with_context(|| format!("open {} for hashing", full_path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut total = 0u64;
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
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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

fn parse_range_header(range: &str, file_len: u64) -> Result<(u64, u64)> {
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

async fn get_object(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ticket =
        extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Download)?;
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;

    let range_hdr = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let (status, data, content_range) = tokio::task::spawn_blocking(move || -> Result<_> {
        let file = fs::File::open(&full_path)
            .with_context(|| format!("open {} for read", full_path.display()))?;
        let file_len = file.metadata()?.len();
        if file_len == 0 {
            return Ok((StatusCode::OK, Vec::new(), None));
        }

        if let Some(ref rh) = range_hdr {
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
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::NOT_FOUND, e.to_string()))?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    if let Some(cr) = content_range {
        resp_headers.insert(header::CONTENT_RANGE, cr.parse().unwrap());
    }
    Ok((status, resp_headers, data).into_response())
}

async fn delete_object(
    State(state): State<AppState>,
    AxumPath(replica_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let ticket =
        extract_and_verify_ticket(&headers, &state.ctrl_vk, replica_id, TicketOp::Delete)?;
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;

    tokio::task::spawn_blocking(move || -> Result<()> {
        match fs::remove_file(&full_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove {}", full_path.display())),
        }
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let size = q.size;
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).write(true).open(&full_path)?;
        file.set_len(size)?;
        Ok(())
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

fn verify_vault_ticket(headers: &HeaderMap, vk: &VerifyingKey) -> Result<CapabilityTicket, ApiError> {
    let raw = headers
        .get("x-rods-ticket")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing X-Rods-Ticket header".into()))?;
    let ticket = verify_ticket(raw, vk)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("invalid ticket: {e}")))?;
    if ticket.op != TicketOp::Vault {
        return Err(ApiError(StatusCode::FORBIDDEN, "expected vault ticket".into()));
    }
    Ok(ticket)
}

async fn vault_stat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = verify_vault_ticket(&headers, &state.ctrl_vk)?;
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let val = tokio::task::spawn_blocking(move || -> serde_json::Value {
        match fs::metadata(&full_path) {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                serde_json::json!({
                    "exists": true,
                    "is_file": meta.is_file(),
                    "is_dir": meta.is_dir(),
                    "size": meta.len(),
                    "mtime": mtime,
                })
            }
            Err(_) => serde_json::json!({ "exists": false }),
        }
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(val))
}

async fn vault_checksum(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = verify_vault_ticket(&headers, &state.ctrl_vk)?;
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let (sha256_hex, size) = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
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
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::NOT_FOUND, e.to_string()))?;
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
    let full_path = resolve_safe_path(&state.vault_root, &ticket.physical_path)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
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
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| ApiError(StatusCode::NOT_FOUND, e.to_string()))?;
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
    fs::create_dir_all(&args.vault_root)
        .with_context(|| format!("create vault root {}", args.vault_root.display()))?;

    let ctrl_vk = verifying_key_from_b64(&args.ctrl_public_key)?;
    let mover_sk = signing_key_from_b64(&args.mover_private_key)?;

    let state = AppState {
        vault_root: Arc::new(args.vault_root.clone()),
        ctrl_vk,
        mover_sk,
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/chunks/:replica_id", put(put_chunk))
        .route("/v1/uploads/:replica_id/finalize", post(finalize_upload))
        .route("/v1/objects/:replica_id", get(get_object).delete(delete_object))
        .route("/v1/objects/:replica_id/truncate", post(truncate_object))
        .route("/v1/vault/stat", get(vault_stat))
        .route("/v1/vault/checksum", get(vault_checksum))
        .route("/v1/vault/dir_list", get(vault_dir_list))
        // Allow up to 64 MiB per parallel chunk
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    info!(bind = %args.bind, vault = %args.vault_root.display(), "starting rods-mover");
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(vault_root: PathBuf) -> (AppState, SigningKey) {
        let ctrl_sk = SigningKey::from_bytes(&[11u8; 32]);
        let mover_sk = SigningKey::from_bytes(&[22u8; 32]);
        let state = AppState {
            vault_root: Arc::new(vault_root),
            ctrl_vk: ctrl_sk.verifying_key(),
            mover_sk,
        };
        (state, ctrl_sk)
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
            sign_payload(&wrong_ticket, &ctrl_sk).unwrap().parse().unwrap(),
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
        let err_traversal =
            delete_object(State(state.clone()), AxumPath(replica_id), traversal_headers)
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
}
