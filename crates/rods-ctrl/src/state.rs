//! `AppState`, shared by every front end, and the HTTP error type and helpers the
//! handlers share.

use anyhow::Result;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rods_core::{verify_session, SessionClaims};
use sqlx::PgPool;

use crate::{audit, auth, mover, pep, resc};

#[derive(Clone)]
pub(crate) struct AppState {
    pub pool: PgPool,
    pub ctrl_sk: SigningKey,
    pub ctrl_vk: VerifyingKey,
    pub mover_vk: VerifyingKey,
    /// The mover client; the only code that signs tickets for data movement.
    pub mover: std::sync::Arc<dyn mover::Mover>,
    pub zone_name: String,
    pub internal_secret: Option<std::sync::Arc<rods_core::Zeroizing<String>>>,
    /// HMAC key for PAM temporary passwords (derived from `ctrl_sk`, see `pam_temp`).
    pub pam_temp_key: std::sync::Arc<rods_core::Zeroizing<[u8; 32]>>,
    pub pam_password_ttl_secs: i64,
    /// Key for stored native-auth password secrets; `Some` only with `RODS_NATIVE_PASSWORDS=1`.
    pub native_pw_key: Option<std::sync::Arc<rods_core::Zeroizing<[u8; 32]>>>,
    pub query_timeout_ms: u64,
    pub query_default_limit: i64,
    pub query_max_limit: i64,
    pub auth: std::sync::Arc<dyn auth::AuthProvider>,
    pub resc_cache: resc::RescCache,
    pub pep: std::sync::Arc<pep::PepDispatcher>,
    pub audit: audit::AuditEmitter,
}

#[derive(Debug)]
pub(crate) struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

pub(crate) fn normalize_path(path: &str) -> Result<String, ApiError> {
    let trimmed = path.trim().trim_end_matches('/');
    if !trimmed.starts_with('/') || trimmed.contains("..") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("invalid logical path: {path}"),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn split_logical_path(path: &str) -> Result<(String, String), ApiError> {
    let norm = normalize_path(path)?;
    let (coll, name) = norm.rsplit_once('/').ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "path must include collection".into(),
        )
    })?;
    if coll.is_empty() || name.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("invalid data object path: {path}"),
        ));
    }
    Ok((coll.to_string(), name.to_string()))
}

pub(crate) fn authenticate(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<SessionClaims, ApiError> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    verify_session(auth, &state.ctrl_vk)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("invalid session: {e}")))
}
