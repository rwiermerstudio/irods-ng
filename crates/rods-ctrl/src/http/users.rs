//! `/v1/auth/login` and `POST /v1/users`.

use anyhow::Result;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use chrono::Utc;
use rods_core::{sign_payload, CreateUserRequest, LoginRequest, LoginResponse, SessionClaims};
use uuid::Uuid;

use crate::{acl, native_pw};

use crate::{authenticate, ApiError, AppState};

pub(crate) async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let principal = state
        .auth
        .lookup_principal(&state.pool, &req.username, &req.zone_name)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "invalid credentials".into()))?;

    if !state.auth.verify_password(&principal, &req.password) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid credentials".into(),
        ));
    }

    let exp = Utc::now().timestamp() + 86_400;
    let claims = SessionClaims {
        principal_id: principal.principal_id,
        username: principal.username.clone(),
        zone_name: principal.zone_name.clone(),
        is_admin: principal.is_admin(),
        exp,
    };
    let token = sign_payload(&claims, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(LoginResponse {
        token,
        username: req.username,
        zone_name: req.zone_name,
        is_admin: principal.is_admin(),
        expires_at: exp,
    }))
}

pub(crate) async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1")
        .bind(&claims.zone_name)
        .fetch_one(&state.pool)
        .await?;
    let pw_hash = crate::hash_password(&req.password)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let uid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, password_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(uid)
    .bind(zone_id)
    .bind(&req.username)
    .bind(&req.kind)
    .bind(pw_hash)
    .execute(&state.pool)
    .await?;
    native_pw::store(&state.pool, state.native_pw_key.as_deref().map(|k| &**k), uid, &req.password).await?;

    // Create home collection
    acl::ensure_home_collection(&state.pool, &claims.zone_name, uid, &req.username).await?;

    Ok(StatusCode::CREATED)
}
