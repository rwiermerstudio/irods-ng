//! User-facing Tickets (`iticket` — scoped, time/usage-limited read/write share tokens).
//!
//! Honors iRODS 5.1 ticket semantics: enforces uses_limit, write_file_limit (without
//! incrementing past the limit), write_byte_limit, and expiration timestamps.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use rand::distributions::Alphanumeric;
use rand::Rng;
use rods_core::TargetKind;
use rods_core::{CreateTicketRequest, ModifyTicketRequest, PermissionLevel, TicketInfo};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{acl, authenticate, normalize_path, split_logical_path, ApiError, AppState};

fn generate_ticket_string() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect()
}

/// Resolve a logical path to `(target_kind, target_id, normalized_path)`.
pub(crate) async fn resolve_ticket_target(
    pool: &PgPool,
    logical_path: &str,
) -> Result<(TargetKind, Uuid, String), ApiError> {
    let norm = normalize_path(logical_path)?;
    if let Some(cid) =
        crate::catalog::collections::find_id_raw(&mut *pool.acquire().await?, &norm).await?
    {
        return Ok((TargetKind::Collection, cid, norm));
    }
    let (coll_path, name) = split_logical_path(&norm)?;
    let oid: Uuid =
        crate::catalog::objects::find_id_raw(&mut *pool.acquire().await?, &coll_path, &name)
            .await?
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("target not found: {norm}")))?;
    Ok((TargetKind::Object, oid, norm))
}

/// `POST /v1/tickets` — create a read or write ticket (`iticket create`).
pub(crate) async fn create_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTicketRequest>,
) -> Result<Json<TicketInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let ttype = req.ticket_type.trim().to_ascii_lowercase();
    if ttype != "read" && ttype != "write" {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "ticket_type must be 'read' or 'write'".into(),
        ));
    }
    let (target_kind, target_id, target_path) =
        resolve_ticket_target(&state.pool, &req.logical_path).await?;
    let required_perm = if ttype == "write" {
        PermissionLevel::ModifyObject
    } else {
        PermissionLevel::ReadObject
    };
    acl::require_permission(&state.pool, &claims, target_kind, target_id, required_perm).await?;

    let ticket_id = Uuid::new_v4();
    let ticket_string = req
        .ticket_string
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(generate_ticket_string);
    let uses_limit = req.uses_limit.unwrap_or(0);
    let write_file_limit = req.write_file_limit.unwrap_or(10);
    let write_byte_limit = req.write_byte_limit.unwrap_or(0);

    let mut c = state.pool.acquire().await?;
    let created = crate::catalog::tickets::insert(
        &mut c,
        &crate::catalog::tickets::NewTicket {
            id: ticket_id,
            string: &ticket_string,
            ticket_type: &ttype,
            target_kind,
            target_id,
            owner: claims.principal_id,
            uses_limit,
            write_file_limit,
            write_byte_limit,
            expires_at: req.expires_at,
        },
    )
    .await?;
    if !created {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("ticket already exists: {ticket_string}"),
        ));
    }

    Ok(Json(TicketInfo {
        ticket_id,
        ticket_string,
        ticket_type: ttype,
        target_kind: target_kind.to_string(),
        target_path,
        owner_name: claims.username,
        uses_limit,
        uses_count: 0,
        write_file_limit,
        write_file_count: 0,
        write_byte_limit,
        write_byte_count: 0,
        expires_at: req.expires_at,
    }))
}

/// `GET /v1/tickets` — list tickets owned by caller (or all tickets for admins) (`iticket ls`).
pub(crate) async fn list_tickets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<TicketInfo>>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let owner = (!claims.is_admin).then_some(claims.principal_id);
    let rows = crate::catalog::tickets::list(&mut *state.pool.acquire().await?, owner).await?;
    let list = rows
        .into_iter()
        .map(|r| TicketInfo {
            ticket_id: r.ticket_id,
            ticket_string: r.ticket_string,
            ticket_type: r.ticket_type,
            target_kind: r.target_kind,
            target_path: r.target_path,
            owner_name: r.owner_name,
            uses_limit: r.uses_limit,
            uses_count: r.uses_count,
            write_file_limit: r.write_file_limit,
            write_file_count: r.write_file_count,
            write_byte_limit: r.write_byte_limit,
            write_byte_count: r.write_byte_count,
            expires_at: r.expires_at,
        })
        .collect();
    Ok(Json(list))
}

/// `PATCH /v1/tickets/{ticket}` — modify ticket limits/expiration (`iticket mod`).
pub(crate) async fn modify_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_str): Path<String>,
    Json(req): Json<ModifyTicketRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let mut c = state.pool.acquire().await?;
    let Some((ticket_id, owner_id)) =
        crate::catalog::tickets::find(&mut c, &ticket_str, None).await?
    else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("ticket not found: {ticket_str}"),
        ));
    };
    if !claims.is_admin && owner_id != claims.principal_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "permission denied".into()));
    }

    match req.field.trim().to_ascii_lowercase().as_str() {
        "uses" => {
            let v: i64 = req
                .value
                .trim()
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid uses limit".into()))?;
            crate::catalog::tickets::set_limit(
                &mut c,
                ticket_id,
                crate::catalog::tickets::Limit::Uses,
                v.max(0),
            )
            .await?;
        }
        "write-file" | "write_file" => {
            let v: i64 = req.value.trim().parse().map_err(|_| {
                ApiError(StatusCode::BAD_REQUEST, "invalid write-file limit".into())
            })?;
            crate::catalog::tickets::set_limit(
                &mut c,
                ticket_id,
                crate::catalog::tickets::Limit::WriteFile,
                v.max(0),
            )
            .await?;
        }
        "write-byte" | "write_byte" => {
            let v: i64 = req.value.trim().parse().map_err(|_| {
                ApiError(StatusCode::BAD_REQUEST, "invalid write-byte limit".into())
            })?;
            crate::catalog::tickets::set_limit(
                &mut c,
                ticket_id,
                crate::catalog::tickets::Limit::WriteByte,
                v.max(0),
            )
            .await?;
        }
        "expire" => {
            let exp: Option<DateTime<Utc>> =
                if req.value.trim().is_empty() || req.value.trim() == "0" {
                    None
                } else {
                    Some(
                        DateTime::parse_from_rfc3339(req.value.trim())
                            .map(|d| d.with_timezone(&Utc))
                            .map_err(|_| {
                                ApiError(
                                    StatusCode::BAD_REQUEST,
                                    "expire must be RFC3339 timestamp or '0' to clear".into(),
                                )
                            })?,
                    )
                };
            crate::catalog::tickets::set_expiry(&mut c, ticket_id, exp).await?;
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported ticket field '{other}' (expected uses|write-file|write-byte|expire)"),
            ));
        }
    }
    Ok(StatusCode::OK)
}

/// `DELETE /v1/tickets/{ticket}` — revoke a ticket (`iticket delete`).
pub(crate) async fn delete_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_str): Path<String>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let mut c = state.pool.acquire().await?;
    let Some((ticket_id, owner_id)) =
        crate::catalog::tickets::find(&mut c, &ticket_str, None).await?
    else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("ticket not found: {ticket_str}"),
        ));
    };
    if !claims.is_admin && owner_id != claims.principal_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "permission denied".into()));
    }
    crate::catalog::tickets::delete(&mut c, ticket_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
