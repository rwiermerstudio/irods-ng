//! User-facing Tickets (`iticket` — scoped, time/usage-limited read/write share tokens).
//!
//! Honors iRODS 5.1 ticket semantics: enforces uses_limit, write_file_limit (without
//! incrementing past the limit), write_byte_limit, and expiration timestamps.

use rods_core::TargetKind;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use rand::distributions::Alphanumeric;
use rand::Rng;
use rods_core::{CreateTicketRequest, ModifyTicketRequest, PermissionLevel, TicketInfo};
use sqlx::{PgPool, Row};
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
        sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
            .bind(&norm)
            .fetch_optional(pool)
            .await?
    {
        return Ok((TargetKind::Collection, cid, norm));
    }
    let (coll_path, name) = split_logical_path(&norm)?;
    let oid: Uuid = sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(&coll_path)
    .bind(&name)
    .fetch_optional(pool)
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

    sqlx::query(
        "INSERT INTO tickets \
         (ticket_id, ticket_string, ticket_type, target_kind, target_id, owner_id, \
          uses_limit, write_file_limit, write_byte_limit, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(ticket_id)
    .bind(&ticket_string)
    .bind(&ttype)
    .bind(target_kind)
    .bind(target_id)
    .bind(claims.principal_id)
    .bind(uses_limit)
    .bind(write_file_limit)
    .bind(write_byte_limit)
    .bind(req.expires_at)
    .execute(&state.pool)
    .await?;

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
    let rows = if claims.is_admin {
        sqlx::query(
            "SELECT t.ticket_id, t.ticket_string, t.ticket_type, t.target_kind, t.target_id, \
                    p.name AS owner_name, t.uses_limit, t.uses_count, \
                    t.write_file_limit, t.write_file_count, t.write_byte_limit, t.write_byte_count, \
                    t.expires_at, \
                    COALESCE(c.path, dc.path || '/' || d.name, '') AS target_path \
             FROM tickets t \
             JOIN principals p ON p.principal_id = t.owner_id \
             LEFT JOIN collections c ON t.target_kind = 'collection' AND c.collection_id = t.target_id \
             LEFT JOIN data_objects d ON t.target_kind = 'object' AND d.object_id = t.target_id \
             LEFT JOIN collections dc ON dc.collection_id = d.collection_id \
             ORDER BY t.created_at DESC",
        )
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT t.ticket_id, t.ticket_string, t.ticket_type, t.target_kind, t.target_id, \
                    p.name AS owner_name, t.uses_limit, t.uses_count, \
                    t.write_file_limit, t.write_file_count, t.write_byte_limit, t.write_byte_count, \
                    t.expires_at, \
                    COALESCE(c.path, dc.path || '/' || d.name, '') AS target_path \
             FROM tickets t \
             JOIN principals p ON p.principal_id = t.owner_id \
             LEFT JOIN collections c ON t.target_kind = 'collection' AND c.collection_id = t.target_id \
             LEFT JOIN data_objects d ON t.target_kind = 'object' AND d.object_id = t.target_id \
             LEFT JOIN collections dc ON dc.collection_id = d.collection_id \
             WHERE t.owner_id = $1 \
             ORDER BY t.created_at DESC",
        )
        .bind(claims.principal_id)
        .fetch_all(&state.pool)
        .await?
    };

    let list = rows
        .into_iter()
        .map(|r| TicketInfo {
            ticket_id: r.get("ticket_id"),
            ticket_string: r.get("ticket_string"),
            ticket_type: r.get("ticket_type"),
            target_kind: r.get("target_kind"),
            target_path: r.get("target_path"),
            owner_name: r.get("owner_name"),
            uses_limit: r.get("uses_limit"),
            uses_count: r.get("uses_count"),
            write_file_limit: r.get("write_file_limit"),
            write_file_count: r.get("write_file_count"),
            write_byte_limit: r.get("write_byte_limit"),
            write_byte_count: r.get("write_byte_count"),
            expires_at: r.get("expires_at"),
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
    let owner_id: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_id FROM tickets WHERE ticket_string = $1")
            .bind(&ticket_str)
            .fetch_optional(&state.pool)
            .await?;
    let Some(owner_id) = owner_id else {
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
            sqlx::query("UPDATE tickets SET uses_limit = $1 WHERE ticket_string = $2")
                .bind(v.max(0))
                .bind(&ticket_str)
                .execute(&state.pool)
                .await?;
        }
        "write-file" | "write_file" => {
            let v: i64 = req
                .value
                .trim()
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid write-file limit".into()))?;
            sqlx::query("UPDATE tickets SET write_file_limit = $1 WHERE ticket_string = $2")
                .bind(v.max(0))
                .bind(&ticket_str)
                .execute(&state.pool)
                .await?;
        }
        "write-byte" | "write_byte" => {
            let v: i64 = req
                .value
                .trim()
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid write-byte limit".into()))?;
            sqlx::query("UPDATE tickets SET write_byte_limit = $1 WHERE ticket_string = $2")
                .bind(v.max(0))
                .bind(&ticket_str)
                .execute(&state.pool)
                .await?;
        }
        "expire" => {
            let exp: Option<DateTime<Utc>> = if req.value.trim().is_empty() || req.value.trim() == "0" {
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
            sqlx::query("UPDATE tickets SET expires_at = $1 WHERE ticket_string = $2")
                .bind(exp)
                .bind(&ticket_str)
                .execute(&state.pool)
                .await?;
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
    let owner_id: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_id FROM tickets WHERE ticket_string = $1")
            .bind(&ticket_str)
            .fetch_optional(&state.pool)
            .await?;
    let Some(owner_id) = owner_id else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("ticket not found: {ticket_str}"),
        ));
    };
    if !claims.is_admin && owner_id != claims.principal_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "permission denied".into()));
    }
    sqlx::query("DELETE FROM tickets WHERE ticket_string = $1")
        .bind(&ticket_str)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
