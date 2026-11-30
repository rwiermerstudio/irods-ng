//! Tickets (`iticket`): rows of `tickets`.

use chrono::{DateTime, Utc};
use rods_core::TargetKind;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

pub(crate) struct NewTicket<'a> {
    pub id: Uuid,
    pub string: &'a str,
    pub ticket_type: &'a str,
    pub target_kind: TargetKind,
    pub target_id: Uuid,
    pub owner: Uuid,
    pub uses_limit: i64,
    pub write_file_limit: i64,
    pub write_byte_limit: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Add a ticket; false if its string is taken.
pub(crate) async fn insert(c: &mut PgConnection, t: &NewTicket<'_>) -> Result<bool, OpError> {
    let res = sqlx::query(
        "INSERT INTO tickets \
         (ticket_id, ticket_string, ticket_type, target_kind, target_id, owner_id, \
          uses_limit, write_file_limit, write_byte_limit, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (ticket_string) DO NOTHING",
    )
    .bind(t.id)
    .bind(t.string)
    .bind(t.ticket_type)
    .bind(t.target_kind)
    .bind(t.target_id)
    .bind(t.owner)
    .bind(t.uses_limit)
    .bind(t.write_file_limit)
    .bind(t.write_byte_limit)
    .bind(t.expires_at)
    .execute(c)
    .await?;
    Ok(res.rows_affected() == 1)
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct TicketRow {
    pub ticket_id: Uuid,
    pub ticket_string: String,
    pub ticket_type: String,
    pub target_kind: String,
    pub target_path: String,
    pub owner_name: String,
    pub uses_limit: i64,
    pub uses_count: i64,
    pub write_file_limit: i64,
    pub write_file_count: i64,
    pub write_byte_limit: i64,
    pub write_byte_count: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Tickets newest first: all of them, or those of `owner`.
pub(crate) async fn list(
    c: &mut PgConnection,
    owner: Option<Uuid>,
) -> Result<Vec<TicketRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT t.ticket_id, t.ticket_string, t.ticket_type, t.target_kind, \
                p.name AS owner_name, t.uses_limit, t.uses_count, \
                t.write_file_limit, t.write_file_count, t.write_byte_limit, t.write_byte_count, \
                t.expires_at, \
                COALESCE(c.path, dc.path || '/' || d.name, '') AS target_path \
         FROM tickets t \
         JOIN principals p ON p.principal_id = t.owner_id \
         LEFT JOIN collections c ON t.target_kind = 'collection' AND c.collection_id = t.target_id \
         LEFT JOIN data_objects d ON t.target_kind = 'object' AND d.object_id = t.target_id \
         LEFT JOIN collections dc ON dc.collection_id = d.collection_id \
         WHERE $1::uuid IS NULL OR t.owner_id = $1 \
         ORDER BY t.created_at DESC",
    )
    .bind(owner)
    .fetch_all(c)
    .await?)
}

/// `(ticket_id, owner_id)` of the ticket with this string, or (`legacy_id`) this number.
pub(crate) async fn find(
    c: &mut PgConnection,
    s: &str,
    legacy_id: Option<i64>,
) -> Result<Option<(Uuid, Uuid)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT ticket_id, owner_id FROM tickets \
         WHERE ticket_string = $1 OR ($2::bigint IS NOT NULL AND legacy_id = $2)",
    )
    .bind(s)
    .bind(legacy_id)
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn delete(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM tickets WHERE ticket_id = $1")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Limit {
    Uses,
    WriteFile,
    WriteByte,
}

pub(crate) async fn set_limit(
    c: &mut PgConnection,
    id: Uuid,
    limit: Limit,
    value: i64,
) -> Result<(), OpError> {
    let col = match limit {
        Limit::Uses => "uses_limit",
        Limit::WriteFile => "write_file_limit",
        Limit::WriteByte => "write_byte_limit",
    };
    sqlx::query(&format!(
        "UPDATE tickets SET {col} = $1 WHERE ticket_id = $2"
    ))
    .bind(value)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

pub(crate) async fn set_expiry(
    c: &mut PgConnection,
    id: Uuid,
    at: Option<DateTime<Utc>>,
) -> Result<(), OpError> {
    sqlx::query("UPDATE tickets SET expires_at = $1 WHERE ticket_id = $2")
        .bind(at)
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// The ticket `s`, if it is live (not expired, uses left), grants `write` when asked, and
/// covers the object `object_id` or, for a collection ticket, `path` or anything below it.
pub(crate) async fn usable(
    c: &mut PgConnection,
    s: &str,
    write: bool,
    object_id: Option<Uuid>,
    path: &str,
) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT t.ticket_id FROM tickets t \
         LEFT JOIN collections tc ON t.target_kind = 'collection' AND tc.collection_id = t.target_id \
         WHERE t.ticket_string = $1 \
           AND (t.expires_at IS NULL OR t.expires_at > now()) \
           AND (t.uses_limit = 0 OR t.uses_count < t.uses_limit) \
           AND (NOT $2 OR t.ticket_type = 'write') \
           AND ((t.target_kind = 'object' AND t.target_id = $3) \
             OR (t.target_kind = 'collection' AND ($4 = tc.path OR left($4, length(tc.path) + 1) = tc.path || '/')))",
    )
    .bind(s)
    .bind(write)
    .bind(object_id)
    .bind(path)
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn count_use(c: &mut PgConnection, id: Uuid) -> Result<(), OpError> {
    sqlx::query("UPDATE tickets SET uses_count = uses_count + 1 WHERE ticket_id = $1")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}
