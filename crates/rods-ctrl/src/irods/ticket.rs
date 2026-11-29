//! `TICKET_ADMIN_AN` (723): `iticket create/delete/mod` and the `session` ticket that
//! `iget -t`/`ils -t` present. Tickets live in the same `tickets` table as the HTTP API's;
//! `iticket ls` reads them through the GenQuery TICKET_* columns.
use anyhow::Result;
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use rods_core::PermissionLevel;
use uuid::Uuid;

use crate::irods_native::NativeReader;
use crate::irods_wire::{xml_tag, IrodsStream};
use crate::{acl, AppState};

use super::*;

const CAT_TICKET_INVALID: i32 = -890000;

/// `ticketAdminInp_PI`: `str *arg1; .. str *arg6; struct KeyValPair_PI condInput;`.
fn parse_args(conn: &ConnState, xml: &str, raw: &[u8]) -> [String; 6] {
    if conn.native_prot {
        let mut r = NativeReader::new(raw);
        std::array::from_fn(|_| r.get_str_ptr())
    } else {
        std::array::from_fn(|i| xml_tag(xml, &format!("arg{}", i + 1)).unwrap_or_default())
    }
}

/// iRODS expiry formats: `0`/empty (none), seconds since the epoch, `YYYY-MM-DD`,
/// `YYYY-MM-DD.hh:mm` or `YYYY-MM-DD.hh:mm:ss` (server local time).
pub(super) fn parse_expiry(v: &str) -> Option<Option<DateTime<Utc>>> {
    let v = v.trim();
    if v.is_empty() || v == "0" || v.eq_ignore_ascii_case("none") {
        return Some(None);
    }
    if let Ok(secs) = v.parse::<i64>() {
        return Utc.timestamp_opt(secs, 0).single().map(Some);
    }
    let naive = ["%Y-%m-%d.%H:%M:%S", "%Y-%m-%d.%H:%M", "%Y-%m-%d %H:%M:%S"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(v, f).ok())
        .or_else(|| NaiveDate::parse_from_str(v, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)))?;
    chrono::Local.from_local_datetime(&naive).earliest().map(|d| Some(d.with_timezone(&Utc)))
}

/// A ticket by string or numeric id: `(ticket_id, owner_id)`.
async fn find_ticket(state: &AppState, s: &str) -> Result<Option<(Uuid, Uuid)>> {
    let id: Option<i64> = s.trim().parse().ok();
    Ok(sqlx::query_as(
        "SELECT ticket_id, owner_id FROM tickets WHERE ticket_string = $1 OR ($2::bigint IS NOT NULL AND legacy_id = $2)",
    )
    .bind(s)
    .bind(id)
    .fetch_optional(&state.pool)
    .await?)
}

async fn reply(stream: &mut IrodsStream, conn: &ConnState, r: std::result::Result<(), (i32, String)>) -> Result<()> {
    match r {
        Ok(()) => write_api_ok(stream, conn).await,
        Err((code, msg)) => write_api_err(stream, conn, code, &msg).await,
    }
}

pub(super) async fn handle_ticket_admin(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let a = parse_args(conn, xml, raw);
    let r = match a[0].as_str() {
        "session" => match find_ticket(state, &a[1]).await? {
            Some(_) => {
                conn.ticket = Some(a[1].clone());
                Ok(())
            }
            None => Err((CAT_TICKET_INVALID, "no such ticket".into())),
        },
        "create" => create(state, &claims, &a[1], &a[2], &a[3]).await?,
        "delete" | "mod" => {
            let Some((tid, owner)) = find_ticket(state, &a[1]).await? else {
                return write_api_err(stream, conn, CAT_TICKET_INVALID, "no such ticket").await;
            };
            if owner != claims.principal_id && !claims.is_admin {
                Err((CAT_NO_ACCESS_PERMISSION, "not the ticket owner".into()))
            } else if a[0] == "delete" {
                sqlx::query("DELETE FROM tickets WHERE ticket_id = $1").bind(tid).execute(&state.pool).await?;
                Ok(())
            } else {
                modify(state, tid, &a[2], &a[3]).await?
            }
        }
        other => Err((SYS_NOT_SUPPORTED, format!("ticket operation '{other}' is not supported"))),
    };
    reply(stream, conn, r).await
}

async fn create(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    ticket: &str,
    ttype: &str,
    path: &str,
) -> Result<std::result::Result<(), (i32, String)>> {
    let ttype = ttype.trim().to_ascii_lowercase();
    if ttype != "read" && ttype != "write" {
        return Ok(Err((CAT_INVALID_ARGUMENT, "ticket type must be read or write".into())));
    }
    if ticket.trim().is_empty() {
        return Ok(Err((CAT_INVALID_ARGUMENT, "empty ticket string".into())));
    }
    let (kind, target_id, _) = match crate::tickets::resolve_ticket_target(&state.pool, path).await {
        Ok(t) => t,
        Err(_) => return Ok(Err((OBJ_PATH_DOES_NOT_EXIST, format!("{path} does not exist")))),
    };
    let need = if ttype == "write" { PermissionLevel::ModifyObject } else { PermissionLevel::ReadObject };
    let have = acl::effective_permission(&state.pool, claims, kind, target_id)
        .await
        .unwrap_or(PermissionLevel::Null);
    if !claims.is_admin && have < need {
        return Ok(Err((CAT_NO_ACCESS_PERMISSION, "no permission on the target".into())));
    }
    let res = sqlx::query(
        "INSERT INTO tickets (ticket_id, ticket_string, ticket_type, target_kind, target_id, owner_id) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (ticket_string) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(ticket)
    .bind(&ttype)
    .bind(kind)
    .bind(target_id)
    .bind(claims.principal_id)
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(Err((CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, "ticket exists".into())));
    }
    Ok(Ok(()))
}

async fn modify(state: &AppState, tid: Uuid, field: &str, value: &str) -> Result<std::result::Result<(), (i32, String)>> {
    let col = match field {
        "uses" => "uses_limit",
        "write-file" | "write_file" => "write_file_limit",
        "write-byte" | "write-bytes" | "write_byte" | "write_bytes" => "write_byte_limit",
        "expire" => {
            let Some(exp) = parse_expiry(value) else {
                return Ok(Err((CAT_INVALID_ARGUMENT, format!("invalid expiry '{value}'"))));
            };
            sqlx::query("UPDATE tickets SET expires_at = $1 WHERE ticket_id = $2")
                .bind(exp)
                .bind(tid)
                .execute(&state.pool)
                .await?;
            return Ok(Ok(()));
        }
        "add" | "remove" => {
            return Ok(Err((SYS_NOT_SUPPORTED, "ticket host/user/group restrictions are not supported".into())));
        }
        other => return Ok(Err((CAT_INVALID_ARGUMENT, format!("unknown ticket field '{other}'")))),
    };
    let Ok(v) = value.trim().parse::<i64>() else {
        return Ok(Err((CAT_INVALID_ARGUMENT, format!("invalid number '{value}'"))));
    };
    sqlx::query(&format!("UPDATE tickets SET {col} = $1 WHERE ticket_id = $2"))
        .bind(v.max(0))
        .bind(tid)
        .execute(&state.pool)
        .await?;
    Ok(Ok(()))
}

/// Whether the connection's session ticket grants `write` (or read) access to the object
/// or collection at `path` (`object_id` for data objects). A collection ticket covers
/// everything below it. Counts a use when `count_use` is set.
pub(super) async fn ticket_allows(
    state: &AppState,
    conn: &ConnState,
    path: &str,
    object_id: Option<Uuid>,
    write: bool,
    count_use: bool,
) -> Result<bool> {
    let Some(ticket) = conn.ticket.as_deref() else {
        return Ok(false);
    };
    let tid: Option<Uuid> = sqlx::query_scalar(
        "SELECT t.ticket_id FROM tickets t \
         LEFT JOIN collections tc ON t.target_kind = 'collection' AND tc.collection_id = t.target_id \
         WHERE t.ticket_string = $1 \
           AND (t.expires_at IS NULL OR t.expires_at > now()) \
           AND (t.uses_limit = 0 OR t.uses_count < t.uses_limit) \
           AND (NOT $2 OR t.ticket_type = 'write') \
           AND ((t.target_kind = 'object' AND t.target_id = $3) \
             OR (t.target_kind = 'collection' AND ($4 = tc.path OR left($4, length(tc.path) + 1) = tc.path || '/')))",
    )
    .bind(ticket)
    .bind(write)
    .bind(object_id)
    .bind(path)
    .fetch_optional(&state.pool)
    .await?;
    let Some(tid) = tid else { return Ok(false) };
    if count_use {
        sqlx::query("UPDATE tickets SET uses_count = uses_count + 1 WHERE ticket_id = $1")
            .bind(tid)
            .execute(&state.pool)
            .await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::parse_expiry;

    #[test]
    fn expiry_formats() {
        assert_eq!(parse_expiry("0"), Some(None));
        assert_eq!(parse_expiry(""), Some(None));
        assert_eq!(parse_expiry("86400").unwrap().unwrap().timestamp(), 86400);
        assert!(parse_expiry("2030-01-02.03:04:05").unwrap().is_some());
        assert!(parse_expiry("2030-01-02").unwrap().is_some());
        assert!(parse_expiry("tomorrow").is_none());
    }
}
