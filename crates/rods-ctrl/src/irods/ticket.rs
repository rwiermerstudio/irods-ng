//! `TICKET_ADMIN_AN` (723): `iticket create/delete/mod` and the `session` ticket that
//! `iget -t`/`ils -t` present. Tickets live in the same `tickets` table as the HTTP API's;
//! `iticket ls` reads them through the GenQuery TICKET_* columns.
use anyhow::Result;
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use rods_core::PermissionLevel;
use uuid::Uuid;

use crate::irods_wire::IrodsStream;
use crate::{acl, AppState};

use super::packed::{Decode, TicketAdminInp};
use super::*;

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
        .or_else(|| {
            NaiveDate::parse_from_str(v, "%Y-%m-%d")
                .ok()
                .and_then(|d| d.and_hms_opt(0, 0, 0))
        })?;
    chrono::Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|d| Some(d.with_timezone(&Utc)))
}

/// A ticket by string or numeric id: `(ticket_id, owner_id)`.
async fn find_ticket(state: &AppState, s: &str) -> Result<Option<(Uuid, Uuid)>> {
    let mut c = state.pool.acquire().await?;
    Ok(
        crate::catalog::tickets::find(&mut c, s, s.trim().parse().ok())
            .await
            .map_err(IrodsError::from)?,
    )
}

pub(super) async fn handle_ticket_admin(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();
    let TicketAdminInp(a) = TicketAdminInp::decode(conn, xml, raw)?;
    match a[0].as_str() {
        "session" => {
            if find_ticket(state, &a[1]).await?.is_none() {
                return Err(IrodsError::new(CAT_TICKET_INVALID, "no such ticket").into());
            }
            conn.ticket = Some(a[1].clone());
        }
        "create" => create(state, &claims, &a[1], &a[2], &a[3]).await?,
        "delete" | "mod" => {
            let Some((tid, owner)) = find_ticket(state, &a[1]).await? else {
                return Err(IrodsError::new(CAT_TICKET_INVALID, "no such ticket").into());
            };
            if owner != claims.principal_id && !claims.is_admin {
                return Err(
                    IrodsError::new(CAT_NO_ACCESS_PERMISSION, "not the ticket owner").into(),
                );
            } else if a[0] == "delete" {
                let mut c = state.pool.acquire().await?;
                crate::catalog::tickets::delete(&mut c, tid)
                    .await
                    .map_err(IrodsError::from)?;
            } else {
                modify(state, tid, &a[2], &a[3]).await?
            }
        }
        other => {
            return Err(IrodsError::new(
                SYS_NOT_SUPPORTED,
                format!("ticket operation '{other}' is not supported"),
            )
            .into())
        }
    }
    write_api_ok(stream, conn).await
}

async fn create(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    ticket: &str,
    ttype: &str,
    path: &str,
) -> Result<()> {
    let ttype = ttype.trim().to_ascii_lowercase();
    if ttype != "read" && ttype != "write" {
        return Err(
            IrodsError::new(CAT_INVALID_ARGUMENT, "ticket type must be read or write").into(),
        );
    }
    if ticket.trim().is_empty() {
        return Err(IrodsError::new(CAT_INVALID_ARGUMENT, "empty ticket string").into());
    }
    let (kind, target_id, _) = match crate::tickets::resolve_ticket_target(&state.pool, path).await
    {
        Ok(t) => t,
        Err(_) => {
            return Err(
                IrodsError::new(USER_FILE_DOES_NOT_EXIST, format!("{path} does not exist")).into(),
            )
        }
    };
    let need = if ttype == "write" {
        PermissionLevel::ModifyObject
    } else {
        PermissionLevel::ReadObject
    };
    let have = acl::effective_permission(&state.pool, claims, kind, target_id)
        .await
        .map_err(IrodsError::from)?;
    if !claims.is_admin && have < need {
        return Err(
            IrodsError::new(CAT_NO_ACCESS_PERMISSION, "no permission on the target").into(),
        );
    }
    let mut c = state.pool.acquire().await?;
    let created = crate::catalog::tickets::insert(
        &mut c,
        &crate::catalog::tickets::NewTicket {
            id: Uuid::new_v4(),
            string: ticket,
            ticket_type: &ttype,
            target_kind: kind,
            target_id,
            owner: claims.principal_id,
            uses_limit: 0,
            write_file_limit: 10,
            write_byte_limit: 0,
            expires_at: None,
        },
    )
    .await
    .map_err(IrodsError::from)?;
    if !created {
        return Err(IrodsError::new(CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, "ticket exists").into());
    }
    Ok(())
}

async fn modify(state: &AppState, tid: Uuid, field: &str, value: &str) -> Result<()> {
    use crate::catalog::tickets::{self, Limit};
    let mut c = state.pool.acquire().await?;
    let limit = match field {
        "uses" => Limit::Uses,
        "write-file" | "write_file" => Limit::WriteFile,
        "write-byte" | "write-bytes" | "write_byte" | "write_bytes" => Limit::WriteByte,
        "expire" => {
            let Some(exp) = parse_expiry(value) else {
                return Err(IrodsError::new(
                    CAT_INVALID_ARGUMENT,
                    format!("invalid expiry '{value}'"),
                )
                .into());
            };
            tickets::set_expiry(&mut c, tid, exp)
                .await
                .map_err(IrodsError::from)?;
            return Ok(());
        }
        "add" | "remove" => {
            return Err(IrodsError::new(
                SYS_NOT_SUPPORTED,
                "ticket host/user/group restrictions are not supported",
            )
            .into());
        }
        other => {
            return Err(IrodsError::new(
                CAT_INVALID_ARGUMENT,
                format!("unknown ticket field '{other}'"),
            )
            .into())
        }
    };
    let Ok(v) = value.trim().parse::<i64>() else {
        return Err(
            IrodsError::new(CAT_INVALID_ARGUMENT, format!("invalid number '{value}'")).into(),
        );
    };
    tickets::set_limit(&mut c, tid, limit, v.max(0))
        .await
        .map_err(IrodsError::from)?;
    Ok(())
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
    let mut c = state.pool.acquire().await?;
    let tid = crate::catalog::tickets::usable(&mut c, ticket, write, object_id, path)
        .await
        .map_err(IrodsError::from)?;
    let Some(tid) = tid else { return Ok(false) };
    if count_use {
        crate::catalog::tickets::count_use(&mut c, tid)
            .await
            .map_err(IrodsError::from)?;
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
