//! Users and groups.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// The principal `name` in `zone`.
pub(crate) async fn find_id(c: &mut PgConnection, name: &str, zone: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT p.principal_id FROM principals p JOIN zones z ON p.zone_id = z.zone_id \
         WHERE z.name = $1 AND p.name = $2",
    )
    .bind(zone)
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Some principal called `name`, in whichever zone (the internal RPC's lookup today).
pub(crate) async fn find_id_any_zone(c: &mut PgConnection, name: &str) -> Result<Option<Uuid>, OpError> {
    Ok(sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
        .bind(name)
        .fetch_optional(c)
        .await?)
}
