//! PAM temporary passwords (`auth_temp_passwords`): only a nonce per row; the password is
//! derived from it.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// Drop a principal's expired rows.
pub(crate) async fn prune_expired(c: &mut PgConnection, principal: Uuid) -> Result<(), OpError> {
    sqlx::query("DELETE FROM auth_temp_passwords WHERE principal_id = $1 AND expires_at <= now()")
        .bind(principal)
        .execute(c)
        .await?;
    Ok(())
}

/// The nonce of the principal's row that lives longest, if it has more than `min_left_secs` left.
pub(crate) async fn fresh_nonce(
    c: &mut PgConnection,
    principal: Uuid,
    min_left_secs: f64,
) -> Result<Option<Vec<u8>>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT nonce FROM auth_temp_passwords \
         WHERE principal_id = $1 AND expires_at > now() + make_interval(secs => $2) \
         ORDER BY expires_at DESC LIMIT 1",
    )
    .bind(principal)
    .bind(min_left_secs)
    .fetch_optional(c)
    .await?)
}

pub(crate) async fn insert(
    c: &mut PgConnection,
    nonce: &[u8],
    principal: Uuid,
    ttl_secs: f64,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO auth_temp_passwords (nonce, principal_id, expires_at) \
         VALUES ($1, $2, now() + make_interval(secs => $3))",
    )
    .bind(nonce)
    .bind(principal)
    .bind(ttl_secs)
    .execute(c)
    .await?;
    Ok(())
}

/// The nonces of the principal's live rows, longest-lived first, at most `limit`.
pub(crate) async fn live_nonces(
    c: &mut PgConnection,
    principal: Uuid,
    limit: i64,
) -> Result<Vec<Vec<u8>>, OpError> {
    Ok(sqlx::query_scalar(
        "SELECT nonce FROM auth_temp_passwords \
         WHERE principal_id = $1 AND expires_at > now() \
         ORDER BY expires_at DESC LIMIT $2",
    )
    .bind(principal)
    .bind(limit)
    .fetch_all(c)
    .await?)
}
