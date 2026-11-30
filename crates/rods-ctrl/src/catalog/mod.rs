//! The catalog layer: the only place with SQL (design section 4).
//!
//! Plain async functions over `&mut PgConnection`, so the caller owns the transaction,
//! returning typed rows. No permission checks and no policy: storage only.
//!
//! Collections have their read and write side here; data objects and replicas their
//! read side; the other tables move here with the `ops/` PRs that follow.

// Part of the read side (typed rows, `require`, `resolve::require`) has its first callers
// in the `ops/` PRs that follow; drop this once they are in.
#![allow(dead_code)]

pub(crate) mod acls;
pub(crate) mod avus;
pub(crate) mod collections;
pub(crate) mod dynamic;
pub(crate) mod listing;
pub(crate) mod objects;
pub(crate) mod principals;
pub(crate) mod quotas;
pub(crate) mod replicas;
pub(crate) mod resolve;
pub(crate) mod resources;
pub(crate) mod rules;
pub(crate) mod stat;
pub(crate) mod temp_passwords;
pub(crate) mod tickets;

pub(crate) use resolve::{resolve, Target};

#[cfg(all(test, feature = "db-tests"))]
mod tests;

/// Insert an `outbox_events` row (asynchronous PEPs, auditing, tiering).
pub(crate) async fn outbox(
    c: &mut sqlx::PgConnection,
    topic: &str,
    payload: serde_json::Value,
) -> Result<(), crate::error::OpError> {
    sqlx::query("INSERT INTO outbox_events (topic, payload) VALUES ($1, $2)")
        .bind(topic)
        .bind(payload)
        .execute(c)
        .await?;
    Ok(())
}

/// Delete up to `batch` outbox rows older than `older_than_secs`, oldest first; returns how
/// many went. Nothing publishes the outbox yet, so age is the only test.
pub(crate) async fn prune_outbox(
    c: &mut sqlx::PgConnection,
    older_than_secs: i64,
    batch: i64,
) -> Result<u64, crate::error::OpError> {
    Ok(sqlx::query(
        "DELETE FROM outbox_events WHERE event_id IN ( \
             SELECT event_id FROM outbox_events \
             WHERE created_at < NOW() - make_interval(secs => $1::double precision) \
             ORDER BY event_id LIMIT $2)",
    )
    .bind(older_than_secs)
    .bind(batch)
    .execute(c)
    .await?
    .rows_affected())
}

/// A round trip to the database (`/readyz`).
pub(crate) async fn ping(c: &mut sqlx::PgConnection) -> Result<(), crate::error::OpError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(c)
        .await?;
    Ok(())
}
