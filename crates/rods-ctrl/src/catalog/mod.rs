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
pub(crate) mod objects;
pub(crate) mod principals;
pub(crate) mod replicas;
pub(crate) mod resources;
pub(crate) mod resolve;
pub(crate) mod rules;
pub(crate) mod stat;

pub(crate) use resolve::{resolve, Target};

#[cfg(all(test, feature = "db-tests"))]
mod tests;

/// Insert an `outbox_events` row (asynchronous PEPs, auditing, tiering).
pub(crate) async fn outbox(c: &mut sqlx::PgConnection, topic: &str, payload: serde_json::Value) -> Result<(), crate::error::OpError> {
    sqlx::query("INSERT INTO outbox_events (topic, payload) VALUES ($1, $2)")
        .bind(topic)
        .bind(payload)
        .execute(c)
        .await?;
    Ok(())
}
