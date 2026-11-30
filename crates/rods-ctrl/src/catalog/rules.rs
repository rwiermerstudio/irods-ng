//! Delayed rule executions (`rule_exec`).

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::error::OpError;

/// A rule to run later, as `msiDelayExec` queues it.
pub(crate) struct DelayedRule<'a> {
    pub name: &'a str,
    pub body: &'a str,
    pub user: &'a str,
    pub frequency: &'a str,
    pub next_run_at: DateTime<Utc>,
    pub repeat_remaining: Option<i32>,
}

/// Queue `r` as pending; its `rule_exec_id`.
pub(crate) async fn insert_delayed(c: &mut PgConnection, r: &DelayedRule<'_>) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO rule_exec \
         (rule_name, rule_body, user_name, exe_time, exe_frequency, priority, exe_status, next_run_at, repeat_remaining) \
         VALUES ($1, $2, $3, $4, $5, '5', 'pending', $6, $7) \
         RETURNING rule_exec_id",
    )
    .bind(r.name)
    .bind(r.body)
    .bind(r.user)
    .bind(r.next_run_at.timestamp().to_string())
    .bind(r.frequency)
    .bind(r.next_run_at)
    .bind(r.repeat_remaining)
    .fetch_one(c)
    .await?)
}
