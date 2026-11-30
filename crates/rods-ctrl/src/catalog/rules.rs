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
    pub priority: &'a str,
    pub next_run_at: DateTime<Utc>,
    pub repeat_remaining: Option<i32>,
}

/// Queue `r` as pending; its `rule_exec_id`.
pub(crate) async fn insert_delayed(
    c: &mut PgConnection,
    r: &DelayedRule<'_>,
) -> Result<i64, OpError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO rule_exec \
         (rule_name, rule_body, user_name, exe_time, exe_frequency, priority, exe_status, next_run_at, repeat_remaining) \
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8) \
         RETURNING rule_exec_id",
    )
    .bind(r.name)
    .bind(r.body)
    .bind(r.user)
    .bind(r.next_run_at.timestamp().to_string())
    .bind(r.frequency)
    .bind(r.priority)
    .bind(r.next_run_at)
    .bind(r.repeat_remaining)
    .fetch_one(c)
    .await?)
}

/// A queued rule as `iqstat` shows it.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct DelayRow {
    pub rule_exec_id: i64,
    pub rule_name: String,
    pub user_name: String,
    pub exe_frequency: String,
    pub priority: String,
    pub exe_status: String,
    pub next_run_at: DateTime<Utc>,
    pub last_exe_time: String,
    pub last_error: String,
}

const DELAY_ROW: &str =
    "SELECT rule_exec_id, rule_name, user_name, exe_frequency, priority, exe_status, \
     next_run_at, last_exe_time, last_error FROM rule_exec";

pub(crate) async fn get(c: &mut PgConnection, id: i64) -> Result<Option<DelayRow>, OpError> {
    Ok(
        sqlx::query_as(&format!("{DELAY_ROW} WHERE rule_exec_id = $1"))
            .bind(id)
            .fetch_optional(c)
            .await?,
    )
}

/// Every queued rule, or those of `user`, by next run.
pub(crate) async fn list(
    c: &mut PgConnection,
    user: Option<&str>,
) -> Result<Vec<DelayRow>, OpError> {
    Ok(sqlx::query_as(&format!(
        "{DELAY_ROW} WHERE $1::text IS NULL OR user_name = $1 ORDER BY next_run_at ASC, rule_exec_id ASC"
    ))
    .bind(user)
    .fetch_all(c)
    .await?)
}

/// The user who queued the rule `id`.
pub(crate) async fn owner(c: &mut PgConnection, id: i64) -> Result<Option<String>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT user_name FROM rule_exec WHERE rule_exec_id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?,
    )
}

/// A text column `iqmod` may set.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Field {
    Priority,
    Body,
    Status,
}

pub(crate) async fn set_field(
    c: &mut PgConnection,
    id: i64,
    field: Field,
    value: &str,
) -> Result<(), OpError> {
    let col = match field {
        Field::Priority => "priority",
        Field::Body => "rule_body",
        Field::Status => "exe_status",
    };
    sqlx::query(&format!(
        "UPDATE rule_exec SET {col} = $1, modified_at = NOW() WHERE rule_exec_id = $2"
    ))
    .bind(value)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

pub(crate) async fn set_frequency(
    c: &mut PgConnection,
    id: i64,
    frequency: &str,
    repeat_remaining: Option<i32>,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE rule_exec SET exe_frequency = $1, repeat_remaining = $2, modified_at = NOW() WHERE rule_exec_id = $3",
    )
    .bind(frequency)
    .bind(repeat_remaining)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

/// Make the rule pending again, due at `at`.
pub(crate) async fn reschedule(
    c: &mut PgConnection,
    id: i64,
    at: DateTime<Utc>,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE rule_exec SET next_run_at = $1, exe_time = $2, exe_status = 'pending', modified_at = NOW() \
         WHERE rule_exec_id = $3",
    )
    .bind(at)
    .bind(at.timestamp().to_string())
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

pub(crate) async fn delete(c: &mut PgConnection, id: i64) -> Result<(), OpError> {
    sqlx::query("DELETE FROM rule_exec WHERE rule_exec_id = $1")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// A rule the delay server is to run.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct DueRow {
    pub rule_exec_id: i64,
    pub rule_name: String,
    pub rule_body: String,
    pub user_name: String,
    pub exe_frequency: String,
    pub repeat_remaining: Option<i32>,
}

/// Up to `limit` pending rules that are due, highest priority first.
pub(crate) async fn due(c: &mut PgConnection, limit: i64) -> Result<Vec<DueRow>, OpError> {
    Ok(sqlx::query_as(
        "SELECT rule_exec_id, rule_name, rule_body, user_name, exe_frequency, repeat_remaining \
         FROM rule_exec \
         WHERE exe_status IN ('', 'pending') AND next_run_at <= NOW() \
         ORDER BY priority DESC, next_run_at ASC \
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(c)
    .await?)
}

/// Mark a pending rule running; false if another server took it first.
pub(crate) async fn claim(c: &mut PgConnection, id: i64) -> Result<bool, OpError> {
    Ok(sqlx::query(
        "UPDATE rule_exec SET exe_status = 'running', modified_at = NOW() \
         WHERE rule_exec_id = $1 AND exe_status IN ('', 'pending')",
    )
    .bind(id)
    .execute(c)
    .await?
    .rows_affected()
        > 0)
}

/// After a successful run of a repeating rule: pending again at `next_run`, with
/// `repeat_remaining` set when given.
pub(crate) async fn requeue(
    c: &mut PgConnection,
    id: i64,
    last_exe_time: &str,
    next_run: DateTime<Utc>,
    repeat_remaining: Option<i32>,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE rule_exec SET exe_status = 'pending', last_exe_time = $1, next_run_at = $2, \
         repeat_remaining = COALESCE($3, repeat_remaining), last_error = '', modified_at = NOW() \
         WHERE rule_exec_id = $4",
    )
    .bind(last_exe_time)
    .bind(next_run)
    .bind(repeat_remaining)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}

pub(crate) async fn mark_failed(
    c: &mut PgConnection,
    id: i64,
    last_exe_time: &str,
    error: &str,
) -> Result<(), OpError> {
    sqlx::query(
        "UPDATE rule_exec SET exe_status = 'failed', last_exe_time = $1, last_error = $2, modified_at = NOW() \
         WHERE rule_exec_id = $3",
    )
    .bind(last_exe_time)
    .bind(error)
    .bind(id)
    .execute(c)
    .await?;
    Ok(())
}
