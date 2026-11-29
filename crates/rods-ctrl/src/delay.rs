//! iRODS 5.1-compatible Delay Server & Synchronous Rule Execution (`irule`, `iqstat`, `iqmod`, `iqdel`).
//!
//! Runs a background Tokio loop that polls PostgreSQL `rule_exec` for due delayed rules,
//! executes them against the configured `rods-rule-engine` worker pool (over UDS or HTTP),
//! and handles one-shot, `REPEAT FOREVER`, and `REPEAT N TIMES` schedules.

use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use rods_core::{
    sign_payload, AuditAccess, AuditActor, AuditEvent, AuditOutcome, AuditPolicyTrace, AuditTarget,
    DelayRuleInfo, ExecRuleRequest, ExecRuleResponse, ModifyDelayRuleRequest, RuleAuditEntry,
    ScheduleDelayRuleRequest, SessionClaims, AUDIT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{authenticate, ApiError, AppState};

#[derive(Serialize)]
struct EngineExecReq {
    rule_text: String,
    client_user: String,
    client_zone: String,
    proxy_user: String,
    proxy_zone: String,
    principal_id: String,
    is_admin: bool,
    session_token: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    params: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct EngineExecResp {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    status: i32,
}

/// Parsed iRODS delay frequency specification (e.g. `60s`, `5m REPEAT FOREVER`, `1h REPEAT 3 TIMES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFrequency {
    pub interval_secs: i64,
    /// `None` = repeat forever, `Some(0)` = one-shot, `Some(n)` = repeat `n` additional times.
    pub repeat_remaining: Option<i32>,
}

/// Parse an iRODS-style frequency string (`<N>[s|m|h|d] [REPEAT FOREVER | REPEAT <K> TIMES]`).
pub(crate) fn parse_frequency(spec: &str) -> Result<Option<ParsedFrequency>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let dur_tok = parts[0].to_ascii_lowercase();
    let (num_str, mult): (&str, i64) = if let Some(s) = dur_tok.strip_suffix('s') {
        (s, 1)
    } else if let Some(s) = dur_tok.strip_suffix('m') {
        (s, 60)
    } else if let Some(s) = dur_tok.strip_suffix('h') {
        (s, 3600)
    } else if let Some(s) = dur_tok.strip_suffix('d') {
        (s, 86400)
    } else {
        (dur_tok.as_str(), 1)
    };
    let n: i64 = num_str
        .parse()
        .map_err(|_| format!("invalid frequency interval '{dur_tok}'"))?;
    if n <= 0 {
        return Err("frequency interval must be positive".into());
    }
    let interval_secs = n.saturating_mul(mult);

    let rest = parts[1..].join(" ").to_ascii_uppercase();
    let repeat_remaining = if rest.is_empty() || rest == "REPEAT FOREVER" {
        None
    } else if let Some(after) = rest.strip_prefix("REPEAT ") {
        let count_tok = after.split_whitespace().next().unwrap_or("");
        let count: i32 = count_tok
            .parse()
            .map_err(|_| format!("invalid repeat count '{count_tok}'"))?;
        if count < 0 {
            return Err("repeat count must be non-negative".into());
        }
        Some(count)
    } else {
        return Err(format!("unsupported frequency modifier '{rest}'"));
    };

    Ok(Some(ParsedFrequency {
        interval_secs,
        repeat_remaining,
    }))
}

async fn invoke_rule_engine(
    state: &AppState,
    claims: &SessionClaims,
    rule_text: String,
    params: Vec<(String, String)>,
) -> Result<ExecRuleResponse, ApiError> {
    let (engine_client, engine_base) = state.pep.engine_http();
    let Some(engine_base) = engine_base else {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "rule engine is not configured on this server".into(),
        ));
    };
    let session_token = sign_payload(claims, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let payload = EngineExecReq {
        rule_text,
        client_user: claims.username.clone(),
        client_zone: claims.zone_name.clone(),
        proxy_user: claims.username.clone(),
        proxy_zone: claims.zone_name.clone(),
        principal_id: claims.principal_id.to_string(),
        is_admin: claims.is_admin,
        session_token,
        params,
    };

    let resp = engine_client
        .post(format!("{engine_base}/v1/exec_rule"))
        .timeout(state.pep.rule_exec_timeout())
        .json(&payload)
        .send()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("rule engine error: {e}")))?;

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(ApiError(
            StatusCode::BAD_GATEWAY,
            format!("rule engine returned error: {text}"),
        ));
    }

    let er: EngineExecResp = resp
        .json()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;

    Ok(ExecRuleResponse {
        status: er.status,
        stdout: er.stdout,
        stderr: er.stderr,
    })
}

/// `POST /v1/rules/exec` — execute a rule synchronously (`irule`).
pub(crate) async fn exec_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ExecRuleRequest>,
) -> Result<Json<ExecRuleResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let out = invoke_rule_engine(&state, &claims, req.rule_text, req.params).await?;
    Ok(Json(out))
}

/// `POST /v1/rules/delay` — schedule a delayed/recurring rule (`irule -d`).
pub(crate) async fn schedule_delay_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ScheduleDelayRuleRequest>,
) -> Result<Json<DelayRuleInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if req.rule_body.trim().is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "rule_body must not be empty".into(),
        ));
    }
    let parsed_freq = parse_frequency(&req.frequency)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let repeat_remaining = parsed_freq.as_ref().and_then(|f| f.repeat_remaining);
    let next_run_at = Utc::now() + chrono::Duration::seconds(req.delay_seconds.max(0));
    let rule_name = if req.rule_name.trim().is_empty() {
        req.rule_body.lines().next().unwrap_or("delayed_rule").trim()
    } else {
        req.rule_name.trim()
    };
    let priority = if req.priority.trim().is_empty() {
        "5".to_string()
    } else {
        req.priority.trim().to_string()
    };

    let row = sqlx::query(
        "INSERT INTO rule_exec \
         (rule_name, rule_body, user_name, exe_time, exe_frequency, priority, exe_status, next_run_at, repeat_remaining) \
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8) \
         RETURNING rule_exec_id, rule_name, user_name, exe_frequency, priority, exe_status, next_run_at, last_exe_time, last_error",
    )
    .bind(rule_name)
    .bind(&req.rule_body)
    .bind(&claims.username)
    .bind(next_run_at.timestamp().to_string())
    .bind(req.frequency.trim())
    .bind(&priority)
    .bind(next_run_at)
    .bind(repeat_remaining)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(row_to_delay_info(&row)))
}

/// `GET /v1/rules/delay` — list queued/scheduled delay rules (`iqstat`).
pub(crate) async fn list_delay_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<DelayRuleInfo>>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let rows = if claims.is_admin {
        sqlx::query(
            "SELECT rule_exec_id, rule_name, user_name, exe_frequency, priority, exe_status, \
                    next_run_at, last_exe_time, last_error \
             FROM rule_exec ORDER BY next_run_at ASC, rule_exec_id ASC",
        )
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT rule_exec_id, rule_name, user_name, exe_frequency, priority, exe_status, \
                    next_run_at, last_exe_time, last_error \
             FROM rule_exec WHERE user_name = $1 ORDER BY next_run_at ASC, rule_exec_id ASC",
        )
        .bind(&claims.username)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(Json(rows.iter().map(row_to_delay_info).collect()))
}

/// `PATCH /v1/rules/delay/{id}` — modify a scheduled delay rule (`iqmod`).
pub(crate) async fn modify_delay_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<ModifyDelayRuleRequest>,
) -> Result<Json<DelayRuleInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT user_name FROM rule_exec WHERE rule_exec_id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
    let Some(owner) = owner else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("delay rule {id} not found"),
        ));
    };
    if !claims.is_admin && owner != claims.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "permission denied".into()));
    }

    match req.field.trim().to_ascii_lowercase().as_str() {
        "priority" => {
            sqlx::query(
                "UPDATE rule_exec SET priority = $1, modified_at = NOW() WHERE rule_exec_id = $2",
            )
            .bind(req.value.trim())
            .bind(id)
            .execute(&state.pool)
            .await?;
        }
        "frequency" | "ef" => {
            let parsed =
                parse_frequency(&req.value).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
            let rem = parsed.as_ref().and_then(|f| f.repeat_remaining);
            sqlx::query(
                "UPDATE rule_exec SET exe_frequency = $1, repeat_remaining = $2, modified_at = NOW() \
                 WHERE rule_exec_id = $3",
            )
            .bind(req.value.trim())
            .bind(rem)
            .bind(id)
            .execute(&state.pool)
            .await?;
        }
        "delay_seconds" | "et" => {
            let secs: i64 = req
                .value
                .trim()
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid delay_seconds".into()))?;
            let next_run_at = Utc::now() + chrono::Duration::seconds(secs.max(0));
            sqlx::query(
                "UPDATE rule_exec SET next_run_at = $1, exe_time = $2, exe_status = 'pending', modified_at = NOW() \
                 WHERE rule_exec_id = $3",
            )
            .bind(next_run_at)
            .bind(next_run_at.timestamp().to_string())
            .bind(id)
            .execute(&state.pool)
            .await?;
        }
        "rule_body" => {
            sqlx::query(
                "UPDATE rule_exec SET rule_body = $1, modified_at = NOW() WHERE rule_exec_id = $2",
            )
            .bind(&req.value)
            .bind(id)
            .execute(&state.pool)
            .await?;
        }
        "status" => {
            sqlx::query(
                "UPDATE rule_exec SET exe_status = $1, modified_at = NOW() WHERE rule_exec_id = $2",
            )
            .bind(req.value.trim())
            .bind(id)
            .execute(&state.pool)
            .await?;
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported delay rule field '{other}'"),
            ));
        }
    }

    let row = sqlx::query(
        "SELECT rule_exec_id, rule_name, user_name, exe_frequency, priority, exe_status, \
                next_run_at, last_exe_time, last_error \
         FROM rule_exec WHERE rule_exec_id = $1",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(row_to_delay_info(&row)))
}

/// `DELETE /v1/rules/delay/{id}` — remove a scheduled delay rule (`iqdel`).
pub(crate) async fn delete_delay_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT user_name FROM rule_exec WHERE rule_exec_id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
    let Some(owner) = owner else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("delay rule {id} not found"),
        ));
    };
    if !claims.is_admin && owner != claims.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "permission denied".into()));
    }
    sqlx::query("DELETE FROM rule_exec WHERE rule_exec_id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn row_to_delay_info(r: &sqlx::postgres::PgRow) -> DelayRuleInfo {
    DelayRuleInfo {
        rule_exec_id: r.get("rule_exec_id"),
        rule_name: r.get("rule_name"),
        user_name: r.get("user_name"),
        exe_frequency: r.get("exe_frequency"),
        priority: r.get("priority"),
        exe_status: r.get("exe_status"),
        next_run_at: r.get("next_run_at"),
        last_exe_time: r.get("last_exe_time"),
        last_error: r.get("last_error"),
    }
}

/// Spawn the background Delay Server loop that executes due entries in `rule_exec`.
pub(crate) fn spawn_delay_server(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        info!("delay server started (poll interval: 5s)");
        loop {
            interval.tick().await;
            if let Err(e) = process_due_rules(&state).await {
                warn!(error = %e, "delay server poll error");
            }
        }
    });
}

async fn process_due_rules(state: &AppState) -> anyhow::Result<()> {
    if state.pep.engine_http().1.is_none() {
        return Ok(());
    }
    let due = sqlx::query(
        "SELECT rule_exec_id, rule_name, rule_body, user_name, exe_frequency, repeat_remaining \
         FROM rule_exec \
         WHERE exe_status IN ('', 'pending') AND next_run_at <= NOW() \
         ORDER BY priority DESC, next_run_at ASC \
         LIMIT 16",
    )
    .fetch_all(&state.pool)
    .await?;

    for row in due {
        let id: i64 = row.get("rule_exec_id");
        let rule_name: String = row.get("rule_name");
        let rule_body: String = row.get("rule_body");
        let user_name: String = row.get("user_name");
        let freq: String = row.get("exe_frequency");
        let repeat_remaining: Option<i32> = row.get("repeat_remaining");

        // Atomically claim the job
        let claimed = sqlx::query(
            "UPDATE rule_exec SET exe_status = 'running', modified_at = NOW() \
             WHERE rule_exec_id = $1 AND exe_status IN ('', 'pending')",
        )
        .bind(id)
        .execute(&state.pool)
        .await?;
        if claimed.rows_affected() == 0 {
            continue;
        }

        // Resolve user claims (honoring client username per iRODS 5.1)
        let principal = sqlx::query(
            "SELECT principal_id, kind FROM principals WHERE name = $1 AND kind <> 'group' LIMIT 1",
        )
        .bind(&user_name)
        .fetch_optional(&state.pool)
        .await?;
        let (principal_id, is_admin) = match principal {
            Some(p) => {
                let kind: String = p.get("kind");
                (p.get::<Uuid, _>("principal_id"), kind == "admin")
            }
            None => (Uuid::nil(), false),
        };

        let now = Utc::now();
        let claims = SessionClaims {
            principal_id,
            username: user_name.clone(),
            zone_name: state.zone_name.clone(),
            is_admin,
            exp: now.timestamp() + 300,
        };
        let body = if rule_body.trim().is_empty() {
            rule_name.clone()
        } else {
            rule_body
        };

        debug!(rule_exec_id = id, rule = %rule_name, user = %user_name, "executing delayed rule");
        let started = Instant::now();
        let res = invoke_rule_engine(state, &claims, body, Vec::new()).await;
        let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
        let now_str = Utc::now().timestamp().to_string();

        if state.audit.is_enabled() {
            let (status_str, code, err_msg) = match &res {
                Ok(out) if out.status == 0 => ("ok", 0, None),
                Ok(out) => (
                    "error",
                    out.status,
                    Some(format!("status={}: {}", out.status, out.stderr.trim())),
                ),
                Err(e) => ("error", e.0.as_u16() as i32, Some(e.1.clone())),
            };
            state.audit.emit(AuditEvent {
                schema_version: AUDIT_SCHEMA_VERSION.to_string(),
                event_id: Uuid::new_v4(),
                request_id: None,
                timestamp: Utc::now(),
                duration_ms: dur_ms,
                outcome: AuditOutcome {
                    status: status_str.to_string(),
                    code,
                    error: err_msg,
                },
                actor: AuditActor {
                    principal_id: if principal_id.is_nil() {
                        None
                    } else {
                        Some(principal_id)
                    },
                    username: user_name.clone(),
                    zone: state.zone_name.clone(),
                    proxy_user: None,
                    is_admin,
                    auth_scheme: Some("delay_server".to_string()),
                    source_ip: None,
                },
                access: AuditAccess {
                    category: "policy".to_string(),
                    action: "rule.delay.run".to_string(),
                    protocol: "delay_server".to_string(),
                    api: "DELAY_SERVER_EXEC".to_string(),
                    client_app: "rods-delay-server".to_string(),
                    is_read: false,
                },
                target: AuditTarget {
                    kind: Some("rule".to_string()),
                    id: Some(id.to_string()),
                    ..Default::default()
                },
                policy: AuditPolicyTrace {
                    peps: Vec::new(),
                    rules: vec![RuleAuditEntry {
                        rule_name: rule_name.clone(),
                        rule_exec_id: Some(id),
                        status: code,
                        duration_ms: dur_ms,
                    }],
                },
            });
        }

        match res {
            Ok(out) if out.status == 0 => {
                let parsed = parse_frequency(&freq).ok().flatten();
                match parsed {
                    Some(f) if repeat_remaining.is_none() => {
                        // REPEAT FOREVER
                        let next_run: DateTime<Utc> =
                            Utc::now() + chrono::Duration::seconds(f.interval_secs);
                        crate::best_effort::log_and_continue(
                            sqlx::query(
                            "UPDATE rule_exec SET exe_status = 'pending', last_exe_time = $1, \
                             next_run_at = $2, last_error = '', modified_at = NOW() \
                             WHERE rule_exec_id = $3",
                        )
                        .bind(&now_str)
                        .bind(next_run)
                        .bind(id)
                        .execute(&state.pool)
                        .await,
                            "delayed rule state update",
                        );
                    }
                    Some(f) if repeat_remaining.unwrap_or(0) > 0 => {
                        let rem = repeat_remaining.unwrap_or(1) - 1;
                        let next_run: DateTime<Utc> =
                            Utc::now() + chrono::Duration::seconds(f.interval_secs);
                        crate::best_effort::log_and_continue(
                            sqlx::query(
                            "UPDATE rule_exec SET exe_status = 'pending', last_exe_time = $1, \
                             next_run_at = $2, repeat_remaining = $3, last_error = '', modified_at = NOW() \
                             WHERE rule_exec_id = $4",
                        )
                        .bind(&now_str)
                        .bind(next_run)
                        .bind(rem)
                        .bind(id)
                        .execute(&state.pool)
                        .await,
                            "delayed rule state update",
                        );
                    }
                    _ => {
                        // One-shot completed — remove from queue (matches iRODS delay server)
                        crate::best_effort::log_and_continue(
                            sqlx::query("DELETE FROM rule_exec WHERE rule_exec_id = $1")
                            .bind(id)
                            .execute(&state.pool)
                            .await,
                            "delayed rule state update",
                        );
                    }
                }
            }
            Ok(out) => {
                let err_msg = format!("status={}: {}", out.status, out.stderr.trim());
                crate::best_effort::log_and_continue(
                    sqlx::query(
                    "UPDATE rule_exec SET exe_status = 'failed', last_exe_time = $1, \
                     last_error = $2, modified_at = NOW() WHERE rule_exec_id = $3",
                )
                .bind(&now_str)
                .bind(&err_msg)
                .bind(id)
                .execute(&state.pool)
                .await,
                    "delayed rule state update",
                );
            }
            Err(e) => {
                crate::best_effort::log_and_continue(
                    sqlx::query(
                    "UPDATE rule_exec SET exe_status = 'failed', last_exe_time = $1, \
                     last_error = $2, modified_at = NOW() WHERE rule_exec_id = $3",
                )
                .bind(&now_str)
                .bind(&e.1)
                .bind(id)
                .execute(&state.pool)
                .await,
                    "delayed rule state update",
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_delay_frequency_specs() {
        assert_eq!(parse_frequency("").unwrap(), None);
        assert_eq!(
            parse_frequency("30s").unwrap(),
            Some(ParsedFrequency {
                interval_secs: 30,
                repeat_remaining: None
            })
        );
        assert_eq!(
            parse_frequency("5m REPEAT FOREVER").unwrap(),
            Some(ParsedFrequency {
                interval_secs: 300,
                repeat_remaining: None
            })
        );
        assert_eq!(
            parse_frequency("2h REPEAT 3 TIMES").unwrap(),
            Some(ParsedFrequency {
                interval_secs: 7200,
                repeat_remaining: Some(3)
            })
        );
        assert_eq!(
            parse_frequency("1d REPEAT 0 TIMES").unwrap(),
            Some(ParsedFrequency {
                interval_secs: 86400,
                repeat_remaining: Some(0)
            })
        );
        assert!(parse_frequency("0s").is_err());
        assert!(parse_frequency("bogus").is_err());
    }
}
