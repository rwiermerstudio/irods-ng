//! The sudo microservices (users and groups), physical vault access and msiDelayExec.

use axum::http::StatusCode;
use chrono::Utc;
use rods_core::irods::err;
use rods_core::SessionClaims;
use serde_json::json;

use super::{done, reply, DelayExecP, MemberP, Reply};
use crate::catalog::{principals, resources, rules};
use crate::{ApiError, AppState};

pub(super) use crate::mover::VaultOp;

/// `user#zone` names the user; the zone part is ignored, as it always has been here.
fn bare_user(name: &str) -> &str {
    name.split('#').next().unwrap_or(name)
}

/// Adds the group in the local zone and creates `/<zone>/home/<group>` for it, as iRODS
/// does for groups.
pub(super) async fn group_add(state: &AppState, claims: &SessionClaims, group: &str) -> Reply {
    {
        let mut c = state.pool.acquire().await?;
        let zone = principals::zone_id(&mut c, &state.zone_name).await?;
        principals::insert(&mut c, zone, group, "group").await?;
    }
    let group_home = format!("/{}/home/{group}", state.zone_name);
    crate::best_effort::log_and_continue(
        super::data::create_coll(state, claims, &group_home, true).await,
        "group home collection",
    );
    done()
}

pub(super) async fn group_remove(state: &AppState, group: &str) -> Reply {
    principals::remove_group(&mut *state.pool.acquire().await?, group).await?;
    done()
}

/// Adds or removes the membership; a missing group or user is a no-op.
pub(super) async fn group_member(state: &AppState, p: MemberP, add: bool) -> Reply {
    let mut c = state.pool.acquire().await?;
    let gid = principals::find_group_id_any_zone(&mut c, &p.group_name).await?;
    let uid = principals::find_id_any_zone(&mut c, bare_user(&p.user_name)).await?;
    if let (Some(gid), Some(uid)) = (gid, uid) {
        if add {
            principals::add_member(&mut c, gid, uid).await?;
        } else {
            principals::remove_member(&mut c, gid, uid).await?;
        }
    }
    done()
}

pub(super) async fn user_add(state: &AppState, user: &str) -> Reply {
    let mut c = state.pool.acquire().await?;
    let zone = principals::zone_id(&mut c, &state.zone_name).await?;
    principals::insert(&mut c, zone, bare_user(user), "user").await?;
    done()
}

pub(super) async fn user_remove(state: &AppState, user: &str) -> Reply {
    let removed =
        principals::remove_user(&mut *state.pool.acquire().await?, bare_user(user)).await?;
    reply(
        if removed == 0 {
            err::CAT_INVALID_USER
        } else {
            0
        },
        json!({}),
    )
}

/// Physical vault paths bypass the catalog and its ACLs, so only an admin gets them.
pub(super) async fn vault(
    state: &AppState,
    claims: &SessionClaims,
    op: VaultOp,
    path: &str,
) -> Reply {
    if !claims.is_admin {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "vault access requires admin".into(),
        ));
    }
    let murl = resources::first_up_mover_url(&mut *state.pool.acquire().await?).await?;
    let data = state
        .mover
        .vault(&murl, op, path)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    reply(0, data)
}

/// msiDelayExec: queue `rule_body` to run after `<PLUSET>` (default one second), repeating
/// as `<EF>` says.
pub(super) async fn delay_exec(state: &AppState, claims: &SessionClaims, p: DelayExecP) -> Reply {
    let tag = |name: &str| -> Option<String> {
        let (open, close) = (format!("<{name}>"), format!("</{name}>"));
        let start = p.delay_spec.find(&open)? + open.len();
        let end = p.delay_spec[start..].find(&close)?;
        Some(p.delay_spec[start..start + end].trim().to_string())
    };
    let delay_secs = tag("PLUSET")
        .and_then(|raw| crate::delay::parse_frequency(&raw).ok().flatten())
        .map(|f| f.interval_secs)
        .unwrap_or(1);
    let frequency = tag("EF").unwrap_or_default();
    let repeat_remaining = crate::delay::parse_frequency(&frequency)
        .ok()
        .flatten()
        .and_then(|f| f.repeat_remaining);
    let next_run_at = Utc::now() + chrono::Duration::seconds(delay_secs.max(0));
    let name = p
        .rule_body
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("delayed_rule")
        .trim()
        .chars()
        .take(120)
        .collect::<String>();
    let rule = rules::DelayedRule {
        name: &name,
        body: &p.rule_body,
        user: &claims.username,
        frequency: &frequency,
        priority: "5",
        next_run_at,
        repeat_remaining,
    };
    let id = rules::insert_delayed(&mut *state.pool.acquire().await?, &rule).await?;
    reply(0, json!({ "rule_exec_id": id }))
}
