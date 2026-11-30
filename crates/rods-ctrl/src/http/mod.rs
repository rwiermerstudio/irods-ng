//! The HTTP front end: axum handlers that decode a request, build an `OpCtx`, call
//! `ops/` and encode the answer. `router` is the public API, `uds_router` the rule
//! engine's internal socket.

pub(crate) mod avus;
pub(crate) mod collections;
pub(crate) mod objects;
pub(crate) mod resources;
pub(crate) mod transfers;
pub(crate) mod users;

use avus::{add_avu, delete_avu, list_avus};
use collections::{create_collection, list_collection};
use objects::{
    delete_object, get_sysmeta, modify_sysmeta, move_path, register_object,
    restore_object_endpoint, restore_status_endpoint,
};
use resources::{
    add_child_to_resource, create_resource, delete_resource, list_resources, modify_resource,
    rebalance_resource, remove_child_from_resource,
};
use transfers::{complete_upload, copy_object_endpoint, initiate_download, initiate_upload};
use users::{create_user, login};

use std::time::Instant;

use anyhow::Result;
use axum::extract::{MatchedPath, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use rods_core::{
    AuditAccess, AuditActor, AuditEvent, AuditOutcome, AuditPolicyTrace, AuditTarget,
    ServerVersionInfo, AUDIT_SCHEMA_VERSION,
};
use serde::Deserialize;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::{acl, audit, delay, internal_api, query, quota, tickets};

use crate::{authenticate, ApiError, AppState};

pub(crate) async fn healthz() -> &'static str {
    "ok"
}

pub(crate) async fn readyz(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    let not_ready = |e: String| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("db not ready: {e}"),
        )
    };
    let mut c = state
        .pool
        .acquire()
        .await
        .map_err(|e| not_ready(e.to_string()))?;
    crate::catalog::ping(&mut c)
        .await
        .map_err(|e| not_ready(e.to_string()))?;
    Ok("ready")
}

#[derive(Deserialize)]
pub(crate) struct PathQuery {
    pub path: String,
}

pub(crate) async fn version_header_middleware(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-rods-server-version"),
        HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    headers.insert(
        HeaderName::from_static("x-rods-compat-version"),
        HeaderValue::from_static("5.1.0"),
    );
    resp
}

pub(crate) async fn server_version(State(state): State<AppState>) -> Json<ServerVersionInfo> {
    Json(ServerVersionInfo {
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        irods_compat_version: "5.1.0".to_string(),
        api_version: "1".to_string(),
        zone_name: state.zone_name.clone(),
    })
}

pub(crate) async fn audit_http_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if !state.audit.is_enabled() {
        return next.run(req).await;
    }

    let method = req.method().clone();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());

    let Some((category, action, is_read)) = audit::classify_http_route(&method, &matched_path)
    else {
        return next.run(req).await;
    };
    if is_read && !state.audit.audit_reads() {
        return next.run(req).await;
    }

    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let client_app = req
        .headers()
        .get("x-rods-client")
        .or_else(|| req.headers().get(header::USER_AGENT))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("http-client")
        .to_string();

    let source_ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string());

    let claims = authenticate(req.headers(), &state).ok();
    let uri_path = req.uri().path().to_string();
    let query_str = req.uri().query().map(String::from);

    let started = Instant::now();
    let resp = next.run(req).await;
    let dur_ms = started.elapsed().as_secs_f64() * 1000.0;

    let status_code = resp.status();
    let outcome_status = if status_code.is_success() {
        "ok"
    } else if status_code == StatusCode::UNAUTHORIZED || status_code == StatusCode::FORBIDDEN {
        "denied"
    } else {
        "error"
    };

    let mut target = AuditTarget::default();
    if uri_path != matched_path {
        target.id = Some(uri_path);
    }
    if let Some(q) = query_str {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "path" {
                    target.logical_path = Some(v.replace("%2F", "/").replace("%2f", "/"));
                } else {
                    target.details.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    let actor = match claims {
        Some(c) => AuditActor {
            principal_id: Some(c.principal_id),
            username: c.username,
            zone: c.zone_name,
            proxy_user: None,
            is_admin: c.is_admin,
            auth_scheme: Some("bearer_jwt".to_string()),
            source_ip,
        },
        None => AuditActor {
            principal_id: None,
            username: "anonymous".to_string(),
            zone: state.zone_name.clone(),
            proxy_user: None,
            is_admin: false,
            auth_scheme: None,
            source_ip,
        },
    };

    state.audit.emit(AuditEvent {
        schema_version: AUDIT_SCHEMA_VERSION.to_string(),
        event_id: Uuid::new_v4(),
        request_id: Some(request_id),
        timestamp: Utc::now(),
        duration_ms: dur_ms,
        outcome: AuditOutcome {
            status: outcome_status.to_string(),
            code: status_code.as_u16() as i32,
            error: None,
        },
        actor,
        access: AuditAccess {
            category: category.to_string(),
            action: action.to_string(),
            protocol: "http_rest".to_string(),
            api: format!("{method} {matched_path}"),
            client_app,
            is_read,
        },
        target,
        policy: AuditPolicyTrace::default(),
    });

    resp
}

pub(crate) async fn reload_peps_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let count = state
        .pep
        .reload_from_engine()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "registered_peps": count,
        "version": state.pep.manifest_version(),
    })))
}

/// Request body limit on the public router.
pub(crate) const PUBLIC_BODY_LIMIT: usize = 16 << 20;
/// Request body limit for the rule engine's msi calls, which may carry a whole object.
pub(crate) const MSI_BODY_LIMIT: usize = 1 << 30;

/// The public HTTP API.
pub(crate) fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/version", get(server_version))
        .route("/v1/audit/stats", get(audit::audit_stats_endpoint))
        .route("/v1/auth/login", post(login))
        .route("/v1/users", post(create_user).get(acl::list_users))
        .route(
            "/v1/users/:name",
            patch(acl::modify_user).delete(acl::delete_user),
        )
        .route("/v1/groups", post(acl::create_group).get(acl::list_groups))
        .route(
            "/v1/groups/members",
            post(acl::add_group_member).delete(acl::remove_group_member),
        )
        .route("/v1/groups/:name", delete(acl::delete_group))
        .route("/v1/resources", post(create_resource).get(list_resources))
        .route(
            "/v1/resources/children",
            post(add_child_to_resource).delete(remove_child_from_resource),
        )
        .route(
            "/v1/resources/:name",
            patch(modify_resource).delete(delete_resource),
        )
        .route("/v1/resources/:name/rebalance", post(rebalance_resource))
        .route("/v1/collections", post(create_collection))
        .route("/v1/collections/list", get(list_collection))
        .route("/v1/objects", delete(delete_object))
        .route("/v1/objects/move", post(move_path))
        .route("/v1/objects/copy", post(copy_object_endpoint))
        .route("/v1/objects/register", post(register_object))
        .route(
            "/v1/objects/sysmeta",
            get(get_sysmeta).patch(modify_sysmeta),
        )
        .route("/v1/objects/replicate", post(objects::replicate_object))
        .route("/v1/objects/trim", post(objects::trim_object))
        .route(
            "/v1/objects/restore",
            post(restore_object_endpoint).get(restore_status_endpoint),
        )
        .route("/v1/transfers/upload/initiate", post(initiate_upload))
        .route("/v1/transfers/upload/complete", post(complete_upload))
        .route("/v1/transfers/download/initiate", post(initiate_download))
        .route("/v1/avus", post(add_avu).get(list_avus).delete(delete_avu))
        .route("/v1/acls", post(acl::set_acl).get(acl::list_acls))
        .route("/v1/query", post(query::execute_query))
        .route("/v1/rules/exec", post(delay::exec_rule))
        .route(
            "/v1/rules/delay",
            post(delay::schedule_delay_rule).get(delay::list_delay_rules),
        )
        .route(
            "/v1/rules/delay/:id",
            patch(delay::modify_delay_rule).delete(delay::delete_delay_rule),
        )
        .route(
            "/v1/quotas",
            post(quota::set_logical_quota)
                .get(quota::list_logical_quotas)
                .delete(quota::delete_logical_quota),
        )
        .route(
            "/v1/tickets",
            post(tickets::create_ticket).get(tickets::list_tickets),
        )
        .route(
            "/v1/tickets/:ticket",
            patch(tickets::modify_ticket).delete(tickets::delete_ticket),
        )
        .route("/v1/admin/reload_peps", post(reload_peps_endpoint))
        .route(
            "/v1/internal/genquery1",
            post(internal_api::internal_genquery1),
        )
        // msiDataObjCopy/msiDataObjWrite carry whole objects (base64) in the body.
        .route(
            "/v1/internal/msi",
            post(internal_api::internal_msi)
                .layer(axum::extract::DefaultBodyLimit::max(MSI_BODY_LIMIT)),
        )
        // Object data goes to the mover, so no other public request carries more than
        // metadata, a query or a rule.
        .layer(axum::extract::DefaultBodyLimit::max(PUBLIC_BODY_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit_http_middleware,
        ))
        .layer(middleware::from_fn(version_header_middleware))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// The rule engine's internal API on the UDS listener (SO_PEERCRED-checked by the caller).
pub(crate) fn uds_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/query", post(query::execute_query))
        .route(
            "/v1/internal/genquery1",
            post(internal_api::internal_genquery1),
        )
        .route("/v1/internal/msi", post(internal_api::internal_msi))
        // msiDataObjCopy/msiDataObjWrite carry whole objects (base64) in
        // the body; axum's 2 MiB default would reject anything larger.
        .layer(axum::extract::DefaultBodyLimit::max(MSI_BODY_LIMIT))
        .layer(axum::Extension(internal_api::UdsPeerTrusted(true)))
        .with_state(state)
}
