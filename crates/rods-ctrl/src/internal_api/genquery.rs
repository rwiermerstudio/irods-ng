//! `POST /v1/internal/genquery1`: GenQuery1 for the rule engine.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use super::{is_internal_privileged, UdsPeerTrusted};
use crate::genquery1::{self, GenQuery1Req, GenQuery1Resp};
use crate::{authenticate, ApiError, AppState};

#[derive(Deserialize)]
pub struct InternalGenQueryReq {
    /// Each select item: `[col_name_or_id, flags]`
    pub selects: Vec<(serde_json::Value, i32)>,
    /// Each condition: `[col_name_or_id, expr]`
    pub conditions: Vec<(serde_json::Value, String)>,
    #[serde(default = "default_max")]
    pub max_rows: i32,
    #[serde(default)]
    pub row_offset: i32,
    #[serde(default)]
    pub options: i32,
    /// Optional admin override (for internal system/sudo queries)
    #[serde(default)]
    pub as_admin: bool,
}

fn default_max() -> i32 {
    256
}

fn resolve_col(v: &serde_json::Value) -> Result<i32, ApiError> {
    if let Some(n) = v.as_i64() {
        return Ok(n as i32);
    }
    if let Some(s) = v.as_str() {
        if let Ok(n) = s.parse::<i32>() {
            return Ok(n);
        }
        return genquery1::lookup_col_id_by_name(s).ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                format!("unknown GenQuery column: {s}"),
            )
        });
    }
    Err(ApiError(
        StatusCode::BAD_REQUEST,
        "invalid column specifier".into(),
    ))
}

pub async fn internal_genquery1(
    State(state): State<AppState>,
    uds_trusted: Option<axum::Extension<UdsPeerTrusted>>,
    headers: HeaderMap,
    Json(req): Json<InternalGenQueryReq>,
) -> Result<Json<GenQuery1Resp>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let mut selects = Vec::with_capacity(req.selects.len());
    for (v, f) in &req.selects {
        selects.push((resolve_col(v)?, *f));
    }
    let mut conditions = Vec::with_capacity(req.conditions.len());
    for (v, expr) in &req.conditions {
        conditions.push((resolve_col(v)?, expr.clone()));
    }
    let gq = GenQuery1Req {
        selects,
        conditions,
        max_rows: req.max_rows,
        row_offset: req.row_offset,
        options: req.options,
    };
    let effective_admin = claims.is_admin
        || (req.as_admin && is_internal_privileged(&state, &headers, &claims, uds_trusted));
    let resp = genquery1::execute_genquery1(&state.pool, claims.principal_id, effective_admin, &gq)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(resp))
}
