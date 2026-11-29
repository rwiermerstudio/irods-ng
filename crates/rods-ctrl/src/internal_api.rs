//! Fast internal HTTP RPC endpoints on rods-ctrl used by the Stock Yoda Rule Engine
//! for GenQuery1 and all iRODS / UU / Sudo microservices.

use rods_core::{ReplicaStatus, TargetKind};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rods_core::irods::err;
use rods_core::{sign_payload, CapabilityTicket, PermissionLevel, SessionClaims, TicketOp};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::acl;
use crate::mover_io;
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
        return genquery1::lookup_col_id_by_name(s)
            .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, format!("unknown GenQuery column: {s}")));
    }
    Err(ApiError(StatusCode::BAD_REQUEST, "invalid column specifier".into()))
}

/// Set exclusively by the `internal_uds` listener after verifying Linux `SO_PEERCRED` UID.
#[derive(Debug, Clone, Copy)]
pub struct UdsPeerTrusted(pub bool);

fn is_internal_privileged(
    state: &AppState,
    headers: &HeaderMap,
    claims: &SessionClaims,
    uds_trusted: Option<axum::Extension<UdsPeerTrusted>>,
) -> bool {
    if claims.is_admin {
        return true;
    }
    if uds_trusted.map(|axum::Extension(t)| t.0).unwrap_or(false) {
        return true;
    }
    let Some(ref expected) = state.internal_secret else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    headers
        .get("x-rods-internal-secret")
        .and_then(|v| v.to_str().ok())
        .map(|got| rods_core::ct_eq(got.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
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
    let resp = genquery1::execute_genquery1(
        &state.pool,
        claims.principal_id,
        effective_admin,
        &gq,
    )
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
pub struct InternalMsiReq {
    pub op: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub as_admin: bool,
}

#[derive(Serialize)]
pub struct InternalMsiResp {
    pub status: i32,
    pub data: serde_json::Value,
}

async fn resolve_target_id(
    state: &AppState,
    kind_flag: &str,
    target: &str,
) -> Result<Option<(&'static str, Uuid)>, ApiError> {
    let t = target.trim_end_matches('/');
    match kind_flag {
        "-d" | "-D" | "data_object" | "object" => {
            let Some((cp, name)) = t.rsplit_once('/') else {
                return Ok(None);
            };
            let cp = if cp.is_empty() { "/" } else { cp };
            let id: Option<Uuid> = sqlx::query_scalar(
                "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                 WHERE c.path = $1 AND d.name = $2",
            )
            .bind(cp)
            .bind(name)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(id.map(|u| ("object", u)))
        }
        "-C" | "-c" | "collection" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(t)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(id.map(|u| ("collection", u)))
        }
        "-u" | "-U" | "user" | "principal" => {
            let uname = t.split('#').next().unwrap_or(t);
            let id: Option<Uuid> =
                sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
                    .bind(uname)
                    .fetch_optional(&state.pool)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(id.map(|u| ("principal", u)))
        }
        "-R" | "-r" | "resource" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT resource_id FROM resources WHERE name = $1")
                .bind(t)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(id.map(|u| ("resource", u)))
        }
        _ => {
            // Auto-detect collection vs data object
            if let Some(id) = sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
                .bind(t)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            {
                return Ok(Some(("collection", id)));
            }
            if let Some((cp, name)) = t.rsplit_once('/') {
                let cp = if cp.is_empty() { "/" } else { cp };
                if let Some(id) = sqlx::query_scalar::<_, Uuid>(
                    "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                     WHERE c.path = $1 AND d.name = $2",
                )
                .bind(cp)
                .bind(name)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                {
                    return Ok(Some(("object", id)));
                }
            }
            Ok(None)
        }
    }
}

pub async fn internal_msi(
    State(state): State<AppState>,
    uds_trusted: Option<axum::Extension<UdsPeerTrusted>>,
    headers: HeaderMap,
    Json(req): Json<InternalMsiReq>,
) -> Result<Json<InternalMsiResp>, ApiError> {
    let mut claims = authenticate(&headers, &state)?;
    // This handler is also mounted on the public HTTP router. There it serves only admins
    // and callers holding the internal secret; the rule engine normally comes in over the
    // UDS (SO_PEERCRED). A plain user token must not reach the microservices directly.
    if !is_internal_privileged(&state, &headers, &claims, uds_trusted) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "internal RPC requires admin, the rule-engine socket or the internal secret".into(),
        ));
    }
    if req.as_admin {
        claims.is_admin = true;
    }
    // Every operation below acts as `claims` (the rule's client user unless elevated) and
    // checks its permissions; a denial is err::CAT_NO_ACCESS_PERMISSION, as on iRODS.
    match msi_op(state, claims, req).await {
        Err(ApiError(StatusCode::FORBIDDEN, msg)) => Ok(Json(InternalMsiResp {
            status: err::CAT_NO_ACCESS_PERMISSION,
            data: serde_json::json!({ "error": msg }),
        })),
        other => other,
    }
}

/// Require `need` on the data object or collection at `path` if it exists. Returns its
/// kind and id, or `None` if there is nothing at `path`.
async fn require_on_path(
    state: &AppState,
    claims: &SessionClaims,
    kind_flag: &str,
    path: &str,
    need: PermissionLevel,
) -> Result<Option<(&'static str, Uuid)>, ApiError> {
    let found = resolve_target_id(state, kind_flag, path).await?;
    if let Some((kind, id)) = found {
        if let Ok(kind) = kind.parse::<TargetKind>() {
            acl::require_permission(&state.pool, claims, kind, id, need).await?;
        }
    }
    Ok(found)
}

/// AVU changes: the level on a data object or collection; users and resources are admin-only.
async fn require_avu_permission(
    state: &AppState,
    claims: &SessionClaims,
    kind: &str,
    id: Uuid,
    need: PermissionLevel,
) -> Result<(), ApiError> {
    match kind.parse::<TargetKind>() {
        Ok(kind) => acl::require_permission(&state.pool, claims, kind, id, need).await,
        Err(_) if claims.is_admin => Ok(()),
        Err(_) => Err(ApiError(StatusCode::FORBIDDEN, "metadata on users and resources requires admin".into())),
    }
}

async fn msi_op(
    state: AppState,
    claims: SessionClaims,
    req: InternalMsiReq,
) -> Result<Json<InternalMsiResp>, ApiError> {
    let p = &req.params;
    let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();

    match req.op.as_str() {
        "get_obj_type" => {
            let path = s("path");
            match resolve_target_id(&state, "", &path).await? {
                Some(("collection", _)) => Ok(Json(InternalMsiResp {
                    status: 0,
                    data: serde_json::json!({ "obj_type": "-c" }),
                })),
                Some(("object", _)) => Ok(Json(InternalMsiResp {
                    status: 0,
                    data: serde_json::json!({ "obj_type": "-d" }),
                })),
                _ => Ok(Json(InternalMsiResp {
                    status: err::USER_FILE_DOES_NOT_EXIST,
                    data: serde_json::json!({ "obj_type": "" }),
                })),
            }
        }
        "obj_stat" => {
            let path = s("path");
            let t = path.trim_end_matches('/');
            if let Some(row) = sqlx::query(
                "SELECT COALESCE(c.legacy_id::text, c.collection_id::text), u.name, z.name, \
                        EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
                 FROM collections c JOIN principals u ON u.principal_id = c.owner_id JOIN zones z ON z.zone_id = u.zone_id \
                 WHERE c.path = $1",
            )
            .bind(t)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            {
                return Ok(Json(InternalMsiResp {
                    status: 0,
                    data: serde_json::json!({
                        "objSize": 0,
                        "objType": 2,
                        "dataId": row.get::<String, _>(0),
                        "ownerName": row.get::<String, _>(1),
                        "ownerZone": row.get::<String, _>(2),
                        "createTime": format!("{:011}", row.get::<i64, _>(3)),
                        "modifyTime": format!("{:011}", row.get::<i64, _>(4)),
                        "chksum": "",
                    }),
                }));
            }
            if let Some((cp, name)) = t.rsplit_once('/') {
                let cp = if cp.is_empty() { "/" } else { cp };
                if let Some(row) = sqlx::query(
                    "SELECT COALESCE(d.legacy_id::text, d.object_id::text), u.name, z.name, \
                            COALESCE((SELECT r.size_bytes FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1), 0), \
                            irods_checksum((SELECT r.checksum FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1)), \
                            EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
                     FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                     JOIN principals u ON u.principal_id = d.owner_id JOIN zones z ON z.zone_id = u.zone_id \
                     WHERE c.path = $1 AND d.name = $2",
                )
                .bind(cp)
                .bind(name)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                {
                    return Ok(Json(InternalMsiResp {
                        status: 0,
                        data: serde_json::json!({
                            "objSize": row.get::<i64, _>(3),
                            "objType": 1,
                            "dataId": row.get::<String, _>(0),
                            "ownerName": row.get::<String, _>(1),
                            "ownerZone": row.get::<String, _>(2),
                            "chksum": row.get::<String, _>(4),
                            "createTime": format!("{:011}", row.get::<i64, _>(5)),
                            "modifyTime": format!("{:011}", row.get::<i64, _>(6)),
                        }),
                    }));
                }
            }
            Ok(Json(InternalMsiResp {
                status: err::USER_FILE_DOES_NOT_EXIST,
                data: serde_json::json!({}),
            }))
        }
        "check_access" => {
            let path = s("path");
            let perm_str = s("permission");
            let needed = perm_str.parse::<PermissionLevel>().unwrap_or(PermissionLevel::ReadObject);
            let allowed = if let Some((tkind, tid)) = resolve_target_id(&state, "", &path).await? {
                if claims.is_admin {
                    true
                } else {
                    acl::effective_permission(&state.pool, &claims, tkind.parse().map_err(|e: rods_core::UnknownValue| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?, tid)
                        .await
                        .unwrap_or(PermissionLevel::Null)
                        >= needed
                }
            } else {
                false
            };
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({ "allowed": allowed }),
            }))
        }
        "set_acl" => {
            let path = s("path");
            let principal = s("principal");
            let perm_str = s("permission");
            let recursive = p.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false);
            // inherit/noinherit name no principal (msiSudoObjAclSet passes "").
            if perm_str == "inherit" || perm_str == "noinherit" {
                let inh = if perm_str == "inherit" { "1" } else { "" };
                let base = path.trim_end_matches('/').to_string();
                let below = format!("{}/%", crate::like_escape(&base));
                // Changing inheritance needs `own` on every collection it touches.
                if !claims.is_admin {
                    let cids: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT collection_id FROM collections WHERE path = $1 OR ($2 AND path LIKE $3)",
                    )
                    .bind(&base)
                    .bind(recursive)
                    .bind(&below)
                    .fetch_all(&state.pool)
                    .await?;
                    for cid in cids {
                        acl::require_permission(&state.pool, &claims, TargetKind::Collection, cid, PermissionLevel::Own).await?;
                    }
                }
                let res = sqlx::query(
                    "UPDATE collections SET coll_inheritance = $1 WHERE path = $2 OR ($3 AND path LIKE $4)",
                )
                .bind(inh)
                .bind(&base)
                .bind(recursive)
                .bind(&below)
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                let status = if res.rows_affected() == 0 { err::USER_FILE_DOES_NOT_EXIST } else { 0 };
                return Ok(Json(InternalMsiResp {
                    status,
                    data: serde_json::json!({}),
                }));
            }
            let perm = perm_str.parse::<PermissionLevel>().unwrap_or(PermissionLevel::Null);
            let uname = principal.split('#').next().unwrap_or(&principal);
            let pid: Option<Uuid> =
                sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
                    .bind(uname)
                    .fetch_optional(&state.pool)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let Some(pid) = pid else {
                return Ok(Json(InternalMsiResp {
                    status: err::CAT_INVALID_USER,
                    data: serde_json::json!({ "error": "principal not found" }),
                }));
            };
            if let Some((tkind, tid)) = require_on_path(&state, &claims, "", &path, PermissionLevel::Own).await? {
                // Collect the whole subtree and check `own` on all of it before changing anything.
                let (mut cids, mut oids) = (Vec::new(), Vec::new());
                if recursive && tkind == "collection" {
                    let prefix = format!("{}/%", crate::like_escape(path.trim_end_matches('/')));
                    cids = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path LIKE $1")
                        .bind(&prefix)
                        .fetch_all(&state.pool)
                        .await?;
                    oids = sqlx::query_scalar(
                        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                         WHERE c.path = $1 OR c.path LIKE $2",
                    )
                    .bind(path.trim_end_matches('/'))
                    .bind(&prefix)
                    .fetch_all(&state.pool)
                    .await?;
                    if !claims.is_admin {
                        for cid in &cids {
                            acl::require_permission(&state.pool, &claims, TargetKind::Collection, *cid, PermissionLevel::Own).await?;
                        }
                        for oid in &oids {
                            acl::require_permission(&state.pool, &claims, TargetKind::Object, *oid, PermissionLevel::Own).await?;
                        }
                    }
                }
                apply_acl_single(&state, tkind, tid, pid, perm).await?;
                for cid in cids {
                    apply_acl_single(&state, "collection", cid, pid, perm).await?;
                }
                for oid in oids {
                    apply_acl_single(&state, "object", oid, pid, perm).await?;
                }
                return Ok(Json(InternalMsiResp {
                    status: 0,
                    data: serde_json::json!({}),
                }));
            }
            Ok(Json(InternalMsiResp {
                status: err::USER_FILE_DOES_NOT_EXIST,
                data: serde_json::json!({ "error": "path not found" }),
            }))
        }
        "mod_avu" => {
            let action = s("action");
            let obj_type = s("obj_type");
            let target = s("target");
            let attr = s("attr");
            let val = s("val");
            let unit = s("unit");
            let Some((tkind, tid)) = resolve_target_id(&state, &obj_type, &target).await? else {
                return Ok(Json(InternalMsiResp {
                    status: err::USER_FILE_DOES_NOT_EXIST,
                    data: serde_json::json!({ "error": "target not found" }),
                }));
            };
            // As for `imeta` over the wire. Metadata on users and resources is admin-only.
            let need = match action.as_str() {
                "add" | "adda" => PermissionLevel::CreateMetadata,
                "rm" | "rmi" => PermissionLevel::DeleteMetadata,
                _ => PermissionLevel::ModifyMetadata,
            };
            require_avu_permission(&state, &claims, tkind, tid, need).await?;
            match action.as_str() {
                "add" | "adda" => {
                    sqlx::query(
                        "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                         VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
                    )
                    .bind(Uuid::new_v4())
                    .bind(tkind)
                    .bind(tid)
                    .bind(&attr)
                    .bind(&val)
                    .bind(&unit)
                    .execute(&state.pool)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                }
                "set" => {
                    sqlx::query("DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3")
                        .bind(tkind)
                        .bind(tid)
                        .bind(&attr)
                        .execute(&state.pool)
                        .await
                        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                    sqlx::query(
                        "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                         VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
                    )
                    .bind(Uuid::new_v4())
                    .bind(tkind)
                    .bind(tid)
                    .bind(&attr)
                    .bind(&val)
                    .bind(&unit)
                    .execute(&state.pool)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                }
                "rm" | "rmi" => {
                    sqlx::query(
                        "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND ($4 = '' OR value = $4) AND ($5 = '' OR unit = $5)",
                    )
                    .bind(tkind)
                    .bind(tid)
                    .bind(&attr)
                    .bind(&val)
                    .bind(&unit)
                    .execute(&state.pool)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                }
                other => {
                    return Ok(Json(InternalMsiResp {
                        status: err::CAT_INVALID_ARGUMENT,
                        data: serde_json::json!({ "error": format!("unsupported mod_avu action: {other:?}") }),
                    }));
                }
            }
            if attr == "org_lock" {
                match action.as_str() {
                    "add" | "adda" | "set" => state.pep.lock_cache.add_lock(&val),
                    "rm" | "rmi" => {
                        if !val.is_empty() {
                            state.pep.lock_cache.remove_lock(&val);
                        } else {
                            crate::best_effort::log_and_continue(
                                state.pep.lock_cache.refresh_from_db(&state.pool).await,
                                "org_lock cache refresh",
                            );
                        }
                    }
                    _ => {}
                }
            }
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "atomic_apply_metadata" => {
            let entity_name = s("entity_name");
            let entity_type = s("entity_type");
            let Some((tkind, tid)) = resolve_target_id(&state, &entity_type, &entity_name).await? else {
                return Ok(Json(InternalMsiResp {
                    status: err::USER_FILE_DOES_NOT_EXIST,
                    data: serde_json::json!({ "error": "entity not found" }),
                }));
            };
            let ops = p.get("operations").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let need = ops
                .iter()
                .map(|item| match item.get("operation").and_then(|v| v.as_str()) {
                    Some("remove") => PermissionLevel::DeleteMetadata,
                    _ => PermissionLevel::CreateMetadata,
                })
                .max()
                .unwrap_or(PermissionLevel::CreateMetadata);
            require_avu_permission(&state, &claims, tkind, tid, need).await?;
            let mut tx = state.pool.begin().await.map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            for item in ops {
                let op = item.get("operation").and_then(|v| v.as_str()).unwrap_or("");
                let attr = item.get("attribute").and_then(|v| v.as_str()).unwrap_or("");
                let val = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                let unit = item.get("units").and_then(|v| v.as_str()).unwrap_or("");
                if op == "add" {
                    sqlx::query(
                        "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                         VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
                    )
                    .bind(Uuid::new_v4())
                    .bind(tkind)
                    .bind(tid)
                    .bind(attr)
                    .bind(val)
                    .bind(unit)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                } else if op == "remove" {
                    sqlx::query(
                        "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND value = $4 AND unit = $5",
                    )
                    .bind(tkind)
                    .bind(tid)
                    .bind(attr)
                    .bind(val)
                    .bind(unit)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                } else {
                    // Dropping the transaction rolls back the operations already applied.
                    return Ok(Json(InternalMsiResp {
                        status: err::CAT_INVALID_ARGUMENT,
                        data: serde_json::json!({ "error": format!("unsupported metadata operation: {op:?}") }),
                    }));
                }
            }
            tx.commit().await.map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "coll_create" => {
            let path = s("path");
            let recursive = p.get("recursive").and_then(|v| v.as_bool()).unwrap_or(true);
            create_coll_internal(&state, &claims, &path, recursive).await?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "rm_coll" => {
            let path = s("path");
            require_on_path(&state, &claims, "-C", &path, PermissionLevel::DeleteObject).await?;
            sqlx::query("DELETE FROM collections WHERE path = $1")
                .bind(path.trim_end_matches('/'))
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "read_object" => {
            // Optional `offset`/`length` read a byte range, so rules can read big objects
            // piecewise instead of moving the whole object as one base64 string. Without
            // them the whole object is returned, up to READ_OBJECT_MAX.
            let path = s("path");
            require_on_path(&state, &claims, "-d", &path, PermissionLevel::ReadObject).await?;
            let Some(src) = replica_for_path(&state, &path).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({}) }));
            };
            let offset = p.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let length = p.get("length").and_then(|v| v.as_u64());
            if length.is_none() && src.size > READ_OBJECT_MAX {
                return Ok(Json(InternalMsiResp {
                    status: err::SYS_INTERNAL_ERR,
                    data: serde_json::json!({
                        "error": format!("object is {} bytes; read it in ranges (offset/length)", src.size),
                        "size": src.size,
                    }),
                }));
            }
            let len = length.unwrap_or(src.size).min(READ_OBJECT_MAX);
            let bytes = mover_io::read_range(&state, &src.loc, offset, len)
                .await
                .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({ "content_b64": B64.encode(&bytes), "size": src.size }),
            }))
        }
        "write_object" => {
            let path = s("path");
            let Ok(data) = B64.decode(s("content_b64")) else {
                return Ok(Json(InternalMsiResp { status: err::SYS_INTERNAL_ERR, data: serde_json::json!({ "error": "content_b64 is not valid base64" }) }));
            };
            let Some((oid, loc, created)) = dst_replica_for_write(&state, &claims, &path).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({}) }));
            };
            let written = match mover_io::write_all(&state, &loc, bytes::Bytes::from(data)).await {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!(path = %path, error = %format!("{e:#}"), "write_object failed");
                    mover_io::abandon_write(&state, oid, &loc, created).await;
                    return Ok(Json(InternalMsiResp { status: err::SYS_INTERNAL_ERR, data: serde_json::json!({ "error": format!("{e:#}") }) }));
                }
            };
            commit_rule_write(&state, &claims, &path, oid, &loc, &written).await?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({ "bytes_written": written.bytes }),
            }))
        }
        "copy_object" => {
            // msiDataObjCopy: a streaming mover-to-mover copy. The data never goes through
            // the rule engine and is never held in memory as a whole.
            let src_path = s("src");
            let dst_path = s("dst");
            require_on_path(&state, &claims, "-d", &src_path, PermissionLevel::ReadObject).await?;
            let Some(src) = replica_for_path(&state, &src_path).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({}) }));
            };
            if src_path.trim_end_matches('/') == dst_path.trim_end_matches('/') {
                return Ok(Json(InternalMsiResp { status: err::SYS_INTERNAL_ERR, data: serde_json::json!({ "error": "source and destination are the same object" }) }));
            }
            let Some((oid, loc, created)) = dst_replica_for_write(&state, &claims, &dst_path).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({}) }));
            };
            let written = match mover_io::copy_replica(&state, &src.loc, &loc).await {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!(src = %src_path, dst = %dst_path, error = %format!("{e:#}"), "copy_object failed");
                    mover_io::abandon_write(&state, oid, &loc, created).await;
                    return Ok(Json(InternalMsiResp { status: err::SYS_INTERNAL_ERR, data: serde_json::json!({ "error": format!("{e:#}") }) }));
                }
            };
            commit_rule_write(&state, &claims, &dst_path, oid, &loc, &written).await?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({ "bytes_written": written.bytes }),
            }))
        }
        "chksum_object" => {
            // msiDataObjChksum: the catalog checksum, or (when missing or `force`) one the
            // mover computes over the stored bytes.
            let path = s("path");
            let force = p.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            require_on_path(&state, &claims, "-d", &path, PermissionLevel::ReadObject).await?;
            let Some(src) = replica_for_path(&state, &path).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({}) }));
            };
            if !force && !src.checksum.is_empty() {
                return Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({ "checksum": src.checksum }) }));
            }
            let sum = mover_io::vault_checksum(&state, &src.loc)
                .await
                .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
            sqlx::query("UPDATE replicas SET checksum = $1 WHERE replica_id = $2")
                .bind(&sum)
                .bind(src.loc.replica_id)
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({ "checksum": sum }) }))
        }
        "unlink_object" => {
            let path = s("path");
            require_on_path(&state, &claims, "-d", &path, PermissionLevel::DeleteObject).await?;
            if let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') {
                sqlx::query(
                    "DELETE FROM data_objects WHERE name = $1 AND collection_id = (SELECT collection_id FROM collections WHERE path = $2)",
                )
                .bind(name)
                .bind(cp)
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            }
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "rename" => {
            // As over the wire: modify on the source, create in the destination collection.
            let src = s("src");
            let dst = s("dst");
            let src = src.trim_end_matches('/');
            let dst = dst.trim_end_matches('/');
            let (dp, dn) = dst.rsplit_once('/').unwrap_or(("", dst));
            let dp_id: Option<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(if dp.is_empty() { "/" } else { dp })
                .fetch_optional(&state.pool)
                .await?;
            let Some(dp_id) = dp_id else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({ "error": "destination collection not found" }) }));
            };
            let Some((kind, id)) = require_on_path(&state, &claims, "", src, PermissionLevel::ModifyObject).await? else {
                return Ok(Json(InternalMsiResp { status: err::USER_FILE_DOES_NOT_EXIST, data: serde_json::json!({ "error": "source not found" }) }));
            };
            acl::require_permission(&state.pool, &claims, TargetKind::Collection, dp_id, PermissionLevel::CreateObject).await?;
            if kind == "collection" {
                if dst.starts_with(&format!("{src}/")) {
                    return Ok(Json(InternalMsiResp { status: err::CAT_INVALID_ARGUMENT, data: serde_json::json!({ "error": "cannot move a collection into itself" }) }));
                }
                let mut tx = state.pool.begin().await?;
                sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
                    .bind(dst)
                    .bind(dp_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE collections SET path = $1 || substring(path FROM char_length($2) + 1), modified_at = NOW() \
                     WHERE path LIKE $3",
                )
                .bind(dst)
                .bind(src)
                .bind(format!("{}/%", crate::like_escape(src)))
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            } else {
                sqlx::query("UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() WHERE object_id = $3")
                    .bind(dp_id)
                    .bind(dn)
                    .bind(id)
                    .execute(&state.pool)
                    .await?;
            }
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({}),
            }))
        }
        "sudo_group_add" => {
            let group_name = s("group_name");
            let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
                .bind(&state.zone_name)
                .fetch_one(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            sqlx::query(
                "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
                 VALUES ($1, $2, $3, 'group', nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(zone_id)
            .bind(&group_name)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            // Create /<zone>/home/<group_name> collection like iRODS does for groups
            let group_home = format!("/{}/home/{group_name}", state.zone_name);
            crate::best_effort::log_and_continue(
                create_coll_internal(&state, &claims, &group_home, true).await,
                "group home collection",
            );
            Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({}) }))
        }
        "sudo_group_remove" => {
            let group_name = s("group_name");
            sqlx::query("DELETE FROM principals WHERE name = $1 AND kind = 'group'")
                .bind(&group_name)
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({}) }))
        }
        "sudo_group_member_add" | "sudo_group_member_remove" => {
            let group_name = s("group_name");
            let user_name = s("user_name");
            let uname = user_name.split('#').next().unwrap_or(&user_name);
            let gid: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'")
                .bind(&group_name)
                .fetch_optional(&state.pool)
                .await?;
            let uid: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1")
                .bind(uname)
                .fetch_optional(&state.pool)
                .await?;
            if let (Some(gid), Some(uid)) = (gid, uid) {
                if req.op == "sudo_group_member_add" {
                    sqlx::query("INSERT INTO principal_memberships (group_id, member_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                        .bind(gid)
                        .bind(uid)
                        .execute(&state.pool)
                        .await?;
                } else {
                    sqlx::query("DELETE FROM principal_memberships WHERE group_id = $1 AND member_id = $2")
                        .bind(gid)
                        .bind(uid)
                        .execute(&state.pool)
                        .await?;
                }
            }
            Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({}) }))
        }
        "sudo_user_add" => {
            let user_name = s("user_name");
            let uname = user_name.split('#').next().unwrap_or(&user_name);
            let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
                .bind(&state.zone_name)
                .fetch_one(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            sqlx::query(
                "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
                 VALUES ($1, $2, $3, 'user', nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(zone_id)
            .bind(uname)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp { status: 0, data: serde_json::json!({}) }))
        }
        "sudo_user_remove" => {
            let user_name = s("user_name");
            let uname = user_name.split('#').next().unwrap_or(&user_name);
            let res = sqlx::query("DELETE FROM principals WHERE name = $1 AND kind <> 'group'")
                .bind(uname)
                .execute(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let status = if res.rows_affected() == 0 { err::CAT_INVALID_USER } else { 0 };
            Ok(Json(InternalMsiResp { status, data: serde_json::json!({}) }))
        }
        "vault_stat" | "vault_checksum" | "vault_dir_list" => {
            // Physical vault paths bypass the catalog and its ACLs.
            if !claims.is_admin {
                return Err(ApiError(StatusCode::FORBIDDEN, "vault access requires admin".into()));
            }
            let path = s("path");
            let rrow = sqlx::query(
                "SELECT mover_url FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
            )
            .fetch_one(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let murl: String = rrow.get(0);
            let ticket = CapabilityTicket {
                replica_id: Uuid::new_v4(),
                op: TicketOp::Vault,
                physical_path: path,
                max_bytes: 0,
                mover_url: murl.clone(),
                exp: Utc::now().timestamp() + 120,
            };
            let tok = sign_payload(&ticket, &state.ctrl_sk)
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let ep = match req.op.as_str() {
                "vault_stat" => "stat",
                "vault_checksum" => "checksum",
                _ => "dir_list",
            };
            let resp = state
                .http
                .get(format!("{}/v1/vault/{ep}", murl.trim_end_matches('/')))
                .header("x-rods-ticket", tok)
                .send()
                .await
                .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
            let data: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
            Ok(Json(InternalMsiResp { status: 0, data }))
        }
        "delay_exec" => {
            let delay_spec = s("delay_spec");
            let rule_body = s("rule_body");
            let mut delay_secs: i64 = 1;
            let mut frequency = String::new();
            if let Some(start) = delay_spec.find("<PLUSET>") {
                if let Some(end) = delay_spec[start + 8..].find("</PLUSET>") {
                    let raw = delay_spec[start + 8..start + 8 + end].trim();
                    if let Ok(Some(parsed)) = crate::delay::parse_frequency(raw) {
                        delay_secs = parsed.interval_secs;
                    }
                }
            }
            if let Some(start) = delay_spec.find("<EF>") {
                if let Some(end) = delay_spec[start + 4..].find("</EF>") {
                    frequency = delay_spec[start + 4..start + 4 + end].trim().to_string();
                }
            }
            let repeat_remaining = crate::delay::parse_frequency(&frequency)
                .ok()
                .flatten()
                .and_then(|f| f.repeat_remaining);
            let next_run_at = Utc::now() + chrono::Duration::seconds(delay_secs.max(0));
            let rule_name = rule_body
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("delayed_rule")
                .trim()
                .chars()
                .take(120)
                .collect::<String>();
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO rule_exec \
                 (rule_name, rule_body, user_name, exe_time, exe_frequency, priority, exe_status, next_run_at, repeat_remaining) \
                 VALUES ($1, $2, $3, $4, $5, '5', 'pending', $6, $7) \
                 RETURNING rule_exec_id",
            )
            .bind(&rule_name)
            .bind(&rule_body)
            .bind(&claims.username)
            .bind(next_run_at.timestamp().to_string())
            .bind(&frequency)
            .bind(next_run_at)
            .bind(repeat_remaining)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(InternalMsiResp {
                status: 0,
                data: serde_json::json!({ "rule_exec_id": id }),
            }))
        }
        other => {
            // A typo in the rule engine must not look like success.
            tracing::warn!(op = %other, "unknown internal msi op");
            Ok(Json(InternalMsiResp {
                status: err::SYS_NOT_SUPPORTED,
                data: serde_json::json!({ "error": format!("unknown op: {other:?}") }),
            }))
        }
    }
}

/// Largest object `read_object` returns in one piece (it travels as base64 JSON).
const READ_OBJECT_MAX: u64 = 64 * 1024 * 1024;

struct SrcReplica {
    loc: mover_io::ReplicaLoc,
    size: u64,
    checksum: String,
}

/// The best replica of the object at `path`.
async fn replica_for_path(state: &AppState, path: &str) -> Result<Option<SrcReplica>, ApiError> {
    let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(None);
    };
    let cp = if cp.is_empty() { "/" } else { cp };
    let row = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url, r.size_bytes, COALESCE(irods_checksum(r.checksum), '') \
         FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE c.path = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(cp)
    .bind(name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(row.map(|row| SrcReplica {
        loc: mover_io::ReplicaLoc {
            replica_id: row.get(0),
            physical_path: row.get(1),
            mover_url: row.get(2),
        },
        size: row.get::<i64, _>(3).max(0) as u64,
        checksum: row.get(4),
    }))
}

/// The replica a rule write to `path` goes to: the existing object's, or a new object on
/// the default resource (creating parent collections). Returns `created` for cleanup.
async fn dst_replica_for_write(
    state: &AppState,
    claims: &SessionClaims,
    path: &str,
) -> Result<Option<(Uuid, mover_io::ReplicaLoc, bool)>, ApiError> {
    let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') else {
        return Ok(None);
    };
    let coll_id = create_coll_internal(state, claims, cp, true).await?;
    let existing = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url \
         FROM data_objects d JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(row) = existing {
        acl::require_permission(&state.pool, claims, TargetKind::Object, row.get(0), PermissionLevel::ModifyObject).await?;
        let loc = mover_io::ReplicaLoc {
            replica_id: row.get(1),
            physical_path: row.get(2),
            mover_url: row.get(3),
        };
        return Ok(Some((row.get(0), loc, false)));
    }
    acl::require_permission(&state.pool, claims, TargetKind::Collection, coll_id, PermissionLevel::CreateObject).await?;
    let rrow = sqlx::query(
        "SELECT resource_id, mover_url FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let resc_id: Uuid = rrow.get(0);
    let murl: String = rrow.get(1);
    let oid = Uuid::new_v4();
    let rid = Uuid::new_v4();
    let ppath = format!(
        "{}/{}",
        cp.trim_start_matches(&format!("/{}/", state.zone_name)).trim_start_matches('/'),
        name
    );
    sqlx::query(
        "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
         VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
    )
    .bind(oid)
    .bind(coll_id)
    .bind(name)
    .bind(claims.principal_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    acl::inherit_parent_acls(&state.pool, coll_id, TargetKind::Object, oid).await.map_err(ApiError::from)?;
    // 'intermediate' until the mover has confirmed the bytes.
    sqlx::query(
        "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
         VALUES ($1, $2, $3, 0, $4, 0, $5)",
    )
    .bind(rid)
    .bind(oid)
    .bind(resc_id)
    .bind(&ppath)
    .bind(ReplicaStatus::Intermediate)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Some((oid, mover_io::ReplicaLoc { replica_id: rid, physical_path: ppath, mover_url: murl }, true)))
}

/// Record a finished rule write (size and checksum from the mover's receipt) and fire
/// `pep_resource_modified_post` as iRODS does.
async fn commit_rule_write(
    state: &AppState,
    claims: &SessionClaims,
    path: &str,
    oid: Uuid,
    loc: &mover_io::ReplicaLoc,
    written: &mover_io::Written,
) -> Result<(), ApiError> {
    sqlx::query("UPDATE replicas SET size_bytes = $1, checksum = $2, status = $4, modified_at = NOW() WHERE replica_id = $3")
        .bind(written.bytes as i64)
        .bind(written.irods_checksum())
        .bind(loc.replica_id)
        .bind(ReplicaStatus::Good)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
        .bind(oid)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // A write from a rule (msiDataObjWrite/Close, msiDataObjCopy) modifies the replica like
    // any other write: iRODS fires pep_resource_modified_post (Yoda ingests
    // yoda-metadata.json and schedules revisions there). As on iRODS, the post-PEP completes
    // before the write returns to the calling rule.
    let resc_name: String = sqlx::query_scalar(
        "SELECT res.name FROM replicas r JOIN resources res ON res.resource_id = r.resource_id WHERE r.replica_id = $1",
    )
    .bind(loc.replica_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let pep_ctx = crate::pep::PepContext {
        client_user: claims.username.clone(),
        client_zone: claims.zone_name.clone(),
        proxy_user: claims.username.clone(),
        proxy_zone: claims.zone_name.clone(),
        is_admin: claims.is_admin,
        session_token: rods_core::sign_payload(claims, &state.ctrl_sk).unwrap_or_default(),
        obj_path: path.trim_end_matches('/').to_string(),
        physical_path: loc.physical_path.clone(),
        resc_name,
        data_size: written.bytes as i64,
        ..Default::default()
    };
    state
        .pep
        .fire_post(crate::pep::PepId::ResourceModifiedPost, 1, move || pep_ctx)
        .await;
    Ok(())
}

async fn apply_acl_single(
    state: &AppState,
    tkind: &str,
    tid: Uuid,
    pid: Uuid,
    perm: PermissionLevel,
) -> Result<(), ApiError> {
    if perm == PermissionLevel::Null {
        sqlx::query("DELETE FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3")
            .bind(tkind)
            .bind(tid)
            .bind(pid)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    } else {
        sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET permission_level = EXCLUDED.permission_level",
        )
        .bind(tkind)
        .bind(tid)
        .bind(pid)
        .bind(perm.as_i16())
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(())
}

async fn create_coll_internal(
    state: &AppState,
    claims: &SessionClaims,
    path: &str,
    recursive: bool,
) -> Result<Uuid, ApiError> {
    let clean = path.trim_end_matches('/');
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = String::new();
    let mut parent_id: Option<Uuid> = None;
    for (idx, part) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(part);
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(&cur)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if let Some(cid) = existing {
            parent_id = Some(cid);
        } else {
            if idx < parts.len() - 1 && !recursive {
                return Err(ApiError(StatusCode::NOT_FOUND, format!("parent missing: {cur}")));
            }
            match parent_id {
                Some(pid) => {
                    acl::require_permission(&state.pool, claims, TargetKind::Collection, pid, PermissionLevel::CreateObject).await?
                }
                None if !claims.is_admin => {
                    return Err(ApiError(StatusCode::FORBIDDEN, format!("cannot create {cur}")));
                }
                None => {}
            }
            let new_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO collections (collection_id, parent_id, path, owner_id, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
            )
            .bind(new_id)
            .bind(parent_id)
            .bind(&cur)
            .bind(claims.principal_id)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if let Some(pid) = parent_id {
                acl::inherit_parent_acls(&state.pool, pid, TargetKind::Collection, new_id).await.map_err(ApiError::from)?;
            }
            parent_id = Some(new_id);
        }
    }
    parent_id.ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "empty collection path".into()))
}
