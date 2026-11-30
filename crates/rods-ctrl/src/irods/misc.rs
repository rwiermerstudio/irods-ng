//! Newer iRODS APIs used by stock iCommands: `TOUCH_APN` (itouch),
//! `DATA_OBJECT_MODIFY_INFO_APN` (isysmeta mod), `PROC_STAT_AN` (ips), `GENQUERY2_AN`
//! (iquery) and `ZONE_REPORT_AN` (izonereport).
use std::collections::HashMap;

use anyhow::Result;
use rods_core::PermissionLevel;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::irods_wire::IrodsStream;
use crate::{acl, catalog, AppState};

use super::fd_info::json_input;
use super::packed::{
    write_reply, BytesBufOut, Decode, GenQuery2Inp, GenQueryOut, ModDataObjMetaInp, StrOut,
};
use super::*;

const O_WRONLY_CREAT_TRUNC: i32 = 0o1 | 0o100 | 0o1000;

/// `(kind, id)` of the data object or collection at `path`.
async fn resolve(state: &AppState, path: &str) -> Result<Option<(&'static str, Uuid)>> {
    if let Some(id) =
        crate::catalog::collections::find_id_raw(&mut *state.pool.acquire().await?, path).await?
    {
        return Ok(Some(("collection", id)));
    }
    let Some((coll, name)) = path.rsplit_once('/') else {
        return Ok(None);
    };
    let coll = if coll.is_empty() { "/" } else { coll };
    Ok(
        crate::catalog::objects::find_id_raw(&mut *state.pool.acquire().await?, coll, name)
            .await?
            .map(|id| ("object", id)),
    )
}

async fn permitted(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    kind: &str,
    id: Uuid,
    need: PermissionLevel,
) -> Result<bool> {
    Ok(claims.is_admin
        || match kind.parse::<rods_core::TargetKind>() {
            Ok(kind) => {
                acl::effective_permission(&state.pool, claims, kind, id)
                    .await
                    .map_err(super::error::IrodsError::from)?
                    >= need
            }
            Err(_) => false,
        })
}

async fn set_mtime(
    state: &AppState,
    kind: &str,
    id: Uuid,
    secs: i64,
    replica: Option<i64>,
) -> Result<()> {
    let mut c = state.pool.acquire().await?;
    if kind == "collection" {
        catalog::collections::set_mtime(&mut c, id, secs)
            .await
            .map_err(IrodsError::from)?;
    } else {
        catalog::objects::set_mtime(&mut c, id, secs, replica)
            .await
            .map_err(IrodsError::from)?;
    }
    Ok(())
}

async fn mtime_of(state: &AppState, kind: &str, id: Uuid) -> Result<i64> {
    let mut c = state.pool.acquire().await?;
    let secs = if kind == "collection" {
        catalog::collections::mtime(&mut c, id).await
    } else {
        catalog::objects::mtime(&mut c, id).await
    };
    Ok(secs.map_err(IrodsError::from)?)
}

/// `TOUCH_APN` (20007): JSON `{logical_path, options: {no_create, replica_number,
/// leaf_resource_name, seconds_since_epoch, reference}}`.
pub(super) async fn handle_touch(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();
    let inp = json_input(conn, xml, raw)?;
    let path = inp["logical_path"]
        .as_str()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let opts = &inp["options"];
    if path.is_empty() {
        return Err(IrodsError::new(CAT_INVALID_ARGUMENT, "missing logical_path").into());
    }
    let secs = if let Some(r) = opts["reference"].as_str().filter(|s| !s.is_empty()) {
        match resolve(state, r).await? {
            Some((k, id)) => mtime_of(state, k, id).await?,
            None => {
                return Err(
                    IrodsError::new(USER_FILE_DOES_NOT_EXIST, "reference does not exist").into(),
                )
            }
        }
    } else {
        opts["seconds_since_epoch"]
            .as_i64()
            .unwrap_or_else(|| chrono::Utc::now().timestamp())
    };
    let target = match resolve(state, &path).await? {
        Some(t) => t,
        None => {
            if opts["no_create"].as_bool().unwrap_or(false) {
                return write_api_ok(stream, conn).await;
            }
            if opts["replica_number"].is_i64() {
                return Err(IrodsError::new(
                    USER_FILE_DOES_NOT_EXIST,
                    "replica numbers cannot create objects",
                )
                .into());
            }
            let mut kvp = HashMap::new();
            if let Some(r) = opts["leaf_resource_name"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                kvp.insert("destRescName".to_string(), r.to_string());
            }
            let fd = super::data_obj::open_data_obj(
                state,
                conn,
                true,
                &path,
                O_WRONLY_CREAT_TRUNC,
                &kvp,
            )
            .await?;
            let status = super::data_obj::close_data_obj(state, conn, fd).await?;
            if status < 0 {
                return Err(IrodsError::new(status, "create failed").into());
            }
            match resolve(state, &path).await? {
                Some(t) => t,
                None => {
                    return Err(IrodsError::new(SYS_INTERNAL_ERR, "created object vanished").into())
                }
            }
        }
    };
    if !permitted(
        state,
        &claims,
        target.0,
        target.1,
        PermissionLevel::ModifyMetadata,
    )
    .await?
    {
        return Err(IrodsError::new(CAT_NO_ACCESS_PERMISSION, "no permission").into());
    }
    set_mtime(
        state,
        target.0,
        target.1,
        secs,
        opts["replica_number"].as_i64(),
    )
    .await?;
    write_api_ok(stream, conn).await
}

/// `DATA_OBJECT_MODIFY_INFO_APN` (20001, `isysmeta mod`): data type, comment, expiry and
/// modify time.
pub(super) async fn handle_data_object_modify_info(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();
    let ModDataObjMetaInp { path, kvp } = ModDataObjMetaInp::decode(conn, xml, raw)?;
    let Some(("object", oid)) = resolve(state, &path).await? else {
        return Err(IrodsError::new(USER_FILE_DOES_NOT_EXIST, "no such data object").into());
    };
    if !permitted(
        state,
        &claims,
        "object",
        oid,
        PermissionLevel::ModifyMetadata,
    )
    .await?
    {
        return Err(IrodsError::new(CAT_NO_ACCESS_PERMISSION, "no permission").into());
    }
    for (k, v) in &kvp {
        match k.as_str() {
            "dataType" => {
                let mut c = state.pool.acquire().await?;
                catalog::objects::set_sys_attr(
                    &mut c,
                    oid,
                    catalog::objects::SysAttr::DataType,
                    v,
                    false,
                )
                .await
                .map_err(IrodsError::from)?;
            }
            "dataComments" => {
                let mut c = state.pool.acquire().await?;
                catalog::objects::set_sys_attr(
                    &mut c,
                    oid,
                    catalog::objects::SysAttr::Comment,
                    v,
                    false,
                )
                .await
                .map_err(IrodsError::from)?;
            }
            "dataExpiry" => {
                let mut c = state.pool.acquire().await?;
                catalog::objects::set_sys_attr(
                    &mut c,
                    oid,
                    catalog::objects::SysAttr::Expiry,
                    v,
                    false,
                )
                .await
                .map_err(IrodsError::from)?;
            }
            "dataModify" => {
                let Ok(secs) = v.trim().parse::<i64>() else {
                    return Err(IrodsError::new(CAT_INVALID_ARGUMENT, "invalid modify time").into());
                };
                set_mtime(state, "object", oid, secs, None).await?;
            }
            "irodsAdmin" | "replNum" | "allReplStatus" | "all" => {}
            other => {
                tracing::warn!(
                    keyword = other,
                    "DATA_OBJECT_MODIFY_INFO: unsupported keyword"
                );
                return Err(IrodsError::new(
                    CAT_INVALID_ARGUMENT,
                    format!("keyword {other} cannot be modified"),
                )
                .into());
            }
        }
    }
    write_api_ok(stream, conn).await
}

/// `PROC_STAT_AN` (690, `ips`): a GenQueryOut of agent processes. irods-ng has no agent
/// processes, so the list is empty.
pub(super) async fn handle_proc_stat(stream: &mut IrodsStream, conn: &ConnState) -> Result<()> {
    // PID, start time, client/proxy name and zone, remote addr, program, server addr.
    const COLS: [i32; 9] = [
        1000001, 1000002, 1000003, 1000004, 1000005, 1000006, 1000007, 1000008, 1000009,
    ];
    let out = GenQueryOut {
        cols: &COLS,
        rows: &[],
        continue_inx: 0,
        total_row_count: 0,
    };
    write_reply(stream, conn, 0, &out).await
}

/// A `STR_PI` reply (`str myStr;`).
async fn write_str_reply(stream: &mut IrodsStream, conn: &ConnState, s: &str) -> Result<()> {
    write_reply(stream, conn, 0, &StrOut(s)).await
}

fn cell_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `GENQUERY2_AN` (10221, `iquery`): `Genquery2Input_PI` = `str *query_string; str *zone;
/// int sql_only; int column_mappings;`. The reply is a JSON array of rows of strings, or
/// the SQL with `sql_only`.
pub(super) async fn handle_genquery2(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    let claims = require_auth(conn)?.clone();
    let GenQuery2Inp {
        query,
        sql_only,
        column_mappings: mappings,
    } = GenQuery2Inp::decode(conn, xml, raw)?;
    if mappings {
        return write_str_reply(stream, conn, "{}").await;
    }
    match crate::query::run_genquery2(state, &claims, &query, None, sql_only).await {
        Ok((sql, rows)) => {
            if sql_only {
                return write_str_reply(stream, conn, &sql).await;
            }
            let rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| r.iter().map(cell_to_string).collect())
                .collect();
            write_str_reply(stream, conn, &json!(rows).to_string()).await
        }
        Err(e) => {
            let code = if e.0 == axum::http::StatusCode::BAD_REQUEST {
                CAT_INVALID_ARGUMENT
            } else {
                SYS_INTERNAL_ERR
            };
            Err(IrodsError::new(code, e.1).into())
        }
    }
}

/// `ZONE_REPORT_AN` (10205, `izonereport`): a JSON description of this zone's servers and
/// resources, in the iRODS zone report layout.
pub(super) async fn handle_zone_report(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
) -> Result<()> {
    require_auth(conn)?;
    let rescs = catalog::resources::list(&mut *state.pool.acquire().await?)
        .await
        .map_err(IrodsError::from)?;
    let resources: Vec<Value> = rescs
        .into_iter()
        .map(|r| json!({"name": r.name, "type": r.kind, "host": r.mover_url, "vault_path": r.vault_path}))
        .collect();
    let report = json!({
        "schema_version": "v3",
        "zones": [{
            "servers": [{
                "server_config": {"zone_name": state.zone_name, "catalog_service_role": "provider"},
                "host_system_information": {"irods_implementation": "irods-ng"},
                "resources": resources,
            }],
            "coordinating_resources": [],
        }],
    });
    // BytesBuf_PI: `int buflen; char *buf(buflen);`.
    let s = report.to_string();
    write_reply(stream, conn, 0, &BytesBufOut(&s)).await
}
