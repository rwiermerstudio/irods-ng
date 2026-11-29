//! Newer iRODS APIs used by stock iCommands: `TOUCH_APN` (itouch),
//! `DATA_OBJECT_MODIFY_INFO_APN` (isysmeta mod), `PROC_STAT_AN` (ips), `GENQUERY2_AN`
//! (iquery) and `ZONE_REPORT_AN` (izonereport).
use std::collections::HashMap;

use anyhow::Result;
use rods_core::PermissionLevel;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_escape, xml_kvp, xml_tag, IrodsStream};
use crate::{acl, AppState};

use super::fd_info::json_input;
use super::*;

const O_WRONLY_CREAT_TRUNC: i32 = 0o1 | 0o100 | 0o1000;

/// `(kind, id)` of the data object or collection at `path`.
async fn resolve(state: &AppState, path: &str) -> Result<Option<(&'static str, Uuid)>> {
    if let Some(id) = sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
        .bind(path)
        .fetch_optional(&state.pool)
        .await?
    {
        return Ok(Some(("collection", id)));
    }
    let Some((coll, name)) = path.rsplit_once('/') else { return Ok(None) };
    let coll = if coll.is_empty() { "/" } else { coll };
    Ok(sqlx::query_scalar::<_, Uuid>(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll)
    .bind(name)
    .fetch_optional(&state.pool)
    .await?
    .map(|id| ("object", id)))
}

async fn permitted(state: &AppState, claims: &rods_core::SessionClaims, kind: &str, id: Uuid, need: PermissionLevel) -> bool {
    claims.is_admin
        || acl::effective_permission(&state.pool, claims, kind, id).await.unwrap_or(PermissionLevel::Null) >= need
}

async fn set_mtime(state: &AppState, kind: &str, id: Uuid, secs: i64, replica: Option<i64>) -> Result<()> {
    if kind == "collection" {
        sqlx::query("UPDATE collections SET modified_at = to_timestamp($1) WHERE collection_id = $2")
            .bind(secs as f64)
            .bind(id)
            .execute(&state.pool)
            .await?;
        return Ok(());
    }
    sqlx::query("UPDATE data_objects SET modified_at = to_timestamp($1) WHERE object_id = $2")
        .bind(secs as f64)
        .bind(id)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "UPDATE replicas SET modified_at = to_timestamp($1) WHERE object_id = $2 AND ($3::int IS NULL OR replica_num = $3)",
    )
    .bind(secs as f64)
    .bind(id)
    .bind(replica.map(|r| r as i32))
    .execute(&state.pool)
    .await?;
    Ok(())
}

async fn mtime_of(state: &AppState, kind: &str, id: Uuid) -> Result<i64> {
    let q = if kind == "collection" {
        "SELECT EXTRACT(EPOCH FROM modified_at)::bigint FROM collections WHERE collection_id = $1"
    } else {
        "SELECT EXTRACT(EPOCH FROM modified_at)::bigint FROM data_objects WHERE object_id = $1"
    };
    Ok(sqlx::query_scalar(q).bind(id).fetch_one(&state.pool).await?)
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
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let inp = json_input(conn, xml, raw);
    let path = inp["logical_path"].as_str().unwrap_or("").trim_end_matches('/').to_string();
    let opts = &inp["options"];
    if path.is_empty() {
        return write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "missing logical_path").await;
    }
    let secs = if let Some(r) = opts["reference"].as_str().filter(|s| !s.is_empty()) {
        match resolve(state, r).await? {
            Some((k, id)) => mtime_of(state, k, id).await?,
            None => return write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "reference does not exist").await,
        }
    } else {
        opts["seconds_since_epoch"].as_i64().unwrap_or_else(|| chrono::Utc::now().timestamp())
    };
    let target = match resolve(state, &path).await? {
        Some(t) => t,
        None => {
            if opts["no_create"].as_bool().unwrap_or(false) {
                return write_api_ok(stream, conn).await;
            }
            if opts["replica_number"].is_i64() {
                return write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "replica numbers cannot create objects").await;
            }
            let mut kvp = HashMap::new();
            if let Some(r) = opts["leaf_resource_name"].as_str().filter(|s| !s.is_empty()) {
                kvp.insert("destRescName".to_string(), r.to_string());
            }
            let fd = match super::data_obj::open_data_obj(state, conn, true, &path, O_WRONLY_CREAT_TRUNC, &kvp).await? {
                Ok(fd) => fd,
                Err((code, msg)) => return write_api_err(stream, conn, code, &msg).await,
            };
            let status = super::data_obj::close_data_obj(state, conn, fd).await?;
            if status < 0 {
                return write_api_err(stream, conn, status, "create failed").await;
            }
            match resolve(state, &path).await? {
                Some(t) => t,
                None => return write_api_err(stream, conn, SYS_INTERNAL_ERR, "created object vanished").await,
            }
        }
    };
    if !permitted(state, &claims, target.0, target.1, PermissionLevel::ModifyMetadata).await {
        return write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no permission").await;
    }
    set_mtime(state, target.0, target.1, secs, opts["replica_number"].as_i64()).await?;
    write_api_ok(stream, conn).await
}

/// `ModDataObjMeta_PI` = `struct *DataObjInfo_PI; struct *KeyValPair_PI;` (native
/// protocol): the object path (the first DataObjInfo field) and the keywords to apply.
/// The keywords are the trailing KeyValPair; the DataObjInfo tail before it differs
/// between iRODS versions, so it is found as the key/value list that ends the message.
fn parse_mod_data_obj_meta_native(raw: &[u8]) -> (String, HashMap<String, String>) {
    let path = NativeReader::new(raw).get_cstr().unwrap_or_default();
    let start = path.len() + 1;
    // The rightmost match: string bytes never read as a small count, earlier zero runs can.
    for p in (start..raw.len().saturating_sub(3)).rev() {
        let n = i32::from_be_bytes([raw[p], raw[p + 1], raw[p + 2], raw[p + 3]]);
        if !(1..=64).contains(&n) {
            continue;
        }
        let mut r = NativeReader::new(&raw[p + 4..]);
        let strs: Vec<String> = (0..2 * n as usize).map_while(|_| r.get_cstr()).collect();
        if strs.len() == 2 * n as usize && p + 4 + consumed(&raw[p + 4..], 2 * n as usize) == raw.len() {
            let (keys, vals) = strs.split_at(n as usize);
            return (path, keys.iter().cloned().zip(vals.iter().cloned()).collect());
        }
    }
    (path, HashMap::new())
}

/// Bytes taken by `count` NUL-terminated strings at the start of `b` (or more than `b.len()`).
fn consumed(b: &[u8], count: usize) -> usize {
    let mut pos = 0;
    for _ in 0..count {
        match b[pos.min(b.len())..].iter().position(|&c| c == 0) {
            Some(i) => pos += i + 1,
            None => return usize::MAX / 2,
        }
    }
    pos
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
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let (path, kvp) = if conn.native_prot {
        parse_mod_data_obj_meta_native(raw)
    } else {
        let tail = xml.rfind("<KeyValPair_PI>").map(|i| &xml[i..]).unwrap_or("");
        (xml_tag(xml, "objPath").unwrap_or_default(), xml_kvp(tail))
    };
    let Some(("object", oid)) = resolve(state, &path).await? else {
        return write_api_err(stream, conn, OBJ_PATH_DOES_NOT_EXIST, "no such data object").await;
    };
    if !permitted(state, &claims, "object", oid, PermissionLevel::ModifyMetadata).await {
        return write_api_err(stream, conn, CAT_NO_ACCESS_PERMISSION, "no permission").await;
    }
    for (k, v) in &kvp {
        match k.as_str() {
            "dataType" => {
                sqlx::query("UPDATE data_objects SET data_type_name = $1 WHERE object_id = $2")
                    .bind(v)
                    .bind(oid)
                    .execute(&state.pool)
                    .await?;
            }
            "dataComments" => {
                sqlx::query("UPDATE data_objects SET comment = $1 WHERE object_id = $2")
                    .bind(v)
                    .bind(oid)
                    .execute(&state.pool)
                    .await?;
            }
            "dataExpiry" => {
                sqlx::query("UPDATE replicas SET expiry_ts = $1 WHERE object_id = $2")
                    .bind(v)
                    .bind(oid)
                    .execute(&state.pool)
                    .await?;
            }
            "dataModify" => {
                let Ok(secs) = v.trim().parse::<i64>() else {
                    return write_api_err(stream, conn, CAT_INVALID_ARGUMENT, "invalid modify time").await;
                };
                set_mtime(state, "object", oid, secs, None).await?;
            }
            "irodsAdmin" | "replNum" | "allReplStatus" | "all" => {}
            other => {
                tracing::warn!(keyword = other, "DATA_OBJECT_MODIFY_INFO: unsupported keyword");
                return write_api_err(stream, conn, CAT_INVALID_ARGUMENT, &format!("keyword {other} cannot be modified")).await;
            }
        }
    }
    write_api_ok(stream, conn).await
}

/// `PROC_STAT_AN` (690, `ips`): a GenQueryOut of agent processes. irods-ng has no agent
/// processes, so the list is empty.
pub(super) async fn handle_proc_stat(stream: &mut IrodsStream, conn: &ConnState) -> Result<()> {
    // PID, start time, client/proxy name and zone, remote addr, program, server addr.
    const COLS: [i32; 9] = [1000001, 1000002, 1000003, 1000004, 1000005, 1000006, 1000007, 1000008, 1000009];
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(0); // rowCnt
        b.put_i32(COLS.len() as i32);
        b.put_i32(0); // continueInx
        b.put_i32(0); // totalRowCount
        for c in COLS {
            b.put_i32(c);
            b.put_i32(1);
        }
        for _ in COLS.len()..50 {
            b.put_i32(0);
            b.put_i32(0);
            b.put_null_ptr();
        }
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let mut out = format!(
            "<GenQueryOut_PI>\n<rowCnt>0</rowCnt>\n<attriCnt>{}</attriCnt>\n<continueInx>0</continueInx>\n<totalRowCount>0</totalRowCount>\n",
            COLS.len()
        );
        for c in COLS {
            out.push_str(&format!("<SqlResult_PI>\n<attriInx>{c}</attriInx>\n<reslen>1</reslen>\n</SqlResult_PI>\n"));
        }
        out.push_str("</GenQueryOut_PI>\n");
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await
    }
}

/// A `STR_PI` reply (`str myStr;`).
async fn write_str_reply(stream: &mut IrodsStream, conn: &ConnState, s: &str) -> Result<()> {
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_cstr(s);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let out = format!("<STR_PI>\n<myStr>{}</myStr>\n</STR_PI>\n", xml_escape(s));
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await
    }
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
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => return write_api_err(stream, conn, code, msg).await,
    };
    let (query, sql_only, mappings) = if conn.native_prot {
        let mut r = NativeReader::new(raw);
        let q = r.get_str_ptr();
        let _zone = r.get_str_ptr();
        (q, r.get_i32().unwrap_or(0) != 0, r.get_i32().unwrap_or(0) != 0)
    } else {
        (
            xml_tag(xml, "query_string").unwrap_or_default(),
            xml_tag(xml, "sql_only").is_some_and(|v| v.trim() != "0"),
            xml_tag(xml, "column_mappings").is_some_and(|v| v.trim() != "0"),
        )
    };
    if mappings {
        return write_str_reply(stream, conn, "{}").await;
    }
    match crate::query::run_genquery2(state, &claims, &query, None, sql_only).await {
        Ok((sql, rows)) => {
            if sql_only {
                return write_str_reply(stream, conn, &sql).await;
            }
            let rows: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(cell_to_string).collect()).collect();
            write_str_reply(stream, conn, &json!(rows).to_string()).await
        }
        Err(e) => {
            let code = if e.0 == axum::http::StatusCode::BAD_REQUEST { CAT_INVALID_ARGUMENT } else { SYS_INTERNAL_ERR };
            write_api_err(stream, conn, code, &e.1).await
        }
    }
}

/// `ZONE_REPORT_AN` (10205, `izonereport`): a JSON description of this zone's servers and
/// resources, in the iRODS zone report layout.
pub(super) async fn handle_zone_report(stream: &mut IrodsStream, state: &AppState, conn: &ConnState) -> Result<()> {
    if let Err((code, msg)) = require_auth(conn) {
        return write_api_err(stream, conn, code, msg).await;
    }
    let rescs: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT name, kind, COALESCE(mover_url, ''), COALESCE(vault_path, '') FROM resources ORDER BY name",
    )
    .fetch_all(&state.pool)
    .await?;
    let resources: Vec<Value> = rescs
        .into_iter()
        .map(|(name, kind, url, vault)| json!({"name": name, "type": kind, "host": url, "vault_path": vault}))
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
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_bin_bytes_buf(s.as_bytes());
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let out = format!("<BytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{}</buf>\n</BytesBuf_PI>\n", s.len(), xml_escape(&s));
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_mod_data_obj_meta_native() {
        const N: &[u8] = b"%@#ANULLSTR$%\0";
        let mut raw = b"/z/home/u/s.txt\0".to_vec();
        raw.extend([0u8; 66]);
        raw.extend(N);
        raw.extend([0u8; 12]);
        raw.extend(N);
        raw.extend(N);
        raw.push(0);
        raw.extend(N);
        raw.extend([0u8; 8]);
        raw.extend(1i32.to_be_bytes());
        raw.extend(b"dataType\0text\0");
        let (path, kvp) = super::parse_mod_data_obj_meta_native(&raw);
        assert_eq!(path, "/z/home/u/s.txt");
        assert_eq!(kvp.get("dataType").map(String::as_str), Some("text"));
        // As sent by iCommands 5.1 `isysmeta mod <obj> datatype text`.
        let real = hex::decode("2f74656d705a6f6e652f686f6d652f726f64732f732e74787400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000254023414e554c4c535452242500000000000000000000000000254023414e554c4c535452242500254023414e554c4c53545224250000254023414e554c4c535452242500000000000000000000000000016461746154797065007465787400").unwrap();
        let (path, kvp) = super::parse_mod_data_obj_meta_native(&real);
        assert_eq!(path, "/tempZone/home/rods/s.txt");
        assert_eq!(kvp.get("dataType").map(String::as_str), Some("text"));
    }
}
