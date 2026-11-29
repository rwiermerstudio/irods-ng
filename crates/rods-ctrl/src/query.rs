use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, NaiveDateTime, Utc};
use rods_core::{QueryRequest, QueryResponse};
use rods_genquery2::{CompileContext, SqlParam};
use serde_json::{Number, Value};
use sqlx::postgres::{PgRow, PgValueFormat};
use sqlx::{Column, Row, TypeInfo, ValueRef};
use uuid::Uuid;

use crate::{authenticate, ApiError, AppState};

fn sql_param_to_json(p: &SqlParam) -> Value {
    match p {
        SqlParam::Text(s) => Value::String(s.clone()),
        SqlParam::Int64(v) => Value::Number((*v).into()),
        SqlParam::Float64(f) => Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        SqlParam::Bool(b) => Value::Bool(*b),
        SqlParam::Uuid(u) => Value::String(u.to_string()),
    }
}

/// Decode a PostgreSQL binary `NUMERIC` wire-format payload into a `serde_json::Value`.
///
/// PostgreSQL binary `NUMERIC` format (big-endian):
/// - `ndigits: u16` (number of base-10000 digits)
/// - `weight: i16` (weight of first digit: `10000^weight`)
/// - `sign: u16` (`0x0000` = positive, `0x4000` = negative, `0xC000` = NaN, `0xD000`/`0xF000` = +/-Inf)
/// - `dscale: u16` (number of decimal digits after the decimal point)
/// - `digits: [u16; ndigits]` (each `0..10000`)
pub(crate) fn decode_pg_numeric_binary(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() < 8 {
        return Err(format!("truncated pg numeric header: {} bytes", bytes.len()));
    }
    let ndigits = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let weight = i16::from_be_bytes([bytes[2], bytes[3]]) as i32;
    let sign = u16::from_be_bytes([bytes[4], bytes[5]]);
    let dscale = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;

    match sign {
        0xC000 => return Ok(Value::String("NaN".into())),
        0xD000 => return Ok(Value::String("Infinity".into())),
        0xF000 => return Ok(Value::String("-Infinity".into())),
        0x0000 | 0x4000 => {}
        other => return Err(format!("unknown pg numeric sign: 0x{other:04x}")),
    }

    let expected_len = 8 + ndigits * 2;
    if bytes.len() < expected_len {
        return Err(format!(
            "truncated pg numeric digits: expected {expected_len}, got {}",
            bytes.len()
        ));
    }

    let mut digits = Vec::with_capacity(ndigits);
    for i in 0..ndigits {
        let off = 8 + i * 2;
        let d = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        if d >= 10_000 {
            return Err(format!("invalid base-10000 digit: {d}"));
        }
        digits.push(d);
    }

    let negative = sign == 0x4000;

    // Build exact decimal string representation
    let mut s = String::new();
    if negative && ndigits > 0 {
        s.push('-');
    }

    // Integer part: groups at positions weight, weight-1, ..., 0
    if ndigits == 0 || weight < 0 {
        s.push('0');
    } else {
        for pos in 0..=(weight as usize) {
            let group = digits.get(pos).copied().unwrap_or(0);
            if pos == 0 {
                s.push_str(&group.to_string());
            } else {
                s.push_str(&format!("{group:04}"));
            }
        }
    }

    // Fractional part: groups at positions -1, -2, ...
    if dscale > 0 {
        let mut frac = String::new();
        let frac_groups = dscale.div_ceil(4);
        for g in 0..frac_groups {
            // Position of this fractional group relative to weight:
            // group index -1 is at digit_idx = weight + 1
            let digit_idx = weight + 1 + g as i32;
            let group = if digit_idx >= 0 && (digit_idx as usize) < ndigits {
                digits[digit_idx as usize]
            } else {
                0
            };
            frac.push_str(&format!("{group:04}"));
        }
        frac.truncate(dscale);
        s.push('.');
        s.push_str(&frac);
    }

    numeric_str_to_json(&s, dscale == 0)
}

fn numeric_str_to_json(s: &str, is_integer: bool) -> Result<Value, String> {
    if is_integer {
        if let Ok(v) = s.parse::<i64>() {
            return Ok(Value::Number(v.into()));
        }
        if let Ok(v) = s.parse::<u64>() {
            return Ok(Value::Number(v.into()));
        }
    } else if let Ok(f) = s.parse::<f64>() {
        if let Some(num) = Number::from_f64(f) {
            return Ok(Value::Number(num));
        }
    }
    Ok(Value::String(s.to_string()))
}

fn decode_pg_cell(row: &PgRow, idx: usize) -> Result<Value, ApiError> {
    let raw = row.try_get_raw(idx)?;
    if raw.is_null() {
        return Ok(Value::Null);
    }

    let type_name = row.column(idx).type_info().name();
    match type_name {
        "BOOL" => Ok(Value::Bool(row.try_get::<bool, _>(idx)?)),
        "INT2" => Ok(Value::Number(row.try_get::<i16, _>(idx)?.into())),
        "INT4" => Ok(Value::Number(row.try_get::<i32, _>(idx)?.into())),
        "INT8" => Ok(Value::Number(row.try_get::<i64, _>(idx)?.into())),
        "FLOAT4" => {
            let f: f32 = row.try_get(idx)?;
            Ok(Number::from_f64(f as f64)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        "FLOAT8" => {
            let f: f64 = row.try_get(idx)?;
            Ok(Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        "NUMERIC" => match raw.format() {
            PgValueFormat::Binary => {
                let bytes = raw.as_bytes().map_err(|e| {
                    ApiError(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("failed to read binary NUMERIC: {e}"),
                    )
                })?;
                decode_pg_numeric_binary(bytes)
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))
            }
            PgValueFormat::Text => {
                let txt = raw.as_str().map_err(|e| {
                    ApiError(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("failed to read text NUMERIC: {e}"),
                    )
                })?;
                numeric_str_to_json(txt, !txt.contains('.'))
                    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))
            }
        },
        "UUID" => Ok(Value::String(row.try_get::<Uuid, _>(idx)?.to_string())),
        "TIMESTAMPTZ" => Ok(Value::String(
            row.try_get::<DateTime<Utc>, _>(idx)?.to_rfc3339(),
        )),
        "TIMESTAMP" => Ok(Value::String(
            row.try_get::<NaiveDateTime, _>(idx)?.to_string(),
        )),
        "JSON" | "JSONB" => Ok(row.try_get::<Value, _>(idx)?),
        _ => Ok(Value::String(row.try_get::<String, _>(idx)?)),
    }
}

/// `POST /v1/query` — compile and optionally execute a GenQuery2 statement.
pub(crate) async fn execute_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<QueryRequest>,
) -> Result<Json<QueryResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let compiled = compile_genquery2(&state, &claims, &req.query, req.limit)?;

    if req.sql_only {
        let params_json = compiled.params.iter().map(sql_param_to_json).collect();
        return Ok(Json(QueryResponse {
            columns: compiled.columns,
            rows: Vec::new(),
            sql: Some(compiled.sql),
            params: Some(params_json),
        }));
    }

    let rows = execute_compiled(&state, &compiled).await?;
    Ok(Json(QueryResponse {
        columns: compiled.columns,
        rows,
        sql: None,
        params: None,
    }))
}

fn compile_genquery2(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    query: &str,
    limit: Option<i64>,
) -> Result<rods_genquery2::CompiledQuery, ApiError> {
    let ctx = CompileContext {
        principal_id: claims.principal_id,
        is_admin: claims.is_admin,
        default_limit: state.query_default_limit,
        max_limit: state.query_max_limit,
        override_limit: limit,
    };
    rods_genquery2::compile(query, &ctx).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))
}

/// GenQuery2 for the wire protocol (`GENQUERY2_AN`): the SQL and, unless `sql_only`, the rows.
pub(crate) async fn run_genquery2(
    state: &AppState,
    claims: &rods_core::SessionClaims,
    query: &str,
    limit: Option<i64>,
    sql_only: bool,
) -> Result<(String, Vec<Vec<Value>>), ApiError> {
    let compiled = compile_genquery2(state, claims, query, limit)?;
    if sql_only {
        return Ok((compiled.sql, Vec::new()));
    }
    let rows = execute_compiled(state, &compiled).await?;
    Ok((compiled.sql, rows))
}

async fn execute_compiled(
    state: &AppState,
    compiled: &rods_genquery2::CompiledQuery,
) -> Result<Vec<Vec<Value>>, ApiError> {
    let mut tx = state.pool.begin().await?;
    sqlx::query("SET LOCAL TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query(&format!(
        "SET LOCAL statement_timeout = '{}ms'",
        state.query_timeout_ms
    ))
    .execute(&mut *tx)
    .await?;

    let mut q = sqlx::query(&compiled.sql);
    for p in &compiled.params {
        q = match p {
            SqlParam::Text(s) => q.bind(s),
            SqlParam::Int64(v) => q.bind(*v),
            SqlParam::Float64(f) => q.bind(*f),
            SqlParam::Bool(b) => q.bind(*b),
            SqlParam::Uuid(u) => q.bind(*u),
        };
    }

    let pg_rows = match q.fetch_all(&mut *tx).await {
        Ok(rows) => rows,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("57014") => {
            return Err(ApiError(
                StatusCode::REQUEST_TIMEOUT,
                format!("query exceeded statement_timeout ({}ms)", state.query_timeout_ms),
            ));
        }
        Err(e) => return Err(e.into()),
    };

    let mut rows = Vec::with_capacity(pg_rows.len());
    for pg_row in &pg_rows {
        let col_count = pg_row.len();
        let mut cells = Vec::with_capacity(col_count);
        for i in 0..col_count {
            cells.push(decode_pg_cell(pg_row, i)?);
        }
        rows.push(cells);
    }

    tx.commit().await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_pg_numeric(weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + digits.len() * 2);
        out.extend_from_slice(&(digits.len() as u16).to_be_bytes());
        out.extend_from_slice(&weight.to_be_bytes());
        out.extend_from_slice(&sign.to_be_bytes());
        out.extend_from_slice(&dscale.to_be_bytes());
        for &d in digits {
            out.extend_from_slice(&d.to_be_bytes());
        }
        out
    }

    #[test]
    fn decode_pg_numeric_zero_and_integers() {
        // 0
        let zero = encode_pg_numeric(0, 0x0000, 0, &[]);
        assert_eq!(decode_pg_numeric_binary(&zero).unwrap(), Value::from(0));

        // 42
        let forty_two = encode_pg_numeric(0, 0x0000, 0, &[42]);
        assert_eq!(
            decode_pg_numeric_binary(&forty_two).unwrap(),
            Value::from(42)
        );

        // -123456789 (1 * 10000^2 + 2345 * 10000^1 + 6789 * 10000^0)
        let neg = encode_pg_numeric(2, 0x4000, 0, &[1, 2345, 6789]);
        assert_eq!(
            decode_pg_numeric_binary(&neg).unwrap(),
            Value::from(-123_456_789i64)
        );

        // Trailing zero groups: 500000000 = 5 * 10000^2, ndigits = 1
        let trailing = encode_pg_numeric(2, 0x0000, 0, &[5]);
        assert_eq!(
            decode_pg_numeric_binary(&trailing).unwrap(),
            Value::from(500_000_000i64)
        );

        // Large SUM(bigint) exceeding i32::MAX: 10_000_000_000 = 100 * 10000^2
        let big = encode_pg_numeric(2, 0x0000, 0, &[100]);
        assert_eq!(
            decode_pg_numeric_binary(&big).unwrap(),
            Value::from(10_000_000_000i64)
        );
    }

    #[test]
    fn decode_pg_numeric_fractions_and_specials() {
        // 12.345 -> weight=0, digits=[12, 3450], dscale=3
        let frac = encode_pg_numeric(0, 0x0000, 3, &[12, 3450]);
        assert_eq!(decode_pg_numeric_binary(&frac).unwrap(), Value::from(12.345));

        // -0.0005 -> weight=-1, digits=[5], dscale=4
        let tiny_neg = encode_pg_numeric(-1, 0x4000, 4, &[5]);
        assert_eq!(
            decode_pg_numeric_binary(&tiny_neg).unwrap(),
            Value::from(-0.0005)
        );

        // 0.000025 -> weight=-2, digits=[2500], dscale=6
        let smaller = encode_pg_numeric(-2, 0x0000, 6, &[2500]);
        assert_eq!(
            decode_pg_numeric_binary(&smaller).unwrap(),
            Value::from(0.000025)
        );

        // NaN
        let nan = encode_pg_numeric(0, 0xC000, 0, &[]);
        assert_eq!(
            decode_pg_numeric_binary(&nan).unwrap(),
            Value::String("NaN".into())
        );

        // Truncated input returns Err
        assert!(decode_pg_numeric_binary(&[0, 1]).is_err());
    }
}
