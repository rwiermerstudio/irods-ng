//! Statements compiled at run time by the query languages (GenQuery1 for the wire and rules,
//! GenQuery2 for `/v1/query`). The compilers build the SQL text; it runs here.

use sqlx::postgres::PgRow;
use sqlx::{Acquire, PgConnection, Row};

use crate::error::OpError;

/// A GenQuery1 statement with text parameters: each row's first `ncols` cells as text
/// (empty for NULL or a cell that is not text).
pub(crate) async fn text_rows(
    c: &mut PgConnection,
    sql: &str,
    params: &[String],
    ncols: usize,
) -> Result<Vec<Vec<String>>, OpError> {
    let mut q = sqlx::query(sql);
    for p in params {
        q = q.bind(p);
    }
    let rows = q.fetch_all(c).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (0..ncols)
                .map(|i| r.try_get::<String, _>(i).unwrap_or_default())
                .collect()
        })
        .collect())
}

/// A `SELECT COUNT(*)::bigint ...` with text parameters.
pub(crate) async fn count(
    c: &mut PgConnection,
    sql: &str,
    params: &[String],
) -> Result<i64, OpError> {
    let mut q = sqlx::query_scalar::<_, i64>(sql);
    for p in params {
        q = q.bind(p);
    }
    Ok(q.fetch_one(c).await?)
}

/// A GenQuery2 statement, in a read-only transaction under `statement_timeout`. The raw
/// rows come back for the caller to decode; a timeout is the database error `57014`.
pub(crate) async fn read_only_rows(
    c: &mut PgConnection,
    sql: &str,
    params: &[rods_genquery2::SqlParam],
    timeout_ms: u64,
) -> Result<Vec<PgRow>, sqlx::Error> {
    use rods_genquery2::SqlParam;
    let mut tx = c.begin().await?;
    sqlx::query("SET LOCAL TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query(&format!("SET LOCAL statement_timeout = '{timeout_ms}ms'"))
        .execute(&mut *tx)
        .await?;
    let mut q = sqlx::query(sql);
    for p in params {
        q = match p {
            SqlParam::Text(s) => q.bind(s),
            SqlParam::Int64(v) => q.bind(*v),
            SqlParam::Float64(f) => q.bind(*f),
            SqlParam::Bool(b) => q.bind(*b),
            SqlParam::Uuid(u) => q.bind(*u),
        };
    }
    let rows = q.fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}
