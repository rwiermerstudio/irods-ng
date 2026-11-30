//! AVU rows (`avus`). `kind` is the `target_kind` column: `collection`, `object`,
//! `principal` or `resource`.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpError;

/// Add an AVU; an identical one already there is left alone.
pub(crate) async fn add(
    c: &mut PgConnection,
    kind: &str,
    id: Uuid,
    attr: &str,
    value: &str,
    unit: &str,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(kind)
    .bind(id)
    .bind(attr)
    .bind(value)
    .bind(unit)
    .execute(c)
    .await?;
    Ok(())
}

/// Remove every AVU with attribute `attr`.
pub(crate) async fn remove_attr(
    c: &mut PgConnection,
    kind: &str,
    id: Uuid,
    attr: &str,
) -> Result<(), OpError> {
    sqlx::query("DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3")
        .bind(kind)
        .bind(id)
        .bind(attr)
        .execute(c)
        .await?;
    Ok(())
}

/// Remove the AVUs matching `attr` and, where given, `value` and `unit`. With `like`, all
/// three are SQL `LIKE` patterns (`imeta rmw`).
pub(crate) async fn remove(
    c: &mut PgConnection,
    kind: &str,
    id: Uuid,
    attr: &str,
    value: Option<&str>,
    unit: Option<&str>,
    like: bool,
) -> Result<(), OpError> {
    let sql = if like {
        "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute LIKE $3 \
         AND ($4::text IS NULL OR value LIKE $4) AND ($5::text IS NULL OR unit LIKE $5)"
    } else {
        "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 \
         AND ($4::text IS NULL OR value = $4) AND ($5::text IS NULL OR unit = $5)"
    };
    sqlx::query(sql)
        .bind(kind)
        .bind(id)
        .bind(attr)
        .bind(value)
        .bind(unit)
        .execute(c)
        .await?;
    Ok(())
}

/// Change the AVU `(attr, value, unit)` in place. Returns how many matched.
pub(crate) async fn modify(
    c: &mut PgConnection,
    kind: &str,
    id: Uuid,
    old: (&str, &str, &str),
    new: (&str, &str, &str),
) -> Result<u64, OpError> {
    Ok(sqlx::query(
        "UPDATE avus SET attribute = $6, value = $7, unit = $8, modified_at = NOW() \
         WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND value = $4 AND unit = $5",
    )
    .bind(kind)
    .bind(id)
    .bind(old.0)
    .bind(old.1)
    .bind(old.2)
    .bind(new.0)
    .bind(new.1)
    .bind(new.2)
    .execute(c)
    .await?
    .rows_affected())
}

/// The distinct non-empty values of `attr`, over every target.
pub(crate) async fn distinct_values(
    c: &mut PgConnection,
    attr: &str,
) -> Result<Vec<String>, OpError> {
    Ok(
        sqlx::query_scalar("SELECT DISTINCT value FROM avus WHERE attribute = $1 AND value <> ''")
            .bind(attr)
            .fetch_all(c)
            .await?,
    )
}

/// (attribute, value, unit) on a target, by attribute and value.
pub(crate) async fn list(
    c: &mut PgConnection,
    kind: &str,
    id: Uuid,
) -> Result<Vec<(String, String, String)>, OpError> {
    Ok(sqlx::query_as(
        "SELECT attribute, value, unit FROM avus \
         WHERE target_kind = $1 AND target_id = $2 ORDER BY attribute, value",
    )
    .bind(kind)
    .bind(id)
    .fetch_all(c)
    .await?)
}
