//! `SPECIFIC_QUERY_AN` (722): the built-in iRODS specific queries (`iquest --sql`, 5.x
//! `ils -A`). Specific queries registered with `iadmin asq` are SQL against the iRODS
//! catalog schema, which irods-ng does not have, so only these aliases are known.
use anyhow::Result;

use crate::irods_wire::IrodsStream;
use crate::AppState;

use super::packed::{write_reply, Decode, GenQueryOut, SpecificQueryInp};
use super::*;

/// The built-in specific queries: alias and the iRODS SQL they stand for (shown by `ls`).
const BUILTIN: &[(&str, &str)] = &[
    ("ls", "select alias, sqlStr from R_SPECIFIC_QUERY"),
    ("lsl", "select alias, sqlStr from R_SPECIFIC_QUERY where alias like ?"),
    ("findQueryByAlias", "select alias, sqlStr from R_SPECIFIC_QUERY where alias = ?"),
    ("listQueryByAliasLike", "select alias, sqlStr from R_SPECIFIC_QUERY where alias like ?"),
    (
        "ShowCollAcls",
        "select distinct R_USER_MAIN.user_name, R_USER_MAIN.zone_name, R_TOKN_MAIN.token_name, \
         R_USER_MAIN.user_type_name from R_USER_MAIN, R_TOKN_MAIN, R_OBJT_ACCESS, R_COLL_MAIN \
         where R_OBJT_ACCESS.object_id = R_COLL_MAIN.coll_id AND R_COLL_MAIN.coll_name = ? \
         AND R_TOKN_MAIN.token_namespace = 'access_type' AND R_USER_MAIN.user_id = R_OBJT_ACCESS.user_id \
         AND R_OBJT_ACCESS.access_type_id = R_TOKN_MAIN.token_id",
    ),
];

fn like(pattern: &str, s: &str) -> bool {
    // SQL LIKE with % and _ only.
    fn m(p: &[char], s: &[char]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some(('%', rest)) => (0..=s.len()).any(|i| m(rest, &s[i..])),
            Some(('_', rest)) => !s.is_empty() && m(rest, &s[1..]),
            Some((c, rest)) => s.first() == Some(c) && m(rest, &s[1..]),
        }
    }
    m(
        &pattern.chars().collect::<Vec<_>>(),
        &s.chars().collect::<Vec<_>>(),
    )
}

async fn run(
    state: &AppState,
    conn: &ConnState,
    alias: &str,
    args: &[String],
) -> Result<Option<Vec<Vec<String>>>> {
    let pairs = |f: &dyn Fn(&str) -> bool| -> Vec<Vec<String>> {
        BUILTIN
            .iter()
            .filter(|(a, _)| f(a))
            .map(|(a, q)| vec![a.to_string(), q.to_string()])
            .collect()
    };
    Ok(Some(match alias {
        "ls" => pairs(&|_| true),
        "lsl" | "listQueryByAliasLike" => pairs(&|a| like(&args[0], a)),
        "findQueryByAlias" => pairs(&|a| a == args[0]),
        "ShowCollAcls" => {
            let Some(claims) = conn.claims.as_ref() else {
                return Ok(Some(Vec::new()));
            };
            let rows = crate::catalog::acls::collection_entries(
                &mut *state.pool.acquire().await?,
                &args[0],
                claims.is_admin,
                claims.principal_id,
            )
            .await?;
            rows.into_iter()
                .map(|(user, zone, level, kind)| {
                    let access = rods_core::PermissionLevel::from_i16(level)
                        .map(|p| p.canonical_name().to_string())
                        .unwrap_or_else(|| "null".into());
                    let utype = match kind.as_str() {
                        "admin" => "rodsadmin",
                        "group" => "rodsgroup",
                        _ => "rodsuser",
                    };
                    vec![user, zone, access, utype.to_string()]
                })
                .collect()
        }
        _ => return Ok(None),
    }))
}

async fn write_rows(
    stream: &mut IrodsStream,
    conn: &ConnState,
    rows: &[Vec<String>],
) -> Result<()> {
    if rows.is_empty() {
        return super::genquery::write_genquery_no_rows(stream, conn).await;
    }
    let cols: Vec<i32> = (0..rows[0].len() as i32).collect();
    let out = GenQueryOut {
        cols: &cols,
        rows,
        continue_inx: 0,
        total_row_count: rows.len() as i32,
    };
    write_reply(stream, conn, 0, &out).await
}

pub(super) async fn handle_specific_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    require_auth(conn)?;
    let SpecificQueryInp { sql, args } = SpecificQueryInp::decode(conn, xml, raw)?;
    match run(state, conn, sql.trim(), &args).await? {
        Some(rows) => write_rows(stream, conn, &rows).await,
        None => Err(IrodsError::new(CAT_UNKNOWN_SPECIFIC_QUERY, "unknown specific query").into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn like_matches_sql_patterns() {
        assert!(super::like("Show%", "ShowCollAcls"));
        assert!(super::like("l_", "ls"));
        assert!(!super::like("x%", "ls"));
    }
}
