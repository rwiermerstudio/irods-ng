//! `SPECIFIC_QUERY_AN` (722): the built-in iRODS specific queries (`iquest --sql`, 5.x
//! `ils -A`). Specific queries registered with `iadmin asq` are SQL against the iRODS
//! catalog schema, which irods-ng does not have, so only these aliases are known.
use anyhow::Result;

use crate::irods_native::{NativeBuf, NativeReader};
use crate::irods_wire::{write_msg, write_msg_bytes, xml_escape, xml_tag, IrodsStream};
use crate::AppState;

use super::*;

const CAT_UNKNOWN_SPECIFIC_QUERY: i32 = -853000;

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
    m(&pattern.chars().collect::<Vec<_>>(), &s.chars().collect::<Vec<_>>())
}

async fn run(state: &AppState, conn: &ConnState, alias: &str, args: &[String]) -> Result<Option<Vec<Vec<String>>>> {
    let pairs = |f: &dyn Fn(&str) -> bool| -> Vec<Vec<String>> {
        BUILTIN.iter().filter(|(a, _)| f(a)).map(|(a, q)| vec![a.to_string(), q.to_string()]).collect()
    };
    Ok(Some(match alias {
        "ls" => pairs(&|_| true),
        "lsl" | "listQueryByAliasLike" => pairs(&|a| like(&args[0], a)),
        "findQueryByAlias" => pairs(&|a| a == args[0]),
        "ShowCollAcls" => {
            let Some(claims) = conn.claims.as_ref() else { return Ok(Some(Vec::new())) };
            let rows: Vec<(String, String, i16, String)> = sqlx::query_as(
                "SELECT p.name, z.name, a.permission_level, p.kind FROM acls a \
                 JOIN collections c ON a.target_kind = 'collection' AND a.target_id = c.collection_id \
                 JOIN principals p ON p.principal_id = a.principal_id JOIN zones z ON z.zone_id = p.zone_id \
                 WHERE c.path = $1 AND ($2 OR c.owner_id = $3 OR EXISTS (SELECT 1 FROM acls m \
                   WHERE m.target_kind = 'collection' AND m.target_id = c.collection_id AND m.principal_id = $3)) \
                 ORDER BY p.name",
            )
            .bind(&args[0])
            .bind(claims.is_admin)
            .bind(claims.principal_id)
            .fetch_all(&state.pool)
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

async fn write_rows(stream: &mut IrodsStream, conn: &ConnState, rows: &[Vec<String>]) -> Result<()> {
    if rows.is_empty() {
        return super::query::write_genquery_no_rows(stream, conn).await;
    }
    let cols = rows[0].len();
    let width = |c: usize| rows.iter().map(|r| r[c].len()).max().unwrap_or(0) + 1;
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(rows.len() as i32);
        b.put_i32(cols as i32);
        b.put_i32(0);
        b.put_i32(rows.len() as i32);
        for c in 0..cols {
            b.put_i32(c as i32);
            b.put_i32(width(c) as i32);
            for r in rows {
                b.put_cstr(&r[c]);
            }
        }
        for _ in cols..50 {
            b.put_i32(0);
            b.put_i32(0);
            b.put_null_ptr();
        }
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let mut out = format!(
            "<GenQueryOut_PI>\n<rowCnt>{}</rowCnt>\n<attriCnt>{cols}</attriCnt>\n<continueInx>0</continueInx>\n<totalRowCount>{}</totalRowCount>\n",
            rows.len(),
            rows.len()
        );
        for c in 0..cols {
            out.push_str(&format!("<SqlResult_PI>\n<attriInx>{c}</attriInx>\n<reslen>{}</reslen>\n", width(c)));
            for r in rows {
                out.push_str(&format!("<value>{}</value>\n", xml_escape(&r[c])));
            }
            out.push_str("</SqlResult_PI>\n");
        }
        out.push_str("</GenQueryOut_PI>\n");
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await
    }
}

pub(super) async fn handle_specific_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw: &[u8],
) -> Result<()> {
    if let Err((code, msg)) = require_auth(conn) {
        return write_api_err(stream, conn, code, msg).await;
    }
    let (sql, args): (String, Vec<String>) = if conn.native_prot {
        let mut r = NativeReader::new(raw);
        let sql = r.get_str_ptr();
        (sql, (0..10).map(|_| r.get_str_ptr()).collect())
    } else {
        (
            xml_tag(xml, "sql").unwrap_or_default(),
            (1..=10).map(|i| xml_tag(xml, &format!("arg{i}")).unwrap_or_default()).collect(),
        )
    };
    match run(state, conn, sql.trim(), &args).await? {
        Some(rows) => write_rows(stream, conn, &rows).await,
        None => write_api_err(stream, conn, CAT_UNKNOWN_SPECIFIC_QUERY, "unknown specific query").await,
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
