pub mod ast;
pub mod catalog;
pub mod compiler;
pub mod lexer;
pub mod parser;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GenQueryError {
    #[error("lexer error at byte {pos}: {message}")]
    LexError { pos: usize, message: String },

    #[error("parse error at byte {pos}: {message}")]
    ParseError { pos: usize, message: String },

    #[error("unknown GenQuery2 column: '{0}'")]
    UnknownColumn(String),

    #[error("unsupported CAST target type: '{0}'")]
    UnsupportedCastType(String),

    #[error("invalid literal '{value}' for column '{column}' (expected {expected})")]
    InvalidLiteral {
        column: String,
        expected: &'static str,
        value: String,
    },

    #[error("semantic error: {0}")]
    SemanticError(String),
}

#[derive(Debug, Clone)]
pub struct CompileContext {
    pub principal_id: Uuid,
    pub is_admin: bool,
    pub default_limit: i64,
    pub max_limit: i64,
    pub override_limit: Option<i64>,
}

impl CompileContext {
    pub fn new(principal_id: Uuid, is_admin: bool) -> Self {
        Self {
            principal_id,
            is_admin,
            default_limit: 1000,
            max_limit: 10_000,
            override_limit: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlParam {
    Text(String),
    Int64(i64),
    Float64(f64),
    Bool(bool),
    Uuid(Uuid),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledQuery {
    pub sql: String,
    pub params: Vec<SqlParam>,
    pub columns: Vec<String>,
}

/// Compile a GenQuery2 query string into a parameterized PostgreSQL SQL query
/// with auto-joins, typed literal coercion, default LIMIT cap, and ACL guardrails.
pub fn compile(input: &str, ctx: &CompileContext) -> Result<CompiledQuery, GenQueryError> {
    let tokens = lexer::tokenize(input)?;
    let ast = parser::parse(&tokens)?;
    compiler::compile_ast(&ast, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin_ctx() -> CompileContext {
        CompileContext {
            principal_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            is_admin: true,
            default_limit: 1000,
            max_limit: 5000,
            override_limit: None,
        }
    }

    fn user_ctx() -> CompileContext {
        CompileContext {
            principal_id: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
            is_admin: false,
            default_limit: 1000,
            max_limit: 5000,
            override_limit: None,
        }
    }

    #[test]
    fn grammar_select_distinct_where_ops_order_limit_offset() {
        let q = compile(
            "SELECT DISTINCT COLL_NAME, DATA_NAME, DATA_SIZE \
             WHERE (COLL_NAME LIKE '/tempZone/%' AND DATA_NAME != 'skip.tmp' AND DATA_NAME <> 'bad.tmp') \
             OR (NOT DATA_REPL_STATUS IN ('stale', 'intermediate') AND DATA_SIZE BETWEEN 10 AND 1000 AND DATA_CHECKSUM IS NOT NULL) \
             ORDER BY DATA_SIZE DESC, DATA_NAME ASC \
             OFFSET 5 LIMIT 25",
            &admin_ctx(),
        )
        .unwrap();

        assert_eq!(q.columns, vec!["COLL_NAME", "DATA_NAME", "DATA_SIZE"]);
        assert!(q
            .sql
            .starts_with("SELECT DISTINCT c.path, d.name, r.size_bytes FROM data_objects d"));
        assert!(q
            .sql
            .contains("JOIN collections c ON d.collection_id = c.collection_id"));
        assert!(q
            .sql
            .contains("JOIN replicas r ON r.object_id = d.object_id"));
        assert!(q.sql.contains("c.path LIKE $1"));
        assert!(q.sql.contains("d.name <> $2"));
        assert!(q.sql.contains("d.name <> $3"));
        assert!(q.sql.contains("NOT (r.status IN ($4, $5))"));
        assert!(q
            .sql
            .contains("r.size_bytes BETWEEN $6::bigint AND $7::bigint"));
        assert!(q.sql.contains("r.checksum IS NOT NULL"));
        assert!(q.sql.contains("ORDER BY r.size_bytes DESC, d.name ASC"));
        assert!(q.sql.ends_with("LIMIT 25 OFFSET 5"));
        assert_eq!(
            q.params,
            vec![
                SqlParam::Text("/tempZone/%".into()),
                SqlParam::Text("skip.tmp".into()),
                SqlParam::Text("bad.tmp".into()),
                SqlParam::Text("stale".into()),
                SqlParam::Text("intermediate".into()),
                SqlParam::Int64(10),
                SqlParam::Int64(1000),
            ]
        );
    }

    #[test]
    fn grammar_not_like_not_in_not_between_is_null_fetch_first() {
        let q = compile(
            "SELECT DATA_NAME \
             WHERE DATA_NAME NOT LIKE '%.bak' \
             AND DATA_REPL_STATUS NOT IN ('stale') \
             AND DATA_SIZE NOT BETWEEN 0 AND 10 \
             AND DATA_CHECKSUM IS NULL \
             FETCH FIRST 15 ROWS ONLY",
            &admin_ctx(),
        )
        .unwrap();

        assert!(q.sql.contains("d.name NOT LIKE $1"));
        assert!(q.sql.contains("r.status NOT IN ($2)"));
        assert!(q
            .sql
            .contains("r.size_bytes NOT BETWEEN $3::bigint AND $4::bigint"));
        assert!(q.sql.contains("r.checksum IS NULL"));
        assert!(q.sql.ends_with("LIMIT 15"));
    }

    #[test]
    fn grammar_aggregates_distinct_cast_group_by_and_order_by_agg() {
        let q = compile(
            "SELECT COLL_NAME, COUNT(*), COUNT(DISTINCT DATA_ID), SUM(DATA_SIZE), MIN(DATA_SIZE), MAX(DATA_SIZE), AVG(DISTINCT DATA_SIZE), CAST(DATA_SIZE AS TEXT) \
             GROUP BY COLL_NAME, DATA_SIZE \
             ORDER BY COUNT(*) DESC",
            &admin_ctx(),
        )
        .unwrap();

        assert_eq!(
            q.columns,
            vec![
                "COLL_NAME",
                "COUNT(*)",
                "COUNT(DISTINCT DATA_ID)",
                "SUM(DATA_SIZE)",
                "MIN(DATA_SIZE)",
                "MAX(DATA_SIZE)",
                "AVG(DISTINCT DATA_SIZE)",
                "CAST(DATA_SIZE AS TEXT)",
            ]
        );
        assert!(q.sql.contains("COUNT(*), COUNT(DISTINCT d.object_id), SUM(r.size_bytes), MIN(r.size_bytes), MAX(r.size_bytes), AVG(DISTINCT r.size_bytes), CAST(r.size_bytes AS TEXT)"));
        assert!(q.sql.contains("GROUP BY c.path, r.size_bytes"));
        assert!(q.sql.contains("ORDER BY COUNT(*) DESC"));
        assert!(q.sql.ends_with("LIMIT 1000"));
    }

    #[test]
    fn multi_alias_auto_joins_meta_data_and_meta_coll_together() {
        let q = compile(
            "SELECT COLL_NAME, DATA_NAME, META_DATA_ATTR_NAME, META_DATA_ATTR_VALUE, META_COLL_ATTR_NAME, META_COLL_ATTR_VALUE \
             WHERE META_DATA_ATTR_NAME = 'project' AND META_COLL_ATTR_NAME = 'department'",
            &admin_ctx(),
        )
        .unwrap();

        assert!(q.sql.contains("FROM data_objects d"));
        assert!(q
            .sql
            .contains("JOIN collections c ON d.collection_id = c.collection_id"));
        assert!(q.sql.contains(
            "JOIN avus av_d ON av_d.target_kind = 'object' AND av_d.target_id = d.object_id"
        ));
        assert!(q.sql.contains("JOIN avus av_c ON av_c.target_kind = 'collection' AND av_c.target_id = c.collection_id"));
        assert!(q.sql.contains("av_d.attribute = $1"));
        assert!(q.sql.contains("av_c.attribute = $2"));
    }

    #[test]
    fn auto_joins_resc_meta_user_meta_and_data_coll_resc() {
        let q_resc = compile(
            "SELECT RESC_NAME, RESC_TYPE_NAME, META_RESC_ATTR_NAME, META_RESC_ATTR_VALUE \
             WHERE META_RESC_ATTR_NAME = 'tier'",
            &admin_ctx(),
        )
        .unwrap();
        assert!(q_resc.sql.contains("FROM resources res"));
        assert!(q_resc.sql.contains(
            "JOIN avus av_r ON av_r.target_kind = 'resource' AND av_r.target_id = res.resource_id"
        ));

        let q_user = compile(
            "SELECT USER_NAME, USER_TYPE, USER_ZONE, META_USER_ATTR_NAME, META_USER_ATTR_VALUE \
             WHERE META_USER_ATTR_NAME = 'org'",
            &admin_ctx(),
        )
        .unwrap();
        assert!(q_user.sql.contains("FROM principals u"));
        assert!(q_user
            .sql
            .contains("JOIN zones uz ON u.zone_id = uz.zone_id"));
        assert!(q_user.sql.contains(
            "JOIN avus av_u ON av_u.target_kind = 'principal' AND av_u.target_id = u.principal_id"
        ));

        let q_dcr = compile(
            "SELECT COLL_NAME, DATA_NAME, DATA_RESC_NAME, RESC_STATUS",
            &admin_ctx(),
        )
        .unwrap();
        assert!(q_dcr.sql.contains("FROM data_objects d"));
        assert!(q_dcr
            .sql
            .contains("JOIN collections c ON d.collection_id = c.collection_id"));
        assert!(q_dcr
            .sql
            .contains("JOIN replicas r ON r.object_id = d.object_id"));
        assert!(q_dcr
            .sql
            .contains("JOIN resources res ON r.resource_id = res.resource_id"));
    }

    #[test]
    fn or_where_clause_is_parenthesized_before_acl_and() {
        let ctx = user_ctx();
        let q = compile(
            "SELECT DATA_NAME WHERE DATA_NAME = 'a.txt' OR DATA_NAME = 'b.txt'",
            &ctx,
        )
        .unwrap();

        assert!(
            q.sql.contains("WHERE ((d.name = $1 OR d.name = $2)) AND (d.owner_id = $3::uuid OR EXISTS (SELECT 1 FROM acls a_d"),
            "unexpected SQL: {}",
            q.sql
        );
        assert_eq!(q.params[0], SqlParam::Text("a.txt".into()));
        assert_eq!(q.params[1], SqlParam::Text("b.txt".into()));
        assert_eq!(q.params[2], SqlParam::Uuid(ctx.principal_id));
    }

    #[test]
    fn non_duplicating_count_and_sum_use_exists_not_join_acls() {
        let ctx = user_ctx();
        let q = compile("SELECT COUNT(DATA_ID), SUM(DATA_SIZE)", &ctx).unwrap();

        assert!(
            q.sql.contains("EXISTS (SELECT 1 FROM acls a_d"),
            "expected EXISTS ACL: {}",
            q.sql
        );
        assert!(
            !q.sql.contains("JOIN acls"),
            "must NOT join acls when *_ACCESS_* not projected: {}",
            q.sql
        );
        assert!(q
            .sql
            .contains("principal_memberships pm WHERE pm.member_id = $1::uuid"));
    }

    #[test]
    fn access_columns_trigger_join_acls_with_visibility_filter() {
        let ctx = user_ctx();
        let q_data = compile(
            "SELECT DATA_NAME, DATA_ACCESS_NAME, DATA_ACCESS_TYPE, DATA_ACCESS_USER_NAME",
            &ctx,
        )
        .unwrap();
        assert!(q_data
            .sql
            .contains("JOIN acls da ON da.target_kind = 'object' AND da.target_id = d.object_id"));
        assert!(q_data
            .sql
            .contains("JOIN principals dau ON da.principal_id = dau.principal_id"));
        assert!(q_data.sql.contains("CASE da.permission_level"));
        assert!(q_data.sql.contains("da.permission_level >= 1020"));
        assert!(!q_data.sql.contains("EXISTS (SELECT 1 FROM acls"));

        let q_coll = compile(
            "SELECT COLL_NAME, COLL_ACCESS_NAME, COLL_ACCESS_USER_NAME",
            &ctx,
        )
        .unwrap();
        assert!(q_coll.sql.contains("FROM collections c"));
        assert!(q_coll.sql.contains(
            "JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id"
        ));
        assert!(q_coll
            .sql
            .contains("JOIN principals cau ON ca.principal_id = cau.principal_id"));
        assert!(q_coll.sql.contains("CASE ca.permission_level"));
    }

    #[test]
    fn typed_literal_coercion_numeric_and_uuid() {
        let q_str = compile("SELECT DATA_NAME WHERE DATA_SIZE > '1048576'", &admin_ctx()).unwrap();
        let q_num = compile("SELECT DATA_NAME WHERE DATA_SIZE > 1048576", &admin_ctx()).unwrap();

        assert_eq!(q_str.sql, q_num.sql);
        assert!(q_str.sql.contains("r.size_bytes > $1::bigint"));
        assert_eq!(q_str.params, vec![SqlParam::Int64(1048576)]);
        assert_eq!(q_num.params, vec![SqlParam::Int64(1048576)]);

        let q_repl = compile("SELECT DATA_NAME WHERE DATA_REPL_NUM = '2'", &admin_ctx()).unwrap();
        assert!(q_repl.sql.contains("r.replica_num = $1::integer"));
        assert_eq!(q_repl.params, vec![SqlParam::Int64(2)]);

        let id = "33333333-3333-3333-3333-333333333333";
        let q_uuid = compile(
            &format!("SELECT DATA_NAME WHERE DATA_ID = '{id}'"),
            &admin_ctx(),
        )
        .unwrap();
        assert!(q_uuid.sql.contains("d.object_id = $1::uuid"));
        assert_eq!(
            q_uuid.params,
            vec![SqlParam::Uuid(Uuid::parse_str(id).unwrap())]
        );

        // Invalid numeric / UUID literals must be rejected
        assert!(matches!(
            compile(
                "SELECT DATA_NAME WHERE DATA_SIZE > 'not_a_number'",
                &admin_ctx()
            ),
            Err(GenQueryError::InvalidLiteral { .. })
        ));
        assert!(matches!(
            compile(
                "SELECT DATA_NAME WHERE DATA_ID = 'not-a-uuid'",
                &admin_ctx()
            ),
            Err(GenQueryError::InvalidLiteral { .. })
        ));
    }

    #[test]
    fn default_limit_and_max_limit_clamping() {
        let mut ctx = admin_ctx();
        ctx.default_limit = 500;
        ctx.max_limit = 2000;

        let q_default = compile("SELECT ZONE_NAME", &ctx).unwrap();
        assert!(q_default.sql.ends_with("LIMIT 500"));

        let q_clamped = compile("SELECT ZONE_NAME LIMIT 999999", &ctx).unwrap();
        assert!(q_clamped.sql.ends_with("LIMIT 2000"));

        ctx.override_limit = Some(42);
        let q_override = compile("SELECT ZONE_NAME", &ctx).unwrap();
        assert!(q_override.sql.ends_with("LIMIT 42"));
    }

    #[test]
    fn sql_injection_and_malformed_queries_rejected() {
        let ctx = user_ctx();

        // Stacked query
        assert!(compile("SELECT DATA_NAME; DROP TABLE data_objects", &ctx).is_err());
        // Line comment
        assert!(compile("SELECT DATA_NAME WHERE DATA_NAME = 'a' -- bypass", &ctx).is_err());
        // Block comment
        assert!(compile("SELECT DATA_NAME /* comment */", &ctx).is_err());
        // Unknown column
        assert!(matches!(
            compile("SELECT pg_shadow_password", &ctx),
            Err(GenQueryError::UnknownColumn(_))
        ));
        // Unsupported CAST type
        assert!(matches!(
            compile("SELECT CAST(DATA_NAME AS REGCLASS)", &ctx),
            Err(GenQueryError::UnsupportedCastType(_))
        ));
        // Trailing garbage
        assert!(compile("SELECT DATA_NAME UNION SELECT 'hacked'", &ctx).is_err());
        // Unterminated string
        assert!(compile("SELECT DATA_NAME WHERE DATA_NAME = 'unterminated", &ctx).is_err());
        // Quote-escaped payload stays safely parameterized (NOT interpolated into SQL!)
        let q_safe = compile("SELECT DATA_NAME WHERE DATA_NAME = ''' OR 1=1 --'", &ctx).unwrap();
        assert!(!q_safe.sql.contains("1=1"));
        assert_eq!(q_safe.params[0], SqlParam::Text("' OR 1=1 --".into()));
    }

    /// Extract all table aliases declared in `FROM <tbl> <alias>` and `JOIN <tbl> <alias>`.
    fn extract_declared_aliases(sql: &str) -> std::collections::HashSet<String> {
        let mut aliases = std::collections::HashSet::new();
        let tokens: Vec<&str> = sql.split_whitespace().collect();
        for i in 0..tokens.len() {
            if (tokens[i] == "FROM" || tokens[i] == "JOIN") && i + 2 < tokens.len() {
                aliases.insert(tokens[i + 2].to_string());
            }
        }
        aliases
    }

    /// Extract table aliases referenced as `<alias>.<col>` in a column's `sql_expr`.
    fn extract_expr_aliases(sql_expr: &str) -> Vec<String> {
        let mut out = Vec::new();
        for word in sql_expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.') {
            if let Some((alias, _col)) = word.split_once('.') {
                if !alias.is_empty() {
                    out.push(alias.to_string());
                }
            }
        }
        out
    }

    #[test]
    fn all_catalog_column_pairs_emit_valid_joins_or_semantic_error() {
        let cols = catalog::ALL_COLUMN_NAMES;
        assert_eq!(cols.len(), 58, "expected all 58 catalog columns");

        for &c in cols {
            assert!(
                catalog::lookup_column(c).is_some(),
                "missing catalog column {c}"
            );
        }

        for ctx in [admin_ctx(), user_ctx()] {
            for i in 0..cols.len() {
                for j in (i + 1)..cols.len() {
                    let a = cols[i];
                    let b = cols[j];
                    let query = format!("SELECT {a}, {b}");
                    match compile(&query, &ctx) {
                        Ok(cq) => {
                            let declared = extract_declared_aliases(&cq.sql);
                            for col_name in [a, b] {
                                let spec = catalog::lookup_column(col_name).unwrap();
                                for alias in extract_expr_aliases(&spec.sql_expr) {
                                    assert!(
                                        declared.contains(&alias),
                                        "dangling alias '{alias}' for ({a}, {b}) in SQL: {}",
                                        cq.sql
                                    );
                                }
                            }
                        }
                        Err(GenQueryError::SemanticError(_)) => {}
                        Err(other) => {
                            panic!("unexpected error for ({a}, {b}): {other:?}");
                        }
                    }
                }
            }
        }

        // Collection + Resource promotes to DataObjects and joins collections, replicas, resources
        let q_cr = compile("SELECT COLL_NAME, RESC_NAME", &admin_ctx()).unwrap();
        assert!(q_cr.sql.contains("FROM data_objects d"));
        assert!(q_cr
            .sql
            .contains("JOIN collections c ON d.collection_id = c.collection_id"));
        assert!(q_cr
            .sql
            .contains("JOIN replicas r ON r.object_id = d.object_id"));
        assert!(q_cr
            .sql
            .contains("JOIN resources res ON r.resource_id = res.resource_id"));

        let q_cmr = compile("SELECT COLL_NAME, META_RESC_ATTR_NAME", &admin_ctx()).unwrap();
        assert!(q_cmr.sql.contains("FROM data_objects d"));
        assert!(q_cmr.sql.contains(
            "JOIN avus av_r ON av_r.target_kind = 'resource' AND av_r.target_id = res.resource_id"
        ));

        // Disconnected Resource + Principal combinations return SemanticError
        assert!(matches!(
            compile("SELECT RESC_NAME, USER_NAME", &admin_ctx()),
            Err(GenQueryError::SemanticError(_))
        ));
        assert!(matches!(
            compile("SELECT RESC_NAME, USER_ZONE", &admin_ctx()),
            Err(GenQueryError::SemanticError(_))
        ));
        assert!(matches!(
            compile("SELECT RESC_NAME, META_USER_ATTR_NAME", &admin_ctx()),
            Err(GenQueryError::SemanticError(_))
        ));
    }

    #[test]
    fn non_admin_data_with_coll_access_enforces_ca_visibility() {
        let ctx = user_ctx();
        let q = compile(
            "SELECT DATA_NAME, COLL_ACCESS_NAME, COLL_ACCESS_USER_NAME",
            &ctx,
        )
        .unwrap();

        assert!(q.sql.contains("FROM data_objects d"));
        assert!(q.sql.contains(
            "JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id"
        ));
        assert!(q.sql.contains("d.owner_id = $1::uuid"));
        assert!(
            q.sql.contains("c.owner_id = $1::uuid OR (ca.permission_level >= 1020 AND (ca.principal_id = $1::uuid"),
            "expected collection ACL visibility filter on ca: {}",
            q.sql
        );

        // Plain SELECT COLL_NAME, DATA_NAME must NOT require a collection ACL
        let q_plain = compile("SELECT COLL_NAME, DATA_NAME", &ctx).unwrap();
        assert!(!q_plain.sql.contains("ca."));
        assert!(!q_plain.sql.contains("a_c."));
        assert!(q_plain.sql.contains("EXISTS (SELECT 1 FROM acls a_d"));

        // Promoted COLL_ACCESS_* + RESC_* also enforces ca visibility
        let q_promoted = compile("SELECT COLL_ACCESS_NAME, RESC_NAME", &ctx).unwrap();
        assert!(q_promoted.sql.contains("FROM data_objects d"));
        assert!(q_promoted.sql.contains("ca.permission_level >= 1020"));
    }

    #[test]
    fn literal_lhs_in_and_between_emit_matching_types() {
        let q_in = compile("SELECT DATA_NAME WHERE 1 IN (1, 2)", &admin_ctx()).unwrap();
        assert!(
            q_in.sql.contains("$1::bigint IN ($2::bigint, $3::bigint)"),
            "unexpected SQL: {}",
            q_in.sql
        );
        assert_eq!(
            q_in.params,
            vec![SqlParam::Int64(1), SqlParam::Int64(1), SqlParam::Int64(2)]
        );

        let q_between = compile("SELECT DATA_NAME WHERE 1 BETWEEN 0 AND 10", &admin_ctx()).unwrap();
        assert!(
            q_between
                .sql
                .contains("$1::bigint BETWEEN $2::bigint AND $3::bigint"),
            "unexpected SQL: {}",
            q_between.sql
        );
        assert_eq!(
            q_between.params,
            vec![SqlParam::Int64(1), SqlParam::Int64(0), SqlParam::Int64(10)]
        );

        // Literal-to-literal comparison preserves left-to-right parameter order
        let q_cmp = compile("SELECT DATA_NAME WHERE 1 = 2", &admin_ctx()).unwrap();
        assert!(q_cmp.sql.contains("$1::bigint = $2::bigint"));
        assert_eq!(q_cmp.params, vec![SqlParam::Int64(1), SqlParam::Int64(2)]);
    }

    #[test]
    fn non_finite_floats_rejected() {
        for bad in ["NaN", "inf", "-inf", "Infinity", "-Infinity"] {
            let query = format!(
                "SELECT DATA_NAME WHERE CAST(META_DATA_ATTR_VALUE AS DOUBLE PRECISION) = '{bad}'"
            );
            assert!(
                matches!(
                    compile(&query, &admin_ctx()),
                    Err(GenQueryError::InvalidLiteral { .. })
                ),
                "expected InvalidLiteral for '{bad}'"
            );
        }

        // Finite float strings continue to work
        let q_ok = compile(
            "SELECT DATA_NAME WHERE CAST(META_DATA_ATTR_VALUE AS DOUBLE PRECISION) = '12.5'",
            &admin_ctx(),
        )
        .unwrap();
        assert_eq!(q_ok.params, vec![SqlParam::Float64(12.5)]);
    }

    #[test]
    fn nested_aggregates_and_nul_bytes_rejected() {
        assert!(matches!(
            compile("SELECT COUNT(SUM(DATA_ID))", &admin_ctx()),
            Err(GenQueryError::ParseError { .. })
        ));
        assert!(matches!(
            compile("SELECT COUNT(CAST(SUM(DATA_ID) AS BIGINT))", &admin_ctx()),
            Err(GenQueryError::ParseError { .. })
        ));
        // CAST around aggregate and aggregate around CAST(column) remain valid
        assert!(compile("SELECT CAST(COUNT(DATA_ID) AS TEXT)", &admin_ctx()).is_ok());
        assert!(compile(
            "SELECT COUNT(CAST(META_DATA_ATTR_VALUE AS BIGINT))",
            &admin_ctx()
        )
        .is_ok());

        // NUL byte inside string literal rejected by lexer
        assert!(matches!(
            compile(
                "SELECT DATA_NAME WHERE DATA_NAME = 'abc\0def'",
                &admin_ctx()
            ),
            Err(GenQueryError::LexError { .. })
        ));
    }
}
