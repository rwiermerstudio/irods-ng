use std::collections::HashSet;

use rods_core::PermissionLevel;
use uuid::Uuid;

use crate::ast::*;
use crate::catalog::{lookup_column, ColumnType, TableRef};
use crate::{CompileContext, CompiledQuery, GenQueryError, SqlParam};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseTable {
    DataObjects,
    Collections,
    Resources,
    Principals,
    Zones,
}

pub fn compile_ast(query: &Query, ctx: &CompileContext) -> Result<CompiledQuery, GenQueryError> {
    let mut compiler = Compiler {
        tables: HashSet::new(),
        params: Vec::new(),
    };

    // 1. Collect all referenced tables across SELECT, WHERE, GROUP BY, ORDER BY
    for item in &query.select_list {
        compiler.collect_select_expr(&item.expr)?;
    }
    if let Some(ref w) = query.where_clause {
        compiler.collect_bool_expr(w)?;
    }
    for col in &query.group_by {
        compiler.register_column(col)?;
    }
    for ord in &query.order_by {
        compiler.collect_select_expr(&ord.expr)?;
    }

    // 2. Choose base FROM table
    let has_coll_family = [
        TableRef::Collections,
        TableRef::CollParent,
        TableRef::CollOwner,
        TableRef::CollOwnerZone,
        TableRef::AvuColl,
        TableRef::CollAcls,
        TableRef::CollAclUser,
    ]
    .iter()
    .any(|t| compiler.tables.contains(t));
    let has_resc_family = [TableRef::Resources, TableRef::AvuResc]
        .iter()
        .any(|t| compiler.tables.contains(t));

    let base = if compiler.tables.contains(&TableRef::DataObjects)
        || (has_coll_family && has_resc_family)
    {
        compiler.tables.insert(TableRef::DataObjects);
        BaseTable::DataObjects
    } else if compiler.tables.contains(&TableRef::Collections) {
        BaseTable::Collections
    } else if compiler.tables.contains(&TableRef::Resources) {
        BaseTable::Resources
    } else if compiler.tables.contains(&TableRef::Principals) {
        BaseTable::Principals
    } else if compiler.tables.contains(&TableRef::Zones) {
        BaseTable::Zones
    } else {
        // e.g. `SELECT COUNT(*)` with no explicit column references
        compiler.tables.insert(TableRef::DataObjects);
        BaseTable::DataObjects
    };

    // 3. Emit SELECT list
    let mut select_sqls = Vec::with_capacity(query.select_list.len());
    let mut columns = Vec::with_capacity(query.select_list.len());
    for item in &query.select_list {
        select_sqls.push(compiler.emit_select_expr(&item.expr)?);
        columns.push(item.label.clone());
    }

    // 4. Emit FROM + auto-joins (validating every referenced TableRef is joined)
    let from_and_joins = compiler.emit_from_and_joins(base)?;

    // 5. Emit user WHERE clause (if present)
    let user_where = match &query.where_clause {
        Some(w) => Some(compiler.emit_bool_expr(w)?),
        None => None,
    };

    // 6. Emit ACL guardrails for non-admins
    let acl_pred = if ctx.is_admin {
        None
    } else {
        compiler.emit_acl_predicate(base, ctx.principal_id)
    };

    // 7. Combine WHERE clauses — ALWAYS parenthesize user_where before AND-ing ACL!
    let where_sql = match (user_where, acl_pred) {
        (Some(u), Some(a)) => format!(" WHERE ({u}) AND ({a})"),
        (Some(u), None) => format!(" WHERE {u}"),
        (None, Some(a)) => format!(" WHERE {a}"),
        (None, None) => String::new(),
    };

    // 8. GROUP BY
    let group_sql = if query.group_by.is_empty() {
        String::new()
    } else {
        let mut cols = Vec::with_capacity(query.group_by.len());
        for c in &query.group_by {
            let spec = lookup_column(c).ok_or_else(|| GenQueryError::UnknownColumn(c.clone()))?;
            cols.push(spec.sql_expr);
        }
        format!(" GROUP BY {}", cols.join(", "))
    };

    // 9. ORDER BY
    let order_sql = if query.order_by.is_empty() {
        String::new()
    } else {
        let mut items = Vec::with_capacity(query.order_by.len());
        for ord in &query.order_by {
            let expr_sql = compiler.emit_select_expr(&ord.expr)?;
            let dir = match ord.dir {
                OrderDir::Asc => "ASC",
                OrderDir::Desc => "DESC",
            };
            items.push(format!("{expr_sql} {dir}"));
        }
        format!(" ORDER BY {}", items.join(", "))
    };

    // 10. LIMIT (with default cap & max_limit clamp) and OFFSET
    let max_lim = ctx.max_limit.max(0);
    let effective_limit = query
        .limit
        .or(ctx.override_limit)
        .unwrap_or(ctx.default_limit)
        .clamp(0, max_lim);

    let limit_sql = format!(" LIMIT {effective_limit}");
    let offset_sql = match query.offset {
        Some(off) if off > 0 => format!(" OFFSET {off}"),
        Some(0) => " OFFSET 0".to_string(),
        _ => String::new(),
    };

    let distinct_kw = if query.distinct { "DISTINCT " } else { "" };
    let sql = format!(
        "SELECT {distinct_kw}{} {from_and_joins}{where_sql}{group_sql}{order_sql}{limit_sql}{offset_sql}",
        select_sqls.join(", ")
    );

    Ok(CompiledQuery {
        sql,
        params: compiler.params,
        columns,
    })
}

struct Compiler {
    tables: HashSet<TableRef>,
    params: Vec<SqlParam>,
}

impl Compiler {
    fn register_column(&mut self, name: &str) -> Result<(), GenQueryError> {
        let spec =
            lookup_column(name).ok_or_else(|| GenQueryError::UnknownColumn(name.to_string()))?;
        for &t in spec.requires {
            self.tables.insert(t);
        }
        Ok(())
    }

    fn collect_select_expr(&mut self, expr: &SelectExpr) -> Result<(), GenQueryError> {
        match expr {
            SelectExpr::Column(c) => self.register_column(c),
            SelectExpr::Aggregate { arg, .. } => match arg {
                AggArg::Star => Ok(()),
                AggArg::Expr(e) => self.collect_select_expr(e),
            },
            SelectExpr::Cast { expr, .. } => self.collect_select_expr(expr),
            SelectExpr::Literal(_) => Ok(()),
        }
    }

    fn collect_value_expr(&mut self, expr: &ValueExpr) -> Result<(), GenQueryError> {
        match expr {
            ValueExpr::Column(c) => self.register_column(c),
            ValueExpr::Literal(_) => Ok(()),
            ValueExpr::Cast { expr, .. } => self.collect_value_expr(expr),
        }
    }

    fn collect_bool_expr(&mut self, expr: &BoolExpr) -> Result<(), GenQueryError> {
        match expr {
            BoolExpr::Or(a, b) | BoolExpr::And(a, b) => {
                self.collect_bool_expr(a)?;
                self.collect_bool_expr(b)
            }
            BoolExpr::Not(inner) => self.collect_bool_expr(inner),
            BoolExpr::Compare { left, right, .. } => {
                self.collect_value_expr(left)?;
                self.collect_value_expr(right)
            }
            BoolExpr::Like { expr, .. }
            | BoolExpr::In { expr, .. }
            | BoolExpr::Between { expr, .. }
            | BoolExpr::IsNull { expr, .. } => self.collect_value_expr(expr),
        }
    }

    fn push_param(&mut self, param: SqlParam) -> usize {
        self.params.push(param);
        self.params.len()
    }

    fn emit_from_and_joins(&self, base: BaseTable) -> Result<String, GenQueryError> {
        use TableRef::*;
        let mut parts = Vec::new();
        let mut emitted = HashSet::new();
        let has = |t: TableRef| self.tables.contains(&t);

        match base {
            BaseTable::DataObjects => {
                parts.push("FROM data_objects d");
                emitted.insert(DataObjects);
                if has(Collections) {
                    parts.push("JOIN collections c ON d.collection_id = c.collection_id");
                    emitted.insert(Collections);
                }
                if has(Replicas) || has(Resources) || has(AvuResc) {
                    parts.push("JOIN replicas r ON r.object_id = d.object_id");
                    emitted.insert(Replicas);
                }
                if has(Resources) || has(AvuResc) {
                    parts.push("JOIN resources res ON r.resource_id = res.resource_id");
                    emitted.insert(Resources);
                }
                let need_data_owner = has(DataOwner) || (has(Zones) && !has(Principals));
                if need_data_owner {
                    parts.push("JOIN principals do_u ON d.owner_id = do_u.principal_id");
                    emitted.insert(DataOwner);
                }
                if has(DataOwnerZone) {
                    parts.push("JOIN zones do_z ON do_u.zone_id = do_z.zone_id");
                    emitted.insert(DataOwnerZone);
                }
                if has(AvuData) {
                    parts.push(
                        "JOIN avus av_d ON av_d.target_kind = 'object' AND av_d.target_id = d.object_id",
                    );
                    emitted.insert(AvuData);
                }
                if has(DataAcls) {
                    parts.push(
                        "JOIN acls da ON da.target_kind = 'object' AND da.target_id = d.object_id",
                    );
                    emitted.insert(DataAcls);
                }
                if has(DataAclUser) {
                    parts.push("JOIN principals dau ON da.principal_id = dau.principal_id");
                    emitted.insert(DataAclUser);
                }
                if has(CollParent) {
                    parts.push("LEFT JOIN collections cp ON c.parent_id = cp.collection_id");
                    emitted.insert(CollParent);
                }
                if has(CollOwner) {
                    parts.push("JOIN principals co ON c.owner_id = co.principal_id");
                    emitted.insert(CollOwner);
                }
                if has(CollOwnerZone) {
                    parts.push("JOIN zones coz ON co.zone_id = coz.zone_id");
                    emitted.insert(CollOwnerZone);
                }
                if has(AvuColl) {
                    parts.push(
                        "JOIN avus av_c ON av_c.target_kind = 'collection' AND av_c.target_id = c.collection_id",
                    );
                    emitted.insert(AvuColl);
                }
                if has(CollAcls) {
                    parts.push(
                        "JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id",
                    );
                    emitted.insert(CollAcls);
                }
                if has(CollAclUser) {
                    parts.push("JOIN principals cau ON ca.principal_id = cau.principal_id");
                    emitted.insert(CollAclUser);
                }
                if has(AvuResc) {
                    parts.push(
                        "JOIN avus av_r ON av_r.target_kind = 'resource' AND av_r.target_id = res.resource_id",
                    );
                    emitted.insert(AvuResc);
                }
                if has(Principals) {
                    parts.push("JOIN principals u ON d.owner_id = u.principal_id");
                    emitted.insert(Principals);
                }
                if has(UserZone) {
                    parts.push("JOIN zones uz ON u.zone_id = uz.zone_id");
                    emitted.insert(UserZone);
                }
                if has(AvuUser) {
                    parts.push(
                        "JOIN avus av_u ON av_u.target_kind = 'principal' AND av_u.target_id = u.principal_id",
                    );
                    emitted.insert(AvuUser);
                }
                if has(Zones) {
                    if has(Principals) {
                        parts.push("JOIN zones z ON u.zone_id = z.zone_id");
                    } else {
                        parts.push("JOIN zones z ON do_u.zone_id = z.zone_id");
                    }
                    emitted.insert(Zones);
                }
            }
            BaseTable::Collections => {
                parts.push("FROM collections c");
                emitted.insert(Collections);
                if has(CollParent) {
                    parts.push("LEFT JOIN collections cp ON c.parent_id = cp.collection_id");
                    emitted.insert(CollParent);
                }
                let need_coll_owner = has(CollOwner) || (has(Zones) && !has(Principals));
                if need_coll_owner {
                    parts.push("JOIN principals co ON c.owner_id = co.principal_id");
                    emitted.insert(CollOwner);
                }
                if has(CollOwnerZone) {
                    parts.push("JOIN zones coz ON co.zone_id = coz.zone_id");
                    emitted.insert(CollOwnerZone);
                }
                if has(AvuColl) {
                    parts.push(
                        "JOIN avus av_c ON av_c.target_kind = 'collection' AND av_c.target_id = c.collection_id",
                    );
                    emitted.insert(AvuColl);
                }
                if has(CollAcls) {
                    parts.push(
                        "JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id",
                    );
                    emitted.insert(CollAcls);
                }
                if has(CollAclUser) {
                    parts.push("JOIN principals cau ON ca.principal_id = cau.principal_id");
                    emitted.insert(CollAclUser);
                }
                if has(Principals) {
                    parts.push("JOIN principals u ON c.owner_id = u.principal_id");
                    emitted.insert(Principals);
                }
                if has(UserZone) {
                    parts.push("JOIN zones uz ON u.zone_id = uz.zone_id");
                    emitted.insert(UserZone);
                }
                if has(AvuUser) {
                    parts.push(
                        "JOIN avus av_u ON av_u.target_kind = 'principal' AND av_u.target_id = u.principal_id",
                    );
                    emitted.insert(AvuUser);
                }
                if has(Zones) {
                    if has(Principals) {
                        parts.push("JOIN zones z ON u.zone_id = z.zone_id");
                    } else {
                        parts.push("JOIN zones z ON co.zone_id = z.zone_id");
                    }
                    emitted.insert(Zones);
                }
            }
            BaseTable::Resources => {
                parts.push("FROM resources res");
                emitted.insert(Resources);
                if has(AvuResc) {
                    parts.push(
                        "JOIN avus av_r ON av_r.target_kind = 'resource' AND av_r.target_id = res.resource_id",
                    );
                    emitted.insert(AvuResc);
                }
                if has(Zones) {
                    parts.push("JOIN zones z ON z.is_local = TRUE");
                    emitted.insert(Zones);
                }
            }
            BaseTable::Principals => {
                parts.push("FROM principals u");
                emitted.insert(Principals);
                if has(UserZone) {
                    parts.push("JOIN zones uz ON u.zone_id = uz.zone_id");
                    emitted.insert(UserZone);
                }
                if has(AvuUser) {
                    parts.push(
                        "JOIN avus av_u ON av_u.target_kind = 'principal' AND av_u.target_id = u.principal_id",
                    );
                    emitted.insert(AvuUser);
                }
                if has(Zones) {
                    parts.push("JOIN zones z ON u.zone_id = z.zone_id");
                    emitted.insert(Zones);
                }
            }
            BaseTable::Zones => {
                parts.push("FROM zones z");
                emitted.insert(Zones);
            }
        }

        let mut missing: Vec<TableRef> = self
            .tables
            .iter()
            .copied()
            .filter(|t| !emitted.contains(t))
            .collect();
        if !missing.is_empty() {
            missing.sort_by_key(|t| format!("{t:?}"));
            return Err(GenQueryError::SemanticError(format!(
                "cannot join disconnected tables {:?} from base table {:?}",
                missing, base
            )));
        }

        Ok(parts.join(" "))
    }

    fn emit_acl_predicate(&mut self, base: BaseTable, principal_id: Uuid) -> Option<String> {
        let min_level = PermissionLevel::ReadMetadata.as_i16();
        match base {
            BaseTable::DataObjects => {
                let p = self.push_param(SqlParam::Uuid(principal_id));
                let data_pred = if self.tables.contains(&TableRef::DataAcls) {
                    format!(
                        "d.owner_id = ${p}::uuid OR (da.permission_level >= {min_level} AND (da.principal_id = ${p}::uuid OR da.principal_id IN (SELECT pm.group_id FROM principal_memberships pm WHERE pm.member_id = ${p}::uuid)))"
                    )
                } else {
                    format!(
                        "d.owner_id = ${p}::uuid OR EXISTS (SELECT 1 FROM acls a_d WHERE a_d.target_kind = 'object' AND a_d.target_id = d.object_id AND a_d.permission_level >= {min_level} AND (a_d.principal_id = ${p}::uuid OR a_d.principal_id IN (SELECT pm.group_id FROM principal_memberships pm WHERE pm.member_id = ${p}::uuid)))"
                    )
                };
                if self.tables.contains(&TableRef::CollAcls) {
                    let coll_pred = format!(
                        "c.owner_id = ${p}::uuid OR (ca.permission_level >= {min_level} AND (ca.principal_id = ${p}::uuid OR ca.principal_id IN (SELECT pm.group_id FROM principal_memberships pm WHERE pm.member_id = ${p}::uuid)))"
                    );
                    Some(format!("({data_pred}) AND ({coll_pred})"))
                } else {
                    Some(data_pred)
                }
            }
            BaseTable::Collections => {
                let p = self.push_param(SqlParam::Uuid(principal_id));
                if self.tables.contains(&TableRef::CollAcls) {
                    Some(format!(
                        "c.owner_id = ${p}::uuid OR (ca.permission_level >= {min_level} AND (ca.principal_id = ${p}::uuid OR ca.principal_id IN (SELECT pm.group_id FROM principal_memberships pm WHERE pm.member_id = ${p}::uuid)))"
                    ))
                } else {
                    Some(format!(
                        "c.owner_id = ${p}::uuid OR EXISTS (SELECT 1 FROM acls a_c WHERE a_c.target_kind = 'collection' AND a_c.target_id = c.collection_id AND a_c.permission_level >= {min_level} AND (a_c.principal_id = ${p}::uuid OR a_c.principal_id IN (SELECT pm.group_id FROM principal_memberships pm WHERE pm.member_id = ${p}::uuid)))"
                    ))
                }
            }
            BaseTable::Resources | BaseTable::Principals | BaseTable::Zones => None,
        }
    }

    fn emit_select_expr(&mut self, expr: &SelectExpr) -> Result<String, GenQueryError> {
        match expr {
            SelectExpr::Column(c) => {
                let spec =
                    lookup_column(c).ok_or_else(|| GenQueryError::UnknownColumn(c.clone()))?;
                Ok(spec.sql_expr)
            }
            SelectExpr::Aggregate {
                func,
                distinct,
                arg,
            } => {
                let inner = match arg {
                    AggArg::Star => "*".to_string(),
                    AggArg::Expr(e) => {
                        let inner_sql = self.emit_select_expr(e)?;
                        if *distinct {
                            format!("DISTINCT {inner_sql}")
                        } else {
                            inner_sql
                        }
                    }
                };
                Ok(format!("{}({inner})", func.as_sql()))
            }
            SelectExpr::Cast { expr, target_type } => {
                let inner_sql = self.emit_select_expr(expr)?;
                Ok(format!("CAST({inner_sql} AS {})", target_type.as_pg_sql()))
            }
            SelectExpr::Literal(lit) => Ok(self.emit_untyped_literal(lit)),
        }
    }

    fn emit_bool_expr(&mut self, expr: &BoolExpr) -> Result<String, GenQueryError> {
        match expr {
            BoolExpr::Or(a, b) => {
                let left = self.emit_bool_expr(a)?;
                let right = self.emit_bool_expr(b)?;
                Ok(format!("({left} OR {right})"))
            }
            BoolExpr::And(a, b) => {
                let left = self.emit_bool_expr(a)?;
                let right = self.emit_bool_expr(b)?;
                Ok(format!("({left} AND {right})"))
            }
            BoolExpr::Not(inner) => {
                let inner_sql = self.emit_bool_expr(inner)?;
                Ok(format!("NOT ({inner_sql})"))
            }
            BoolExpr::Compare { left, op, right } => {
                let left_ty = self.infer_value_type(left)?;
                let right_ty = self.infer_value_type(right)?;
                let (l_sql, r_sql) = match (left, right) {
                    (ValueExpr::Literal(_), ValueExpr::Literal(_)) => (
                        self.emit_value_expr(left, None)?,
                        self.emit_value_expr(right, None)?,
                    ),
                    (ValueExpr::Literal(lit), _) if right_ty.is_some() => {
                        let r = self.emit_value_expr(right, None)?;
                        let l = self.emit_typed_literal(
                            lit,
                            right_ty.unwrap(),
                            &value_expr_name(right),
                        )?;
                        (l, r)
                    }
                    (_, ValueExpr::Literal(lit)) if left_ty.is_some() => {
                        let l = self.emit_value_expr(left, None)?;
                        let r = self.emit_typed_literal(
                            lit,
                            left_ty.unwrap(),
                            &value_expr_name(left),
                        )?;
                        (l, r)
                    }
                    _ => (
                        self.emit_value_expr(left, None)?,
                        self.emit_value_expr(right, None)?,
                    ),
                };
                Ok(format!("{l_sql} {} {r_sql}", op.as_sql()))
            }
            BoolExpr::Like {
                expr,
                pattern,
                negated,
            } => {
                let lhs = self.emit_value_expr(expr, None)?;
                let idx = self.push_param(SqlParam::Text(pattern.clone()));
                let op = if *negated { "NOT LIKE" } else { "LIKE" };
                Ok(format!("{lhs} {op} ${idx}"))
            }
            BoolExpr::In {
                expr,
                list,
                negated,
            } => {
                let lhs_ty = self.infer_value_type(expr)?.unwrap_or(ColumnType::Text);
                let col_name = value_expr_name(expr);
                let lhs = self.emit_value_expr(expr, None)?;
                let mut placeholders = Vec::with_capacity(list.len());
                for lit in list {
                    placeholders.push(self.emit_typed_literal(lit, lhs_ty, &col_name)?);
                }
                let op = if *negated { "NOT IN" } else { "IN" };
                Ok(format!("{lhs} {op} ({})", placeholders.join(", ")))
            }
            BoolExpr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let lhs_ty = self.infer_value_type(expr)?.unwrap_or(ColumnType::Text);
                let col_name = value_expr_name(expr);
                let lhs = self.emit_value_expr(expr, None)?;
                let low_sql = self.emit_typed_literal(low, lhs_ty, &col_name)?;
                let high_sql = self.emit_typed_literal(high, lhs_ty, &col_name)?;
                let op = if *negated { "NOT BETWEEN" } else { "BETWEEN" };
                Ok(format!("{lhs} {op} {low_sql} AND {high_sql}"))
            }
            BoolExpr::IsNull { expr, negated } => {
                let lhs = self.emit_value_expr(expr, None)?;
                if *negated {
                    Ok(format!("{lhs} IS NOT NULL"))
                } else {
                    Ok(format!("{lhs} IS NULL"))
                }
            }
        }
    }

    fn infer_value_type(&self, expr: &ValueExpr) -> Result<Option<ColumnType>, GenQueryError> {
        match expr {
            ValueExpr::Column(c) => {
                let spec =
                    lookup_column(c).ok_or_else(|| GenQueryError::UnknownColumn(c.clone()))?;
                Ok(Some(spec.col_type))
            }
            ValueExpr::Cast { target_type, .. } => Ok(Some(target_type.column_type())),
            ValueExpr::Literal(lit) => Ok(Some(match lit {
                Literal::Int(_) => ColumnType::BigInt,
                Literal::Float(_) => ColumnType::Float,
                Literal::Bool(_) => ColumnType::Bool,
                Literal::String(_) => ColumnType::Text,
            })),
        }
    }

    fn emit_value_expr(
        &mut self,
        expr: &ValueExpr,
        expected_type: Option<ColumnType>,
    ) -> Result<String, GenQueryError> {
        match expr {
            ValueExpr::Column(c) => {
                let spec =
                    lookup_column(c).ok_or_else(|| GenQueryError::UnknownColumn(c.clone()))?;
                Ok(spec.sql_expr)
            }
            ValueExpr::Cast { expr, target_type } => {
                let inner = self.emit_value_expr(expr, None)?;
                Ok(format!("CAST({inner} AS {})", target_type.as_pg_sql()))
            }
            ValueExpr::Literal(lit) => match expected_type {
                Some(ty) => self.emit_typed_literal(lit, ty, "<expr>"),
                None => Ok(self.emit_untyped_literal(lit)),
            },
        }
    }

    fn emit_untyped_literal(&mut self, lit: &Literal) -> String {
        match lit {
            Literal::String(s) => {
                let idx = self.push_param(SqlParam::Text(s.clone()));
                format!("${idx}")
            }
            Literal::Int(n) => {
                let idx = self.push_param(SqlParam::Int64(*n));
                format!("${idx}::bigint")
            }
            Literal::Float(f) => {
                let idx = self.push_param(SqlParam::Float64(*f));
                format!("${idx}::double precision")
            }
            Literal::Bool(b) => {
                let idx = self.push_param(SqlParam::Bool(*b));
                format!("${idx}::boolean")
            }
        }
    }

    fn emit_typed_literal(
        &mut self,
        lit: &Literal,
        target: ColumnType,
        column_name: &str,
    ) -> Result<String, GenQueryError> {
        match target {
            ColumnType::Text => {
                let val = match lit {
                    Literal::String(s) => s.clone(),
                    Literal::Int(n) => n.to_string(),
                    Literal::Float(f) => f.to_string(),
                    Literal::Bool(b) => b.to_string(),
                };
                let idx = self.push_param(SqlParam::Text(val));
                Ok(format!("${idx}"))
            }
            ColumnType::BigInt => {
                let n = match lit {
                    Literal::Int(v) => *v,
                    Literal::String(s) => {
                        s.trim()
                            .parse::<i64>()
                            .map_err(|_| GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "bigint",
                                value: s.clone(),
                            })?
                    }
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "bigint",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Int64(n));
                Ok(format!("${idx}::bigint"))
            }
            ColumnType::Int => {
                let n: i32 = match lit {
                    Literal::Int(v) => {
                        i32::try_from(*v).map_err(|_| GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "integer",
                            value: v.to_string(),
                        })?
                    }
                    Literal::String(s) => {
                        s.trim()
                            .parse::<i32>()
                            .map_err(|_| GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "integer",
                                value: s.clone(),
                            })?
                    }
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "integer",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Int64(n as i64));
                Ok(format!("${idx}::integer"))
            }
            ColumnType::SmallInt => {
                let n: i16 = match lit {
                    Literal::Int(v) => {
                        i16::try_from(*v).map_err(|_| GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "smallint",
                            value: v.to_string(),
                        })?
                    }
                    Literal::String(s) => {
                        s.trim()
                            .parse::<i16>()
                            .map_err(|_| GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "smallint",
                                value: s.clone(),
                            })?
                    }
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "smallint",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Int64(n as i64));
                Ok(format!("${idx}::smallint"))
            }
            ColumnType::Float => {
                let f = match lit {
                    Literal::Float(v) => {
                        if !v.is_finite() {
                            return Err(GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "finite double precision",
                                value: v.to_string(),
                            });
                        }
                        *v
                    }
                    Literal::Int(v) => *v as f64,
                    Literal::String(s) => {
                        let parsed = s.trim().parse::<f64>().map_err(|_| {
                            GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "double precision",
                                value: s.clone(),
                            }
                        })?;
                        if !parsed.is_finite() {
                            return Err(GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "finite double precision",
                                value: s.clone(),
                            });
                        }
                        parsed
                    }
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "double precision",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Float64(f));
                Ok(format!("${idx}::double precision"))
            }
            ColumnType::Bool => {
                let b = match lit {
                    Literal::Bool(v) => *v,
                    Literal::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "t" | "1" => true,
                        "false" | "f" | "0" => false,
                        _ => {
                            return Err(GenQueryError::InvalidLiteral {
                                column: column_name.to_string(),
                                expected: "boolean",
                                value: s.clone(),
                            })
                        }
                    },
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "boolean",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Bool(b));
                Ok(format!("${idx}::boolean"))
            }
            ColumnType::Uuid => {
                let u = match lit {
                    Literal::String(s) => {
                        Uuid::parse_str(s.trim()).map_err(|_| GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "uuid",
                            value: s.clone(),
                        })?
                    }
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "uuid",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Uuid(u));
                Ok(format!("${idx}::uuid"))
            }
            ColumnType::Timestamp => {
                let s = match lit {
                    Literal::String(s) => s.clone(),
                    other => {
                        return Err(GenQueryError::InvalidLiteral {
                            column: column_name.to_string(),
                            expected: "timestamptz",
                            value: format!("{other:?}"),
                        })
                    }
                };
                let idx = self.push_param(SqlParam::Text(s));
                Ok(format!("${idx}::timestamptz"))
            }
        }
    }
}

fn value_expr_name(expr: &ValueExpr) -> String {
    match expr {
        ValueExpr::Column(c) => c.clone(),
        ValueExpr::Cast { expr, .. } => value_expr_name(expr),
        ValueExpr::Literal(_) => "<literal>".into(),
    }
}
