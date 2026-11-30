use crate::ast::*;
use crate::lexer::{Token, TokenKind};
use crate::GenQueryError;

pub fn parse(tokens: &[Token]) -> Result<Query, GenQueryError> {
    let mut p = Parser { tokens, pos: 0 };
    let q = p.parse_query()?;
    if !matches!(p.peek().kind, TokenKind::Eof) {
        return Err(GenQueryError::ParseError {
            pos: p.peek().pos,
            message: format!("unexpected trailing token: {:?}", p.peek().kind),
        });
    }
    Ok(q)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_next(&self) -> &Token {
        &self.tokens[(self.pos + 1).min(self.tokens.len() - 1)]
    }

    fn advance(&mut self) -> &Token {
        let tok = &self.tokens[self.pos.min(self.tokens.len() - 1)];
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<(), GenQueryError> {
        let tok = self.peek();
        if tok.kind == expected {
            self.advance();
            Ok(())
        } else {
            Err(GenQueryError::ParseError {
                pos: tok.pos,
                message: format!("expected {:?}, found {:?}", expected, tok.kind),
            })
        }
    }

    fn parse_query(&mut self) -> Result<Query, GenQueryError> {
        self.expect(TokenKind::Select)?;

        let distinct = if self.peek().kind == TokenKind::Distinct {
            self.advance();
            true
        } else {
            false
        };

        let mut select_list = Vec::new();
        loop {
            let expr = self.parse_select_expr()?;
            let label = format_select_label(&expr);
            select_list.push(SelectItem { expr, label });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }

        if select_list.is_empty() {
            return Err(GenQueryError::ParseError {
                pos: self.peek().pos,
                message: "SELECT list cannot be empty".into(),
            });
        }

        let where_clause = if self.peek().kind == TokenKind::Where {
            self.advance();
            Some(self.parse_or_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.peek().kind == TokenKind::Group {
            self.advance();
            self.expect(TokenKind::By)?;
            loop {
                let col = self.parse_ident()?;
                group_by.push(col);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
        }

        let mut order_by = Vec::new();
        if self.peek().kind == TokenKind::Order {
            self.advance();
            self.expect(TokenKind::By)?;
            loop {
                let expr = self.parse_select_expr()?;
                let dir = match self.peek().kind {
                    TokenKind::Asc => {
                        self.advance();
                        OrderDir::Asc
                    }
                    TokenKind::Desc => {
                        self.advance();
                        OrderDir::Desc
                    }
                    _ => OrderDir::Asc,
                };
                order_by.push(OrderByItem { expr, dir });
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
        }

        // OFFSET / LIMIT / FETCH FIRST|NEXT N ROW|ROWS ONLY (in any valid SQL order)
        let mut offset: Option<i64> = None;
        let mut limit: Option<i64> = None;

        loop {
            match self.peek().kind {
                TokenKind::Offset => {
                    if offset.is_some() {
                        return Err(GenQueryError::ParseError {
                            pos: self.peek().pos,
                            message: "duplicate OFFSET clause".into(),
                        });
                    }
                    self.advance();
                    offset = Some(self.parse_non_negative_int("OFFSET")?);
                    // Optional SQL-standard ROW/ROWS keyword after OFFSET N
                    if matches!(self.peek().kind, TokenKind::Row | TokenKind::Rows) {
                        self.advance();
                    }
                }
                TokenKind::Limit => {
                    if limit.is_some() {
                        return Err(GenQueryError::ParseError {
                            pos: self.peek().pos,
                            message: "duplicate LIMIT/FETCH clause".into(),
                        });
                    }
                    self.advance();
                    limit = Some(self.parse_non_negative_int("LIMIT")?);
                }
                TokenKind::Fetch => {
                    if limit.is_some() {
                        return Err(GenQueryError::ParseError {
                            pos: self.peek().pos,
                            message: "duplicate LIMIT/FETCH clause".into(),
                        });
                    }
                    self.advance();
                    match self.peek().kind {
                        TokenKind::First | TokenKind::Next => {
                            self.advance();
                        }
                        _ => {
                            return Err(GenQueryError::ParseError {
                                pos: self.peek().pos,
                                message: "expected FIRST or NEXT after FETCH".into(),
                            });
                        }
                    }
                    limit = Some(self.parse_non_negative_int("FETCH")?);
                    match self.peek().kind {
                        TokenKind::Row | TokenKind::Rows => {
                            self.advance();
                        }
                        _ => {
                            return Err(GenQueryError::ParseError {
                                pos: self.peek().pos,
                                message: "expected ROW or ROWS in FETCH clause".into(),
                            });
                        }
                    }
                    self.expect(TokenKind::Only)?;
                }
                _ => break,
            }
        }

        Ok(Query {
            distinct,
            select_list,
            where_clause,
            group_by,
            order_by,
            offset,
            limit,
        })
    }

    fn parse_non_negative_int(&mut self, clause: &str) -> Result<i64, GenQueryError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::IntLit(n) if n >= 0 => {
                self.advance();
                Ok(n)
            }
            _ => Err(GenQueryError::ParseError {
                pos: tok.pos,
                message: format!("expected non-negative integer for {clause}"),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, GenQueryError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                Ok(s)
            }
            _ => Err(GenQueryError::ParseError {
                pos: tok.pos,
                message: format!("expected column identifier, found {:?}", tok.kind),
            }),
        }
    }

    fn parse_select_expr(&mut self) -> Result<SelectExpr, GenQueryError> {
        self.parse_select_expr_inner(true)
    }

    fn parse_select_expr_inner(
        &mut self,
        allow_aggregate: bool,
    ) -> Result<SelectExpr, GenQueryError> {
        match &self.peek().kind {
            TokenKind::Count
            | TokenKind::Sum
            | TokenKind::Min
            | TokenKind::Max
            | TokenKind::Avg => {
                if !allow_aggregate {
                    return Err(GenQueryError::ParseError {
                        pos: self.peek().pos,
                        message: "nested aggregate function calls are not allowed".into(),
                    });
                }
                self.parse_aggregate()
            }
            TokenKind::Cast => {
                self.advance();
                self.expect(TokenKind::LParen)?;
                let inner = self.parse_select_expr_inner(allow_aggregate)?;
                self.expect(TokenKind::As)?;
                let target_type = self.parse_cast_type()?;
                self.expect(TokenKind::RParen)?;
                Ok(SelectExpr::Cast {
                    expr: Box::new(inner),
                    target_type,
                })
            }
            TokenKind::Ident(_) => {
                let col = self.parse_ident()?;
                Ok(SelectExpr::Column(col))
            }
            TokenKind::StringLit(_)
            | TokenKind::IntLit(_)
            | TokenKind::FloatLit(_)
            | TokenKind::Minus
            | TokenKind::True
            | TokenKind::False => {
                let lit = self.parse_literal()?;
                Ok(SelectExpr::Literal(lit))
            }
            _ => Err(GenQueryError::ParseError {
                pos: self.peek().pos,
                message: format!(
                    "unexpected token in SELECT expression: {:?}",
                    self.peek().kind
                ),
            }),
        }
    }

    fn parse_aggregate(&mut self) -> Result<SelectExpr, GenQueryError> {
        let tok = self.advance().clone();
        let func = match tok.kind {
            TokenKind::Count => AggFunc::Count,
            TokenKind::Sum => AggFunc::Sum,
            TokenKind::Min => AggFunc::Min,
            TokenKind::Max => AggFunc::Max,
            TokenKind::Avg => AggFunc::Avg,
            _ => unreachable!(),
        };
        self.expect(TokenKind::LParen)?;
        if self.peek().kind == TokenKind::Star {
            if func != AggFunc::Count {
                return Err(GenQueryError::ParseError {
                    pos: self.peek().pos,
                    message: format!("'*' is only allowed inside COUNT(*), not {}", func.as_sql()),
                });
            }
            self.advance();
            self.expect(TokenKind::RParen)?;
            return Ok(SelectExpr::Aggregate {
                func,
                distinct: false,
                arg: AggArg::Star,
            });
        }

        let distinct = if self.peek().kind == TokenKind::Distinct {
            self.advance();
            true
        } else {
            false
        };

        let inner = self.parse_select_expr_inner(false)?;
        self.expect(TokenKind::RParen)?;
        Ok(SelectExpr::Aggregate {
            func,
            distinct,
            arg: AggArg::Expr(Box::new(inner)),
        })
    }

    fn parse_cast_type(&mut self) -> Result<CastType, GenQueryError> {
        let tok = self.peek().clone();
        let name = match tok.kind {
            TokenKind::Ident(ref s) => {
                self.advance();
                s.clone()
            }
            _ => {
                return Err(GenQueryError::ParseError {
                    pos: tok.pos,
                    message: format!("expected type name in CAST, found {:?}", tok.kind),
                });
            }
        };

        match name.as_str() {
            "BIGINT" | "INT8" => Ok(CastType::BigInt),
            "INT" | "INTEGER" | "INT4" => Ok(CastType::Integer),
            "SMALLINT" | "INT2" => Ok(CastType::SmallInt),
            "TEXT" => Ok(CastType::Text),
            "VARCHAR" => Ok(CastType::Varchar),
            "DOUBLE" => {
                // Expect PRECISION
                if let TokenKind::Ident(ref next) = self.peek().kind {
                    if next == "PRECISION" {
                        self.advance();
                        return Ok(CastType::DoublePrecision);
                    }
                }
                Err(GenQueryError::UnsupportedCastType(name))
            }
            "FLOAT8" => Ok(CastType::DoublePrecision),
            "NUMERIC" | "DECIMAL" => Ok(CastType::Numeric),
            "BOOLEAN" | "BOOL" => Ok(CastType::Boolean),
            "TIMESTAMPTZ" | "TIMESTAMP" => Ok(CastType::Timestamptz),
            _ => Err(GenQueryError::UnsupportedCastType(name)),
        }
    }

    // Precedence: OR < AND < NOT < primary/comparison
    fn parse_or_expr(&mut self) -> Result<BoolExpr, GenQueryError> {
        let mut left = self.parse_and_expr()?;
        while self.peek().kind == TokenKind::Or {
            self.advance();
            let right = self.parse_and_expr()?;
            left = BoolExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and_expr(&mut self) -> Result<BoolExpr, GenQueryError> {
        let mut left = self.parse_not_expr()?;
        while self.peek().kind == TokenKind::And {
            self.advance();
            let right = self.parse_not_expr()?;
            left = BoolExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not_expr(&mut self) -> Result<BoolExpr, GenQueryError> {
        if self.peek().kind == TokenKind::Not {
            self.advance();
            let inner = self.parse_not_expr()?;
            Ok(BoolExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary_bool()
        }
    }

    fn parse_primary_bool(&mut self) -> Result<BoolExpr, GenQueryError> {
        if self.peek().kind == TokenKind::LParen {
            self.advance();
            let inner = self.parse_or_expr()?;
            self.expect(TokenKind::RParen)?;
            return Ok(inner);
        }

        let left = self.parse_value_expr()?;

        // IS [NOT] NULL
        if self.peek().kind == TokenKind::Is {
            self.advance();
            let negated = if self.peek().kind == TokenKind::Not {
                self.advance();
                true
            } else {
                false
            };
            self.expect(TokenKind::Null)?;
            return Ok(BoolExpr::IsNull {
                expr: left,
                negated,
            });
        }

        // NOT LIKE / NOT IN / NOT BETWEEN
        if self.peek().kind == TokenKind::Not {
            let next_kind = &self.peek_next().kind;
            match next_kind {
                TokenKind::Like => {
                    self.advance(); // NOT
                    self.advance(); // LIKE
                    let pat = self.parse_string_literal("NOT LIKE")?;
                    return Ok(BoolExpr::Like {
                        expr: left,
                        pattern: pat,
                        negated: true,
                    });
                }
                TokenKind::In => {
                    self.advance(); // NOT
                    self.advance(); // IN
                    let list = self.parse_in_list()?;
                    return Ok(BoolExpr::In {
                        expr: left,
                        list,
                        negated: true,
                    });
                }
                TokenKind::Between => {
                    self.advance(); // NOT
                    self.advance(); // BETWEEN
                    let low = self.parse_literal()?;
                    self.expect(TokenKind::And)?;
                    let high = self.parse_literal()?;
                    return Ok(BoolExpr::Between {
                        expr: left,
                        low,
                        high,
                        negated: true,
                    });
                }
                _ => {
                    return Err(GenQueryError::ParseError {
                        pos: self.peek().pos,
                        message: "expected LIKE, IN, or BETWEEN after NOT".into(),
                    });
                }
            }
        }

        // LIKE
        if self.peek().kind == TokenKind::Like {
            self.advance();
            let pat = self.parse_string_literal("LIKE")?;
            return Ok(BoolExpr::Like {
                expr: left,
                pattern: pat,
                negated: false,
            });
        }

        // IN (...)
        if self.peek().kind == TokenKind::In {
            self.advance();
            let list = self.parse_in_list()?;
            return Ok(BoolExpr::In {
                expr: left,
                list,
                negated: false,
            });
        }

        // BETWEEN low AND high
        if self.peek().kind == TokenKind::Between {
            self.advance();
            let low = self.parse_literal()?;
            self.expect(TokenKind::And)?;
            let high = self.parse_literal()?;
            return Ok(BoolExpr::Between {
                expr: left,
                low,
                high,
                negated: false,
            });
        }

        // Comparison operators
        let op = match self.peek().kind {
            TokenKind::Eq => CompareOp::Eq,
            TokenKind::Ne => CompareOp::Ne,
            TokenKind::Lt => CompareOp::Lt,
            TokenKind::Le => CompareOp::Le,
            TokenKind::Gt => CompareOp::Gt,
            TokenKind::Ge => CompareOp::Ge,
            _ => {
                return Err(GenQueryError::ParseError {
                    pos: self.peek().pos,
                    message: format!("expected comparison operator, found {:?}", self.peek().kind),
                });
            }
        };
        self.advance();
        let right = self.parse_value_expr()?;
        Ok(BoolExpr::Compare { left, op, right })
    }

    fn parse_in_list(&mut self) -> Result<Vec<Literal>, GenQueryError> {
        self.expect(TokenKind::LParen)?;
        let mut list = Vec::new();
        loop {
            list.push(self.parse_literal()?);
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        if list.is_empty() {
            return Err(GenQueryError::ParseError {
                pos: self.peek().pos,
                message: "IN list cannot be empty".into(),
            });
        }
        Ok(list)
    }

    fn parse_string_literal(&mut self, ctx: &str) -> Result<String, GenQueryError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::StringLit(s) => {
                self.advance();
                Ok(s)
            }
            _ => Err(GenQueryError::ParseError {
                pos: tok.pos,
                message: format!("expected string literal for {ctx}"),
            }),
        }
    }

    fn parse_value_expr(&mut self) -> Result<ValueExpr, GenQueryError> {
        match &self.peek().kind {
            TokenKind::Cast => {
                self.advance();
                self.expect(TokenKind::LParen)?;
                let inner = self.parse_value_expr()?;
                self.expect(TokenKind::As)?;
                let target_type = self.parse_cast_type()?;
                self.expect(TokenKind::RParen)?;
                Ok(ValueExpr::Cast {
                    expr: Box::new(inner),
                    target_type,
                })
            }
            TokenKind::Ident(_) => Ok(ValueExpr::Column(self.parse_ident()?)),
            TokenKind::StringLit(_)
            | TokenKind::IntLit(_)
            | TokenKind::FloatLit(_)
            | TokenKind::Minus
            | TokenKind::True
            | TokenKind::False => Ok(ValueExpr::Literal(self.parse_literal()?)),
            _ => Err(GenQueryError::ParseError {
                pos: self.peek().pos,
                message: format!(
                    "expected column, literal, or CAST, found {:?}",
                    self.peek().kind
                ),
            }),
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, GenQueryError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::StringLit(s) => {
                self.advance();
                Ok(Literal::String(s))
            }
            TokenKind::IntLit(n) => {
                self.advance();
                Ok(Literal::Int(n))
            }
            TokenKind::FloatLit(f) => {
                self.advance();
                Ok(Literal::Float(f))
            }
            TokenKind::Minus => {
                self.advance();
                let next = self.peek().clone();
                match next.kind {
                    TokenKind::IntLit(n) => {
                        self.advance();
                        Ok(Literal::Int(-n))
                    }
                    TokenKind::FloatLit(f) => {
                        self.advance();
                        Ok(Literal::Float(-f))
                    }
                    _ => Err(GenQueryError::ParseError {
                        pos: next.pos,
                        message: "expected number after '-'".into(),
                    }),
                }
            }
            TokenKind::True => {
                self.advance();
                Ok(Literal::Bool(true))
            }
            TokenKind::False => {
                self.advance();
                Ok(Literal::Bool(false))
            }
            _ => Err(GenQueryError::ParseError {
                pos: tok.pos,
                message: format!("expected literal, found {:?}", tok.kind),
            }),
        }
    }
}

fn format_select_label(expr: &SelectExpr) -> String {
    match expr {
        SelectExpr::Column(c) => c.clone(),
        SelectExpr::Aggregate {
            func,
            distinct,
            arg,
        } => {
            let inner = match arg {
                AggArg::Star => "*".to_string(),
                AggArg::Expr(e) => {
                    if *distinct {
                        format!("DISTINCT {}", format_select_label(e))
                    } else {
                        format_select_label(e)
                    }
                }
            };
            format!("{}({})", func.as_sql(), inner)
        }
        SelectExpr::Cast { expr, target_type } => {
            format!(
                "CAST({} AS {})",
                format_select_label(expr),
                target_type.as_pg_sql()
            )
        }
        SelectExpr::Literal(lit) => match lit {
            Literal::String(s) => format!("'{s}'"),
            Literal::Int(n) => n.to_string(),
            Literal::Float(f) => f.to_string(),
            Literal::Bool(b) => b.to_string(),
        },
    }
}
