use crate::catalog::ColumnType;

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub distinct: bool,
    pub select_list: Vec<SelectItem>,
    pub where_clause: Option<BoolExpr>,
    pub group_by: Vec<String>,
    pub order_by: Vec<OrderByItem>,
    pub offset: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SelectItem {
    pub expr: SelectExpr,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SelectExpr {
    Column(String),
    Aggregate {
        func: AggFunc,
        distinct: bool,
        arg: AggArg,
    },
    Cast {
        expr: Box<SelectExpr>,
        target_type: CastType,
    },
    Literal(Literal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    Count,
    Sum,
    Min,
    Max,
    Avg,
}

impl AggFunc {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Count => "COUNT",
            Self::Sum => "SUM",
            Self::Min => "MIN",
            Self::Max => "MAX",
            Self::Avg => "AVG",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AggArg {
    Star,
    Expr(Box<SelectExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastType {
    BigInt,
    Integer,
    SmallInt,
    Text,
    Varchar,
    DoublePrecision,
    Numeric,
    Boolean,
    Timestamptz,
}

impl CastType {
    pub fn as_pg_sql(self) -> &'static str {
        match self {
            Self::BigInt => "BIGINT",
            Self::Integer => "INTEGER",
            Self::SmallInt => "SMALLINT",
            Self::Text => "TEXT",
            Self::Varchar => "VARCHAR",
            Self::DoublePrecision => "DOUBLE PRECISION",
            Self::Numeric => "NUMERIC",
            Self::Boolean => "BOOLEAN",
            Self::Timestamptz => "TIMESTAMPTZ",
        }
    }

    pub fn column_type(self) -> ColumnType {
        match self {
            Self::BigInt => ColumnType::BigInt,
            Self::Integer => ColumnType::Int,
            Self::SmallInt => ColumnType::SmallInt,
            Self::Text | Self::Varchar => ColumnType::Text,
            Self::DoublePrecision | Self::Numeric => ColumnType::Float,
            Self::Boolean => ColumnType::Bool,
            Self::Timestamptz => ColumnType::Timestamp,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ValueExpr {
    Column(String),
    Literal(Literal),
    Cast {
        expr: Box<ValueExpr>,
        target_type: CastType,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CompareOp {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Ne => "<>",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoolExpr {
    Or(Box<BoolExpr>, Box<BoolExpr>),
    And(Box<BoolExpr>, Box<BoolExpr>),
    Not(Box<BoolExpr>),
    Compare {
        left: ValueExpr,
        op: CompareOp,
        right: ValueExpr,
    },
    Like {
        expr: ValueExpr,
        pattern: String,
        negated: bool,
    },
    In {
        expr: ValueExpr,
        list: Vec<Literal>,
        negated: bool,
    },
    Between {
        expr: ValueExpr,
        low: Literal,
        high: Literal,
        negated: bool,
    },
    IsNull {
        expr: ValueExpr,
        negated: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderDir {
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrderByItem {
    pub expr: SelectExpr,
    pub dir: OrderDir,
}
