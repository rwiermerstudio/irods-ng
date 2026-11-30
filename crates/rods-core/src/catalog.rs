//! Catalog domain values that are stored as text in PostgreSQL.
//!
//! The strings returned by `as_str` are the values the schema's `CHECK` constraints accept
//! (`migrations/0001_initial_schema.sql`); bind them instead of writing the literal by hand.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// `replicas.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaStatus {
    /// Being written; not yet confirmed by the mover.
    Intermediate,
    /// Another replica of the object is being written.
    WriteLocked,
    Good,
    Stale,
}

impl ReplicaStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            ReplicaStatus::Intermediate => "intermediate",
            ReplicaStatus::WriteLocked => "write_locked",
            ReplicaStatus::Good => "good",
            ReplicaStatus::Stale => "stale",
        }
    }

    /// iRODS `DATA_REPL_STATUS` (`0` stale, `1` good, `2` intermediate, `4` write locked).
    pub const fn irods_code(self) -> i32 {
        match self {
            ReplicaStatus::Stale => 0,
            ReplicaStatus::Good => 1,
            ReplicaStatus::Intermediate => 2,
            ReplicaStatus::WriteLocked => 4,
        }
    }
}

impl fmt::Display for ReplicaStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReplicaStatus {
    type Err = UnknownValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "intermediate" => Ok(ReplicaStatus::Intermediate),
            "write_locked" => Ok(ReplicaStatus::WriteLocked),
            "good" => Ok(ReplicaStatus::Good),
            "stale" => Ok(ReplicaStatus::Stale),
            other => Err(UnknownValue::new("replica status", other)),
        }
    }
}

/// `acls.target_kind`: what a permission is attached to. AVUs use the same values for
/// objects and collections (`avus.target_kind` also allows `resource` and `principal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Object,
    Collection,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            TargetKind::Object => "object",
            TargetKind::Collection => "collection",
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetKind {
    type Err = UnknownValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "object" => Ok(TargetKind::Object),
            "collection" => Ok(TargetKind::Collection),
            other => Err(UnknownValue::new("target kind", other)),
        }
    }
}

/// Stored as `TEXT`: encode and decode through `&str`, so a value outside the enum fails
/// to decode instead of being passed along.
#[cfg(feature = "sqlx")]
macro_rules! text_enum_sqlx {
    ($t:ty) => {
        impl sqlx::Type<sqlx::Postgres> for $t {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                <&str as sqlx::Type<sqlx::Postgres>>::type_info()
            }
            fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
                <&str as sqlx::Type<sqlx::Postgres>>::compatible(ty)
            }
        }
        impl<'q> sqlx::Encode<'q, sqlx::Postgres> for $t {
            fn encode_by_ref(
                &self,
                buf: &mut sqlx::postgres::PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                <&str as sqlx::Encode<sqlx::Postgres>>::encode_by_ref(&self.as_str(), buf)
            }
        }
        impl<'r> sqlx::Decode<'r, sqlx::Postgres> for $t {
            fn decode(
                value: sqlx::postgres::PgValueRef<'r>,
            ) -> Result<Self, sqlx::error::BoxDynError> {
                let s = <&str as sqlx::Decode<sqlx::Postgres>>::decode(value)?;
                Ok(s.parse()?)
            }
        }
    };
}
#[cfg(feature = "sqlx")]
text_enum_sqlx!(ReplicaStatus);
#[cfg(feature = "sqlx")]
text_enum_sqlx!(TargetKind);

/// A database or wire value that is not one of the enum's variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownValue {
    pub what: &'static str,
    pub value: String,
}

impl UnknownValue {
    fn new(what: &'static str, value: &str) -> Self {
        Self {
            what,
            value: value.to_string(),
        }
    }
}

impl fmt::Display for UnknownValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {}: {:?}", self.what, self.value)
    }
}

impl std::error::Error for UnknownValue {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replica_status_round_trips() {
        for s in [
            ReplicaStatus::Intermediate,
            ReplicaStatus::WriteLocked,
            ReplicaStatus::Good,
            ReplicaStatus::Stale,
        ] {
            assert_eq!(s.as_str().parse::<ReplicaStatus>().unwrap(), s);
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
        }
        assert!("ok".parse::<ReplicaStatus>().is_err());
    }

    #[test]
    fn target_kind_round_trips() {
        for k in [TargetKind::Object, TargetKind::Collection] {
            assert_eq!(k.as_str().parse::<TargetKind>().unwrap(), k);
        }
        assert!("resource".parse::<TargetKind>().is_err());
    }
}
