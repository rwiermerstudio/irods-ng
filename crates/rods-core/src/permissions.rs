use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// iRODS 5.x 10-level permission scale stored as `SMALLINT` in `acls.permission_level`.
#[repr(i16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PermissionLevel {
    Null = 0,
    ReadMetadata = 1020,
    ReadObject = 1050,
    CreateMetadata = 1060,
    ModifyMetadata = 1080,
    DeleteMetadata = 1090,
    CreateObject = 1100,
    ModifyObject = 1120,
    DeleteObject = 1130,
    Own = 1200,
}

impl PermissionLevel {
    /// All 10 canonical levels in ascending numeric order.
    pub const ALL: [PermissionLevel; 10] = [
        PermissionLevel::Null,
        PermissionLevel::ReadMetadata,
        PermissionLevel::ReadObject,
        PermissionLevel::CreateMetadata,
        PermissionLevel::ModifyMetadata,
        PermissionLevel::DeleteMetadata,
        PermissionLevel::CreateObject,
        PermissionLevel::ModifyObject,
        PermissionLevel::DeleteObject,
        PermissionLevel::Own,
    ];

    /// Parse a permission name (case-insensitive), supporting all 10 canonical iRODS 5.x
    /// names as well as standard aliases (`none`, `read`, `write`).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "null" | "none" => Ok(Self::Null),
            "read_metadata" => Ok(Self::ReadMetadata),
            "read_object" | "read" => Ok(Self::ReadObject),
            "create_metadata" => Ok(Self::CreateMetadata),
            "modify_metadata" => Ok(Self::ModifyMetadata),
            "delete_metadata" => Ok(Self::DeleteMetadata),
            "create_object" => Ok(Self::CreateObject),
            "modify_object" | "write" => Ok(Self::ModifyObject),
            "delete_object" => Ok(Self::DeleteObject),
            "own" => Ok(Self::Own),
            other => Err(format!("unknown permission level: '{other}'")),
        }
    }

    pub const fn as_i16(self) -> i16 {
        self as i16
    }

    pub const fn from_i16(v: i16) -> Option<Self> {
        match v {
            0 => Some(Self::Null),
            1020 => Some(Self::ReadMetadata),
            1050 => Some(Self::ReadObject),
            1060 => Some(Self::CreateMetadata),
            1080 => Some(Self::ModifyMetadata),
            1090 => Some(Self::DeleteMetadata),
            1100 => Some(Self::CreateObject),
            1120 => Some(Self::ModifyObject),
            1130 => Some(Self::DeleteObject),
            1200 => Some(Self::Own),
            _ => None,
        }
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::ReadMetadata => "read_metadata",
            Self::ReadObject => "read_object",
            Self::CreateMetadata => "create_metadata",
            Self::ModifyMetadata => "modify_metadata",
            Self::DeleteMetadata => "delete_metadata",
            Self::CreateObject => "create_object",
            Self::ModifyObject => "modify_object",
            Self::DeleteObject => "delete_object",
            Self::Own => "own",
        }
    }

    /// Generate a PostgreSQL `CASE` expression translating a `SMALLINT` permission column
    /// into its canonical iRODS 5.x permission name (used by GenQuery2 `*_ACCESS_NAME`).
    pub fn sql_case_expr(col_expr: &str) -> String {
        let mut out = format!("CASE {col_expr}");
        for level in Self::ALL {
            out.push_str(&format!(
                " WHEN {} THEN '{}'",
                level.as_i16(),
                level.canonical_name()
            ));
        }
        out.push_str(" ELSE 'unknown' END");
        out
    }
}

impl fmt::Display for PermissionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for PermissionLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ten_levels_roundtrip_name_and_i16() {
        let expected = [
            (0i16, "null", PermissionLevel::Null),
            (1020, "read_metadata", PermissionLevel::ReadMetadata),
            (1050, "read_object", PermissionLevel::ReadObject),
            (1060, "create_metadata", PermissionLevel::CreateMetadata),
            (1080, "modify_metadata", PermissionLevel::ModifyMetadata),
            (1090, "delete_metadata", PermissionLevel::DeleteMetadata),
            (1100, "create_object", PermissionLevel::CreateObject),
            (1120, "modify_object", PermissionLevel::ModifyObject),
            (1130, "delete_object", PermissionLevel::DeleteObject),
            (1200, "own", PermissionLevel::Own),
        ];

        assert_eq!(PermissionLevel::ALL.len(), 10);
        for (val, name, level) in expected {
            assert_eq!(level.as_i16(), val);
            assert_eq!(PermissionLevel::from_i16(val), Some(level));
            assert_eq!(level.canonical_name(), name);
            assert_eq!(level.to_string(), name);
            assert_eq!(PermissionLevel::parse(name), Ok(level));
            assert_eq!(
                PermissionLevel::parse(&name.to_ascii_uppercase()),
                Ok(level)
            );
        }

        assert_eq!(PermissionLevel::from_i16(999), None);
        assert_eq!(PermissionLevel::from_i16(-1), None);
    }

    #[test]
    fn aliases_and_invalid_names() {
        assert_eq!(PermissionLevel::parse("none"), Ok(PermissionLevel::Null));
        assert_eq!(PermissionLevel::parse("NONE"), Ok(PermissionLevel::Null));
        assert_eq!(
            PermissionLevel::parse("read"),
            Ok(PermissionLevel::ReadObject)
        );
        assert_eq!(
            PermissionLevel::parse(" Read "),
            Ok(PermissionLevel::ReadObject)
        );
        assert_eq!(
            PermissionLevel::parse("write"),
            Ok(PermissionLevel::ModifyObject)
        );
        assert_eq!(
            PermissionLevel::parse("WRITE"),
            Ok(PermissionLevel::ModifyObject)
        );
        assert!(PermissionLevel::parse("superadmin").is_err());
        assert!(PermissionLevel::parse("").is_err());
    }

    #[test]
    fn ordering_is_strictly_monotonic() {
        for pair in PermissionLevel::ALL.windows(2) {
            assert!(pair[0] < pair[1], "{:?} should be < {:?}", pair[0], pair[1]);
            assert!(pair[0].as_i16() < pair[1].as_i16());
        }
    }

    #[test]
    fn sql_case_expr_contains_all_levels() {
        let expr = PermissionLevel::sql_case_expr("da.permission_level");
        assert!(expr.starts_with("CASE da.permission_level"));
        assert!(expr.ends_with("ELSE 'unknown' END"));
        for level in PermissionLevel::ALL {
            let clause = format!("WHEN {} THEN '{}'", level.as_i16(), level.canonical_name());
            assert!(expr.contains(&clause), "missing clause: {clause}");
        }
    }
}
