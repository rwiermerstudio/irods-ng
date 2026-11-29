use rods_core::PermissionLevel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    Text,
    BigInt,
    Int,
    SmallInt,
    Float,
    Uuid,
    Timestamp,
    Bool,
}

/// Logical table/alias dependencies required to evaluate a GenQuery2 column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableRef {
    DataObjects,
    Replicas,
    Collections,
    CollParent,
    CollOwner,
    CollOwnerZone,
    DataOwner,
    DataOwnerZone,
    Resources,
    Principals,
    UserZone,
    Zones,
    AvuData,
    AvuColl,
    AvuResc,
    AvuUser,
    DataAcls,
    DataAclUser,
    CollAcls,
    CollAclUser,
}

#[derive(Debug, Clone)]
pub struct ColumnSpec {
    pub name: &'static str,
    pub sql_expr: String,
    pub col_type: ColumnType,
    pub requires: &'static [TableRef],
}

pub const ALL_COLUMN_NAMES: &[&str] = &[
    // COLL_*
    "COLL_ID",
    "COLL_NAME",
    "COLL_PARENT_NAME",
    "COLL_OWNER_NAME",
    "COLL_OWNER_ZONE",
    "COLL_CREATE_TIME",
    "COLL_MODIFY_TIME",
    // DATA_*
    "DATA_ID",
    "DATA_NAME",
    "DATA_SIZE",
    "DATA_CHECKSUM",
    "DATA_REPL_NUM",
    "DATA_REPL_STATUS",
    "DATA_PATH",
    "DATA_OWNER_NAME",
    "DATA_OWNER_ZONE",
    "DATA_CREATE_TIME",
    "DATA_MODIFY_TIME",
    "DATA_RESC_NAME",
    "DATA_RESC_ID",
    "DATA_COLL_ID",
    // RESC_*
    "RESC_ID",
    "RESC_NAME",
    "RESC_TYPE_NAME",
    "RESC_LOC",
    "RESC_VAULT_PATH",
    "RESC_STATUS",
    "RESC_PARENT",
    "RESC_CREATE_TIME",
    "RESC_CONTEXT",
    // USER_*
    "USER_ID",
    "USER_NAME",
    "USER_TYPE",
    "USER_ZONE",
    "USER_CREATE_TIME",
    // ZONE_*
    "ZONE_ID",
    "ZONE_NAME",
    "ZONE_TYPE",
    // META_DATA_*
    "META_DATA_ATTR_NAME",
    "META_DATA_ATTR_VALUE",
    "META_DATA_ATTR_UNITS",
    // META_COLL_*
    "META_COLL_ATTR_NAME",
    "META_COLL_ATTR_VALUE",
    "META_COLL_ATTR_UNITS",
    // META_RESC_*
    "META_RESC_ATTR_NAME",
    "META_RESC_ATTR_VALUE",
    "META_RESC_ATTR_UNITS",
    // META_USER_*
    "META_USER_ATTR_NAME",
    "META_USER_ATTR_VALUE",
    "META_USER_ATTR_UNITS",
    // DATA_ACCESS_*
    "DATA_ACCESS_NAME",
    "DATA_ACCESS_TYPE",
    "DATA_ACCESS_USER_ID",
    "DATA_ACCESS_USER_NAME",
    // COLL_ACCESS_*
    "COLL_ACCESS_NAME",
    "COLL_ACCESS_TYPE",
    "COLL_ACCESS_USER_ID",
    "COLL_ACCESS_USER_NAME",
];

pub fn lookup_column(name: &str) -> Option<ColumnSpec> {
    use ColumnType::*;
    use TableRef::*;

    let upper = name.to_ascii_uppercase();
    let spec = match upper.as_str() {
        // --- COLL_* ---
        "COLL_ID" => ColumnSpec {
            name: "COLL_ID",
            sql_expr: "c.collection_id".into(),
            col_type: Uuid,
            requires: &[Collections],
        },
        "COLL_NAME" => ColumnSpec {
            name: "COLL_NAME",
            sql_expr: "c.path".into(),
            col_type: Text,
            requires: &[Collections],
        },
        "COLL_PARENT_NAME" => ColumnSpec {
            name: "COLL_PARENT_NAME",
            sql_expr: "cp.path".into(),
            col_type: Text,
            requires: &[Collections, CollParent],
        },
        "COLL_OWNER_NAME" => ColumnSpec {
            name: "COLL_OWNER_NAME",
            sql_expr: "co.name".into(),
            col_type: Text,
            requires: &[Collections, CollOwner],
        },
        "COLL_OWNER_ZONE" => ColumnSpec {
            name: "COLL_OWNER_ZONE",
            sql_expr: "coz.name".into(),
            col_type: Text,
            requires: &[Collections, CollOwner, CollOwnerZone],
        },
        "COLL_CREATE_TIME" => ColumnSpec {
            name: "COLL_CREATE_TIME",
            sql_expr: "c.created_at".into(),
            col_type: Timestamp,
            requires: &[Collections],
        },
        "COLL_MODIFY_TIME" => ColumnSpec {
            name: "COLL_MODIFY_TIME",
            sql_expr: "c.modified_at".into(),
            col_type: Timestamp,
            requires: &[Collections],
        },

        // --- DATA_* ---
        "DATA_ID" => ColumnSpec {
            name: "DATA_ID",
            sql_expr: "d.object_id".into(),
            col_type: Uuid,
            requires: &[DataObjects],
        },
        "DATA_NAME" => ColumnSpec {
            name: "DATA_NAME",
            sql_expr: "d.name".into(),
            col_type: Text,
            requires: &[DataObjects],
        },
        "DATA_SIZE" => ColumnSpec {
            name: "DATA_SIZE",
            sql_expr: "r.size_bytes".into(),
            col_type: BigInt,
            requires: &[DataObjects, Replicas],
        },
        "DATA_CHECKSUM" => ColumnSpec {
            name: "DATA_CHECKSUM",
            sql_expr: "r.checksum".into(),
            col_type: Text,
            requires: &[DataObjects, Replicas],
        },
        "DATA_REPL_NUM" => ColumnSpec {
            name: "DATA_REPL_NUM",
            sql_expr: "r.replica_num".into(),
            col_type: Int,
            requires: &[DataObjects, Replicas],
        },
        "DATA_REPL_STATUS" => ColumnSpec {
            name: "DATA_REPL_STATUS",
            sql_expr: "r.status".into(),
            col_type: Text,
            requires: &[DataObjects, Replicas],
        },
        "DATA_PATH" => ColumnSpec {
            name: "DATA_PATH",
            sql_expr: "r.physical_path".into(),
            col_type: Text,
            requires: &[DataObjects, Replicas],
        },
        "DATA_OWNER_NAME" => ColumnSpec {
            name: "DATA_OWNER_NAME",
            sql_expr: "do_u.name".into(),
            col_type: Text,
            requires: &[DataObjects, DataOwner],
        },
        "DATA_OWNER_ZONE" => ColumnSpec {
            name: "DATA_OWNER_ZONE",
            sql_expr: "do_z.name".into(),
            col_type: Text,
            requires: &[DataObjects, DataOwner, DataOwnerZone],
        },
        "DATA_CREATE_TIME" => ColumnSpec {
            name: "DATA_CREATE_TIME",
            sql_expr: "d.created_at".into(),
            col_type: Timestamp,
            requires: &[DataObjects],
        },
        "DATA_MODIFY_TIME" => ColumnSpec {
            name: "DATA_MODIFY_TIME",
            sql_expr: "d.modified_at".into(),
            col_type: Timestamp,
            requires: &[DataObjects],
        },
        "DATA_RESC_NAME" => ColumnSpec {
            name: "DATA_RESC_NAME",
            sql_expr: "res.name".into(),
            col_type: Text,
            requires: &[DataObjects, Replicas, Resources],
        },
        "DATA_RESC_ID" => ColumnSpec {
            name: "DATA_RESC_ID",
            sql_expr: "r.resource_id".into(),
            col_type: Uuid,
            requires: &[DataObjects, Replicas],
        },
        "DATA_COLL_ID" => ColumnSpec {
            name: "DATA_COLL_ID",
            sql_expr: "d.collection_id".into(),
            col_type: Uuid,
            requires: &[DataObjects],
        },

        // --- RESC_* ---
        "RESC_ID" => ColumnSpec {
            name: "RESC_ID",
            sql_expr: "res.resource_id".into(),
            col_type: Uuid,
            requires: &[Resources],
        },
        "RESC_NAME" => ColumnSpec {
            name: "RESC_NAME",
            sql_expr: "res.name".into(),
            col_type: Text,
            requires: &[Resources],
        },
        "RESC_TYPE_NAME" => ColumnSpec {
            name: "RESC_TYPE_NAME",
            sql_expr: "res.kind".into(),
            col_type: Text,
            requires: &[Resources],
        },
        "RESC_LOC" => ColumnSpec {
            name: "RESC_LOC",
            sql_expr: "res.mover_url".into(),
            col_type: Text,
            requires: &[Resources],
        },
        "RESC_VAULT_PATH" => ColumnSpec {
            name: "RESC_VAULT_PATH",
            sql_expr: "res.vault_path".into(),
            col_type: Text,
            requires: &[Resources],
        },
        "RESC_STATUS" => ColumnSpec {
            name: "RESC_STATUS",
            sql_expr: "res.status".into(),
            col_type: Text,
            requires: &[Resources],
        },
        "RESC_PARENT" => ColumnSpec {
            name: "RESC_PARENT",
            sql_expr: "res.parent_id".into(),
            col_type: Uuid,
            requires: &[Resources],
        },
        "RESC_CREATE_TIME" => ColumnSpec {
            name: "RESC_CREATE_TIME",
            sql_expr: "res.created_at".into(),
            col_type: Timestamp,
            requires: &[Resources],
        },
        "RESC_CONTEXT" => ColumnSpec {
            name: "RESC_CONTEXT",
            sql_expr: "res.context::text".into(),
            col_type: Text,
            requires: &[Resources],
        },

        // --- USER_* ---
        "USER_ID" => ColumnSpec {
            name: "USER_ID",
            sql_expr: "u.principal_id".into(),
            col_type: Uuid,
            requires: &[Principals],
        },
        "USER_NAME" => ColumnSpec {
            name: "USER_NAME",
            sql_expr: "u.name".into(),
            col_type: Text,
            requires: &[Principals],
        },
        "USER_TYPE" => ColumnSpec {
            name: "USER_TYPE",
            // iRODS spelling, as GenQuery1 reports it.
            sql_expr: "(CASE u.kind WHEN 'admin' THEN 'rodsadmin' WHEN 'group' THEN 'rodsgroup' ELSE 'rodsuser' END)".into(),
            col_type: Text,
            requires: &[Principals],
        },
        "USER_ZONE" => ColumnSpec {
            name: "USER_ZONE",
            sql_expr: "uz.name".into(),
            col_type: Text,
            requires: &[Principals, UserZone],
        },
        "USER_CREATE_TIME" => ColumnSpec {
            name: "USER_CREATE_TIME",
            sql_expr: "u.created_at".into(),
            col_type: Timestamp,
            requires: &[Principals],
        },

        // --- ZONE_* ---
        "ZONE_ID" => ColumnSpec {
            name: "ZONE_ID",
            sql_expr: "z.zone_id".into(),
            col_type: Uuid,
            requires: &[Zones],
        },
        "ZONE_NAME" => ColumnSpec {
            name: "ZONE_NAME",
            sql_expr: "z.name".into(),
            col_type: Text,
            requires: &[Zones],
        },
        "ZONE_TYPE" => ColumnSpec {
            name: "ZONE_TYPE",
            sql_expr: "CASE WHEN z.is_local THEN 'local' ELSE 'remote' END".into(),
            col_type: Text,
            requires: &[Zones],
        },

        // --- META_DATA_* (alias av_d) ---
        "META_DATA_ATTR_NAME" => ColumnSpec {
            name: "META_DATA_ATTR_NAME",
            sql_expr: "av_d.attribute".into(),
            col_type: Text,
            requires: &[DataObjects, AvuData],
        },
        "META_DATA_ATTR_VALUE" => ColumnSpec {
            name: "META_DATA_ATTR_VALUE",
            sql_expr: "av_d.value".into(),
            col_type: Text,
            requires: &[DataObjects, AvuData],
        },
        "META_DATA_ATTR_UNITS" => ColumnSpec {
            name: "META_DATA_ATTR_UNITS",
            sql_expr: "av_d.unit".into(),
            col_type: Text,
            requires: &[DataObjects, AvuData],
        },

        // --- META_COLL_* (alias av_c) ---
        "META_COLL_ATTR_NAME" => ColumnSpec {
            name: "META_COLL_ATTR_NAME",
            sql_expr: "av_c.attribute".into(),
            col_type: Text,
            requires: &[Collections, AvuColl],
        },
        "META_COLL_ATTR_VALUE" => ColumnSpec {
            name: "META_COLL_ATTR_VALUE",
            sql_expr: "av_c.value".into(),
            col_type: Text,
            requires: &[Collections, AvuColl],
        },
        "META_COLL_ATTR_UNITS" => ColumnSpec {
            name: "META_COLL_ATTR_UNITS",
            sql_expr: "av_c.unit".into(),
            col_type: Text,
            requires: &[Collections, AvuColl],
        },

        // --- META_RESC_* (alias av_r) ---
        "META_RESC_ATTR_NAME" => ColumnSpec {
            name: "META_RESC_ATTR_NAME",
            sql_expr: "av_r.attribute".into(),
            col_type: Text,
            requires: &[Resources, AvuResc],
        },
        "META_RESC_ATTR_VALUE" => ColumnSpec {
            name: "META_RESC_ATTR_VALUE",
            sql_expr: "av_r.value".into(),
            col_type: Text,
            requires: &[Resources, AvuResc],
        },
        "META_RESC_ATTR_UNITS" => ColumnSpec {
            name: "META_RESC_ATTR_UNITS",
            sql_expr: "av_r.unit".into(),
            col_type: Text,
            requires: &[Resources, AvuResc],
        },

        // --- META_USER_* (alias av_u) ---
        "META_USER_ATTR_NAME" => ColumnSpec {
            name: "META_USER_ATTR_NAME",
            sql_expr: "av_u.attribute".into(),
            col_type: Text,
            requires: &[Principals, AvuUser],
        },
        "META_USER_ATTR_VALUE" => ColumnSpec {
            name: "META_USER_ATTR_VALUE",
            sql_expr: "av_u.value".into(),
            col_type: Text,
            requires: &[Principals, AvuUser],
        },
        "META_USER_ATTR_UNITS" => ColumnSpec {
            name: "META_USER_ATTR_UNITS",
            sql_expr: "av_u.unit".into(),
            col_type: Text,
            requires: &[Principals, AvuUser],
        },

        // --- DATA_ACCESS_* (alias da, dau) ---
        "DATA_ACCESS_NAME" => ColumnSpec {
            name: "DATA_ACCESS_NAME",
            sql_expr: PermissionLevel::sql_case_expr("da.permission_level"),
            col_type: Text,
            requires: &[DataObjects, DataAcls],
        },
        "DATA_ACCESS_TYPE" => ColumnSpec {
            name: "DATA_ACCESS_TYPE",
            sql_expr: "da.permission_level".into(),
            col_type: SmallInt,
            requires: &[DataObjects, DataAcls],
        },
        "DATA_ACCESS_USER_ID" => ColumnSpec {
            name: "DATA_ACCESS_USER_ID",
            sql_expr: "da.principal_id".into(),
            col_type: Uuid,
            requires: &[DataObjects, DataAcls],
        },
        "DATA_ACCESS_USER_NAME" => ColumnSpec {
            name: "DATA_ACCESS_USER_NAME",
            sql_expr: "dau.name".into(),
            col_type: Text,
            requires: &[DataObjects, DataAcls, DataAclUser],
        },

        // --- COLL_ACCESS_* (alias ca, cau) ---
        "COLL_ACCESS_NAME" => ColumnSpec {
            name: "COLL_ACCESS_NAME",
            sql_expr: PermissionLevel::sql_case_expr("ca.permission_level"),
            col_type: Text,
            requires: &[Collections, CollAcls],
        },
        "COLL_ACCESS_TYPE" => ColumnSpec {
            name: "COLL_ACCESS_TYPE",
            sql_expr: "ca.permission_level".into(),
            col_type: SmallInt,
            requires: &[Collections, CollAcls],
        },
        "COLL_ACCESS_USER_ID" => ColumnSpec {
            name: "COLL_ACCESS_USER_ID",
            sql_expr: "ca.principal_id".into(),
            col_type: Uuid,
            requires: &[Collections, CollAcls],
        },
        "COLL_ACCESS_USER_NAME" => ColumnSpec {
            name: "COLL_ACCESS_USER_NAME",
            sql_expr: "cau.name".into(),
            col_type: Text,
            requires: &[Collections, CollAcls, CollAclUser],
        },

        _ => return None,
    };

    Some(spec)
}
