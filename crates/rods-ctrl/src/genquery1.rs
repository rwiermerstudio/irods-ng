//! GenQuery1 SQL compiler and PostgreSQL executor for rods-ng.
//!
//! Serves both:
//! 1. Native iRODS port 1247 `GEN_QUERY_AN` (702) using numeric column IDs (`InxIvalPair` / `InxValPair`)
//! 2. Internal HTTP `POST /v1/internal/genquery1` for the Stock Yoda Rule Engine (`genquery.py`).

use std::collections::BTreeSet;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

// GenQuery1 select/flag bitmasks (iRODS rodsGenQuery.h)
pub const SELECT_MIN: i32 = 2;
pub const SELECT_MAX: i32 = 3;
pub const SELECT_SUM: i32 = 4;
pub const SELECT_AVG: i32 = 5;
pub const SELECT_COUNT: i32 = 6;
pub const ORDER_BY: i32 = 0x400;
pub const ORDER_BY_DESC: i32 = 0x800;

pub const NO_DISTINCT: i32 = 0x1;
pub const RETURN_TOTAL_ROW_COUNT: i32 = 0x20;
pub const UPPER_CASE_WHERE: i32 = 0x200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    Zones,
    Principals,
    UserGroup,
    Resources,
    Collections,
    DataObjects,
    Replicas,
    MetaData,
    MetaColl,
    MetaUser,
    MetaResc,
    DataAcl,
    CollAcl,
    RuleExec,
    Tickets,
    /// Ticket restrictions, quotas and user DNs are not stored: such queries have no rows.
    TicketAllowed,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct ColMeta {
    pub id: i32,
    pub name: &'static str,
    pub table: Table,
    pub sql_expr: &'static str,
    pub is_numeric: bool,
}

/// Complete GenQuery1 column catalog mapped to rods-ng normalized PostgreSQL schema.
pub fn lookup_col_by_id(id: i32) -> Option<ColMeta> {
    use Table::*;
    let m = match id {
        // Zones
        101 => ColMeta { id, name: "ZONE_ID", table: Zones, sql_expr: "COALESCE(z.legacy_id::text, z.zone_id::text)", is_numeric: false },
        102 => ColMeta { id, name: "ZONE_NAME", table: Zones, sql_expr: "z.name", is_numeric: false },
        103 => ColMeta { id, name: "ZONE_TYPE", table: Zones, sql_expr: "z.zone_type", is_numeric: false },
        // Users / Principals
        201 => ColMeta { id, name: "USER_ID", table: Principals, sql_expr: "COALESCE(u.legacy_id::text, u.principal_id::text)", is_numeric: false },
        202 => ColMeta { id, name: "USER_NAME", table: Principals, sql_expr: "u.name", is_numeric: false },
        203 => ColMeta { id, name: "USER_TYPE", table: Principals, sql_expr: "CASE u.kind WHEN 'admin' THEN 'rodsadmin' WHEN 'group' THEN 'rodsgroup' ELSE 'rodsuser' END", is_numeric: false },
        204 => ColMeta { id, name: "USER_ZONE", table: Principals, sql_expr: "uz.name", is_numeric: false },
        206 => ColMeta { id, name: "USER_INFO", table: Principals, sql_expr: "u.user_info", is_numeric: false },
        207 => ColMeta { id, name: "USER_COMMENT", table: Principals, sql_expr: "u.comment", is_numeric: false },
        208 => ColMeta { id, name: "USER_CREATE_TIME", table: Principals, sql_expr: "LPAD(EXTRACT(EPOCH FROM u.created_at)::bigint::text, 11, '0')", is_numeric: false },
        209 => ColMeta { id, name: "USER_MODIFY_TIME", table: Principals, sql_expr: "LPAD(EXTRACT(EPOCH FROM u.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        // Resources
        301 => ColMeta { id, name: "RESC_ID", table: Resources, sql_expr: "COALESCE(r.legacy_id::text, r.resource_id::text)", is_numeric: false },
        302 => ColMeta { id, name: "RESC_NAME", table: Resources, sql_expr: "r.name", is_numeric: false },
        303 => ColMeta { id, name: "RESC_ZONE_NAME", table: Resources, sql_expr: "r.zone_name", is_numeric: false },
        304 => ColMeta { id, name: "RESC_TYPE_NAME", table: Resources, sql_expr: "r.resc_type", is_numeric: false },
        305 => ColMeta { id, name: "RESC_CLASS_NAME", table: Resources, sql_expr: "r.resc_class", is_numeric: false },
        306 => ColMeta { id, name: "RESC_LOC", table: Resources, sql_expr: "r.resc_net", is_numeric: false },
        307 => ColMeta { id, name: "RESC_VAULT_PATH", table: Resources, sql_expr: "r.vault_path", is_numeric: false },
        308 => ColMeta { id, name: "RESC_FREE_SPACE", table: Resources, sql_expr: "r.free_space", is_numeric: false },
        309 => ColMeta { id, name: "RESC_INFO", table: Resources, sql_expr: "r.resc_info", is_numeric: false },
        310 => ColMeta { id, name: "RESC_COMMENT", table: Resources, sql_expr: "r.comment", is_numeric: false },
        311 => ColMeta { id, name: "RESC_CREATE_TIME", table: Resources, sql_expr: "LPAD(EXTRACT(EPOCH FROM r.created_at)::bigint::text, 11, '0')", is_numeric: false },
        312 => ColMeta { id, name: "RESC_MODIFY_TIME", table: Resources, sql_expr: "LPAD(EXTRACT(EPOCH FROM r.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        313 => ColMeta { id, name: "RESC_STATUS", table: Resources, sql_expr: "CASE WHEN r.status = 'down' THEN 'down' ELSE '' END", is_numeric: false },
        314 => ColMeta { id, name: "RESC_FREE_SPACE_TIME", table: Resources, sql_expr: "''", is_numeric: false },
        315 => ColMeta { id, name: "RESC_CHILDREN", table: Resources, sql_expr: "COALESCE((SELECT string_agg(rc.name, ';') FROM resources rc WHERE rc.parent_id = r.resource_id), '')", is_numeric: false },
        316 => ColMeta { id, name: "RESC_CONTEXT", table: Resources, sql_expr: "r.resc_context_str", is_numeric: false },
        317 => ColMeta { id, name: "RESC_PARENT", table: Resources, sql_expr: "COALESCE((SELECT COALESCE(rp.legacy_id::text, rp.resource_id::text) FROM resources rp WHERE rp.resource_id = r.parent_id), '')", is_numeric: false },
        318 => ColMeta { id, name: "RESC_PARENT_CONTEXT", table: Resources, sql_expr: "''", is_numeric: false },
        // Data objects & replicas
        401 => ColMeta { id, name: "DATA_ID", table: DataObjects, sql_expr: "COALESCE(d.legacy_id::text, d.object_id::text)", is_numeric: false },
        402 => ColMeta { id, name: "DATA_COLL_ID", table: DataObjects, sql_expr: "COALESCE(c.legacy_id::text, c.collection_id::text)", is_numeric: false },
        403 => ColMeta { id, name: "DATA_NAME", table: DataObjects, sql_expr: "d.name", is_numeric: false },
        404 => ColMeta { id, name: "DATA_REPL_NUM", table: Replicas, sql_expr: "rep.replica_num::text", is_numeric: true },
        405 => ColMeta { id, name: "DATA_VERSION", table: Replicas, sql_expr: "''", is_numeric: false },
        406 => ColMeta { id, name: "DATA_TYPE_NAME", table: DataObjects, sql_expr: "d.data_type_name", is_numeric: false },
        407 => ColMeta { id, name: "DATA_SIZE", table: Replicas, sql_expr: "rep.size_bytes", is_numeric: true },
        409 => ColMeta { id, name: "DATA_RESC_NAME", table: Resources, sql_expr: "r.name", is_numeric: false },
        410 => ColMeta { id, name: "DATA_PATH", table: Replicas, sql_expr: "rep.physical_path", is_numeric: false },
        411 => ColMeta { id, name: "DATA_OWNER_NAME", table: DataObjects, sql_expr: "do_u.name", is_numeric: false },
        412 => ColMeta { id, name: "DATA_OWNER_ZONE", table: DataObjects, sql_expr: "do_z.name", is_numeric: false },
        413 => ColMeta { id, name: "DATA_REPL_STATUS", table: Replicas, sql_expr: "CASE rep.status WHEN 'good' THEN '1' WHEN 'intermediate' THEN '2' WHEN 'write_locked' THEN '4' ELSE '0' END", is_numeric: false },
        414 => ColMeta { id, name: "DATA_STATUS", table: Replicas, sql_expr: "''", is_numeric: false },
        415 => ColMeta { id, name: "DATA_CHECKSUM", table: Replicas, sql_expr: "irods_checksum(rep.checksum)", is_numeric: false },
        416 => ColMeta { id, name: "DATA_EXPIRY", table: Replicas, sql_expr: "rep.expiry_ts", is_numeric: false },
        417 => ColMeta { id, name: "DATA_MAP_ID", table: Replicas, sql_expr: "'0'", is_numeric: false },
        418 => ColMeta { id, name: "DATA_COMMENTS", table: DataObjects, sql_expr: "d.comment", is_numeric: false },
        419 => ColMeta { id, name: "DATA_CREATE_TIME", table: Replicas, sql_expr: "LPAD(EXTRACT(EPOCH FROM rep.created_at)::bigint::text, 11, '0')", is_numeric: false },
        420 => ColMeta { id, name: "DATA_MODIFY_TIME", table: Replicas, sql_expr: "LPAD(EXTRACT(EPOCH FROM rep.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        421 => ColMeta { id, name: "DATA_MODE", table: DataObjects, sql_expr: "'0'", is_numeric: false },
        422 => ColMeta { id, name: "DATA_RESC_HIER", table: Replicas, sql_expr: "CASE WHEN rep.resc_hier <> '' THEN rep.resc_hier ELSE r.name END", is_numeric: false },
        423 => ColMeta { id, name: "DATA_RESC_ID", table: Replicas, sql_expr: "COALESCE(r.legacy_id::text, r.resource_id::text)", is_numeric: false },
        424 => ColMeta { id, name: "DATA_ACCESS_TIME", table: Replicas, sql_expr: "LPAD(EXTRACT(EPOCH FROM rep.accessed_at)::bigint::text, 11, '0')", is_numeric: false },
        // Collections
        500 => ColMeta { id, name: "COLL_ID", table: Collections, sql_expr: "COALESCE(c.legacy_id::text, c.collection_id::text)", is_numeric: false },
        501 => ColMeta { id, name: "COLL_NAME", table: Collections, sql_expr: "c.path", is_numeric: false },
        502 => ColMeta { id, name: "COLL_PARENT_NAME", table: Collections, sql_expr: "COALESCE(cp.path, '')", is_numeric: false },
        503 => ColMeta { id, name: "COLL_OWNER_NAME", table: Collections, sql_expr: "co_u.name", is_numeric: false },
        504 => ColMeta { id, name: "COLL_OWNER_ZONE", table: Collections, sql_expr: "co_z.name", is_numeric: false },
        505 => ColMeta { id, name: "COLL_MAP_ID", table: Collections, sql_expr: "'0'", is_numeric: false },
        506 => ColMeta { id, name: "COLL_INHERITANCE", table: Collections, sql_expr: "c.coll_inheritance", is_numeric: false },
        507 => ColMeta { id, name: "COLL_COMMENTS", table: Collections, sql_expr: "c.comment", is_numeric: false },
        508 => ColMeta { id, name: "COLL_CREATE_TIME", table: Collections, sql_expr: "LPAD(EXTRACT(EPOCH FROM c.created_at)::bigint::text, 11, '0')", is_numeric: false },
        509 => ColMeta { id, name: "COLL_MODIFY_TIME", table: Collections, sql_expr: "LPAD(EXTRACT(EPOCH FROM c.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        510 => ColMeta { id, name: "COLL_TYPE", table: Collections, sql_expr: "c.coll_type", is_numeric: false },
        511 => ColMeta { id, name: "COLL_INFO1", table: Collections, sql_expr: "c.coll_info1", is_numeric: false },
        512 => ColMeta { id, name: "COLL_INFO2", table: Collections, sql_expr: "c.coll_info2", is_numeric: false },
        // Metadata (Data)
        600 => ColMeta { id, name: "META_DATA_ATTR_NAME", table: MetaData, sql_expr: "md.attribute", is_numeric: false },
        601 => ColMeta { id, name: "META_DATA_ATTR_VALUE", table: MetaData, sql_expr: "md.value", is_numeric: false },
        602 => ColMeta { id, name: "META_DATA_ATTR_UNITS", table: MetaData, sql_expr: "md.unit", is_numeric: false },
        603 => ColMeta { id, name: "META_DATA_ATTR_ID", table: MetaData, sql_expr: "COALESCE(md.legacy_id::text, md.avu_id::text)", is_numeric: false },
        604 => ColMeta { id, name: "META_DATA_CREATE_TIME", table: MetaData, sql_expr: "LPAD(EXTRACT(EPOCH FROM md.created_at)::bigint::text, 11, '0')", is_numeric: false },
        605 => ColMeta { id, name: "META_DATA_MODIFY_TIME", table: MetaData, sql_expr: "LPAD(EXTRACT(EPOCH FROM md.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        // Metadata (Coll)
        610 => ColMeta { id, name: "META_COLL_ATTR_NAME", table: MetaColl, sql_expr: "mc.attribute", is_numeric: false },
        611 => ColMeta { id, name: "META_COLL_ATTR_VALUE", table: MetaColl, sql_expr: "mc.value", is_numeric: false },
        612 => ColMeta { id, name: "META_COLL_ATTR_UNITS", table: MetaColl, sql_expr: "mc.unit", is_numeric: false },
        613 => ColMeta { id, name: "META_COLL_ATTR_ID", table: MetaColl, sql_expr: "COALESCE(mc.legacy_id::text, mc.avu_id::text)", is_numeric: false },
        614 => ColMeta { id, name: "META_COLL_CREATE_TIME", table: MetaColl, sql_expr: "LPAD(EXTRACT(EPOCH FROM mc.created_at)::bigint::text, 11, '0')", is_numeric: false },
        615 => ColMeta { id, name: "META_COLL_MODIFY_TIME", table: MetaColl, sql_expr: "LPAD(EXTRACT(EPOCH FROM mc.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        // Metadata (Resc)
        630 => ColMeta { id, name: "META_RESC_ATTR_NAME", table: MetaResc, sql_expr: "mr.attribute", is_numeric: false },
        631 => ColMeta { id, name: "META_RESC_ATTR_VALUE", table: MetaResc, sql_expr: "mr.value", is_numeric: false },
        632 => ColMeta { id, name: "META_RESC_ATTR_UNITS", table: MetaResc, sql_expr: "mr.unit", is_numeric: false },
        633 => ColMeta { id, name: "META_RESC_ATTR_ID", table: MetaResc, sql_expr: "COALESCE(mr.legacy_id::text, mr.avu_id::text)", is_numeric: false },
        634 => ColMeta { id, name: "META_RESC_CREATE_TIME", table: MetaResc, sql_expr: "LPAD(EXTRACT(EPOCH FROM mr.created_at)::bigint::text, 11, '0')", is_numeric: false },
        635 => ColMeta { id, name: "META_RESC_MODIFY_TIME", table: MetaResc, sql_expr: "LPAD(EXTRACT(EPOCH FROM mr.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        // Metadata (User/Group)
        640 => ColMeta { id, name: "META_USER_ATTR_NAME", table: MetaUser, sql_expr: "mu.attribute", is_numeric: false },
        641 => ColMeta { id, name: "META_USER_ATTR_VALUE", table: MetaUser, sql_expr: "mu.value", is_numeric: false },
        642 => ColMeta { id, name: "META_USER_ATTR_UNITS", table: MetaUser, sql_expr: "mu.unit", is_numeric: false },
        643 => ColMeta { id, name: "META_USER_ATTR_ID", table: MetaUser, sql_expr: "COALESCE(mu.legacy_id::text, mu.avu_id::text)", is_numeric: false },
        644 => ColMeta { id, name: "META_USER_CREATE_TIME", table: MetaUser, sql_expr: "LPAD(EXTRACT(EPOCH FROM mu.created_at)::bigint::text, 11, '0')", is_numeric: false },
        645 => ColMeta { id, name: "META_USER_MODIFY_TIME", table: MetaUser, sql_expr: "LPAD(EXTRACT(EPOCH FROM mu.modified_at)::bigint::text, 11, '0')", is_numeric: false },
        // Data ACLs
        700 => ColMeta { id, name: "DATA_ACCESS_TYPE", table: DataAcl, sql_expr: "da.permission_level::text", is_numeric: false },
        701 => ColMeta { id, name: "DATA_ACCESS_NAME", table: DataAcl, sql_expr: "CASE da.permission_level WHEN 1200 THEN 'own' WHEN 1130 THEN 'delete_object' WHEN 1120 THEN 'modify_object' WHEN 1100 THEN 'create_object' WHEN 1090 THEN 'delete_metadata' WHEN 1080 THEN 'modify_metadata' WHEN 1060 THEN 'create_metadata' WHEN 1050 THEN 'read_object' WHEN 1020 THEN 'read_metadata' ELSE 'null' END", is_numeric: false },
        702 => ColMeta { id, name: "DATA_TOKEN_NAMESPACE", table: DataAcl, sql_expr: "'access_type'", is_numeric: false },
        703 => ColMeta { id, name: "DATA_ACCESS_USER_ID", table: DataAcl, sql_expr: "COALESCE(dau.legacy_id::text, dau.principal_id::text)", is_numeric: false },
        704 => ColMeta { id, name: "DATA_ACCESS_DATA_ID", table: DataAcl, sql_expr: "COALESCE(d.legacy_id::text, d.object_id::text)", is_numeric: false },
        705 => ColMeta { id, name: "DATA_ACCESS_USER_NAME", table: DataAcl, sql_expr: "dau.name", is_numeric: false },
        // Coll ACLs
        710 => ColMeta { id, name: "COLL_ACCESS_TYPE", table: CollAcl, sql_expr: "ca.permission_level::text", is_numeric: false },
        711 => ColMeta { id, name: "COLL_ACCESS_NAME", table: CollAcl, sql_expr: "CASE ca.permission_level WHEN 1200 THEN 'own' WHEN 1130 THEN 'delete_object' WHEN 1120 THEN 'modify_object' WHEN 1100 THEN 'create_object' WHEN 1090 THEN 'delete_metadata' WHEN 1080 THEN 'modify_metadata' WHEN 1060 THEN 'create_metadata' WHEN 1050 THEN 'read_object' WHEN 1020 THEN 'read_metadata' ELSE 'null' END", is_numeric: false },
        712 => ColMeta { id, name: "COLL_TOKEN_NAMESPACE", table: CollAcl, sql_expr: "'access_type'", is_numeric: false },
        713 => ColMeta { id, name: "COLL_ACCESS_USER_ID", table: CollAcl, sql_expr: "COALESCE(cau.legacy_id::text, cau.principal_id::text)", is_numeric: false },
        714 => ColMeta { id, name: "COLL_ACCESS_COLL_ID", table: CollAcl, sql_expr: "COALESCE(c.legacy_id::text, c.collection_id::text)", is_numeric: false },
        715 => ColMeta { id, name: "COLL_ACCESS_USER_NAME", table: CollAcl, sql_expr: "cau.name", is_numeric: false },
        1300 => ColMeta { id, name: "COLL_USER_NAME", table: CollAcl, sql_expr: "cau.name", is_numeric: false },
        1301 => ColMeta { id, name: "COLL_USER_ZONE", table: CollAcl, sql_expr: "cauz.name", is_numeric: false },
        // User Groups
        900 => ColMeta { id, name: "USER_GROUP_ID", table: UserGroup, sql_expr: "COALESCE(ug.legacy_id::text, ug.principal_id::text)", is_numeric: false },
        901 => ColMeta { id, name: "USER_GROUP_NAME", table: UserGroup, sql_expr: "ug.name", is_numeric: false },
        // Rule Exec
        1000 => ColMeta { id, name: "RULE_EXEC_ID", table: RuleExec, sql_expr: "re.rule_exec_id::text", is_numeric: false },
        1001 => ColMeta { id, name: "RULE_EXEC_NAME", table: RuleExec, sql_expr: "re.rule_name", is_numeric: false },
        1002 => ColMeta { id, name: "RULE_EXEC_REI_FILE_PATH", table: RuleExec, sql_expr: "re.rei_file_path", is_numeric: false },
        1003 => ColMeta { id, name: "RULE_EXEC_USER_NAME", table: RuleExec, sql_expr: "re.user_name", is_numeric: false },
        1004 => ColMeta { id, name: "RULE_EXEC_ADDRESS", table: RuleExec, sql_expr: "re.exe_address", is_numeric: false },
        1005 => ColMeta { id, name: "RULE_EXEC_TIME", table: RuleExec, sql_expr: "re.exe_time", is_numeric: false },
        1006 => ColMeta { id, name: "RULE_EXEC_FREQUENCY", table: RuleExec, sql_expr: "re.exe_frequency", is_numeric: false },
        1007 => ColMeta { id, name: "RULE_EXEC_PRIORITY", table: RuleExec, sql_expr: "re.priority", is_numeric: false },
        // iRODS COL_DATA_USER_NAME/ZONE: the user an ACL entry names (ils -A / ils -L on
        // iCommands 4.3 query these).
        1310 => ColMeta { id, name: "DATA_USER_NAME", table: DataAcl, sql_expr: "dau.name", is_numeric: false },
        1311 => ColMeta { id, name: "DATA_ZONE_NAME", table: DataAcl, sql_expr: "(SELECT dauz.name FROM zones dauz WHERE dauz.zone_id = dau.zone_id)", is_numeric: false },
        1008 => ColMeta { id, name: "RULE_EXEC_ESTIMATED_EXE_TIME", table: RuleExec, sql_expr: "re.estimated_exe_time", is_numeric: false },
        1009 => ColMeta { id, name: "RULE_EXEC_NOTIFICATION_ADDR", table: RuleExec, sql_expr: "re.notification_addr", is_numeric: false },
        1010 => ColMeta { id, name: "RULE_EXEC_LAST_EXE_TIME", table: RuleExec, sql_expr: "re.last_exe_time", is_numeric: false },
        1011 => ColMeta { id, name: "RULE_EXEC_STATUS", table: RuleExec, sql_expr: "re.exe_status", is_numeric: false },
        // Not stored here (no GSI DNs, no per-user/resource quotas): queries return no rows.
        1600 => ColMeta { id, name: "USER_AUTH_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        1601 => ColMeta { id, name: "USER_DN", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2000 => ColMeta { id, name: "QUOTA_USER_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2001 => ColMeta { id, name: "QUOTA_RESC_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2002 => ColMeta { id, name: "QUOTA_LIMIT", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2003 => ColMeta { id, name: "QUOTA_OVER", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2004 => ColMeta { id, name: "QUOTA_MODIFY_TIME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2010 => ColMeta { id, name: "QUOTA_USAGE_USER_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2011 => ColMeta { id, name: "QUOTA_USAGE_RESC_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2012 => ColMeta { id, name: "QUOTA_USAGE", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2013 => ColMeta { id, name: "QUOTA_USAGE_MODIFY_TIME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2020 => ColMeta { id, name: "QUOTA_RESC_NAME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2021 => ColMeta { id, name: "QUOTA_USER_NAME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2022 => ColMeta { id, name: "QUOTA_USER_ZONE", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2023 => ColMeta { id, name: "QUOTA_USER_TYPE", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        // Tickets (iticket ls)
        2200 => ColMeta { id, name: "TICKET_ID", table: Tickets, sql_expr: "t.legacy_id::text", is_numeric: false },
        2201 => ColMeta { id, name: "TICKET_STRING", table: Tickets, sql_expr: "t.ticket_string", is_numeric: false },
        2202 => ColMeta { id, name: "TICKET_TYPE", table: Tickets, sql_expr: "t.ticket_type", is_numeric: false },
        2203 => ColMeta { id, name: "TICKET_USER_ID", table: Tickets, sql_expr: "COALESCE(tu.legacy_id::text, tu.principal_id::text)", is_numeric: false },
        2204 => ColMeta { id, name: "TICKET_OBJECT_ID", table: Tickets, sql_expr: "COALESCE(td.legacy_id::text, tc.legacy_id::text, t.target_id::text)", is_numeric: false },
        2205 => ColMeta { id, name: "TICKET_OBJECT_TYPE", table: Tickets, sql_expr: "CASE t.target_kind WHEN 'object' THEN 'data' ELSE 'collection' END", is_numeric: false },
        2206 => ColMeta { id, name: "TICKET_USES_LIMIT", table: Tickets, sql_expr: "t.uses_limit::text", is_numeric: false },
        2207 => ColMeta { id, name: "TICKET_USES_COUNT", table: Tickets, sql_expr: "t.uses_count::text", is_numeric: false },
        2208 => ColMeta { id, name: "TICKET_EXPIRY_TS", table: Tickets, sql_expr: "COALESCE(LPAD(EXTRACT(EPOCH FROM t.expires_at)::bigint::text, 11, '0'), '')", is_numeric: false },
        2209 => ColMeta { id, name: "TICKET_CREATE_TIME", table: Tickets, sql_expr: "LPAD(EXTRACT(EPOCH FROM t.created_at)::bigint::text, 11, '0')", is_numeric: false },
        2210 => ColMeta { id, name: "TICKET_MODIFY_TIME", table: Tickets, sql_expr: "LPAD(EXTRACT(EPOCH FROM t.created_at)::bigint::text, 11, '0')", is_numeric: false },
        2211 => ColMeta { id, name: "TICKET_WRITE_FILE_COUNT", table: Tickets, sql_expr: "t.write_file_count::text", is_numeric: false },
        2212 => ColMeta { id, name: "TICKET_WRITE_FILE_LIMIT", table: Tickets, sql_expr: "t.write_file_limit::text", is_numeric: false },
        2213 => ColMeta { id, name: "TICKET_WRITE_BYTE_COUNT", table: Tickets, sql_expr: "t.write_byte_count::text", is_numeric: false },
        2214 => ColMeta { id, name: "TICKET_WRITE_BYTE_LIMIT", table: Tickets, sql_expr: "t.write_byte_limit::text", is_numeric: false },
        2220 => ColMeta { id, name: "TICKET_ALLOWED_HOST_TICKET_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2221 => ColMeta { id, name: "TICKET_ALLOWED_HOST", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2222 => ColMeta { id, name: "TICKET_ALLOWED_USER_TICKET_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2223 => ColMeta { id, name: "TICKET_ALLOWED_USER_NAME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2224 => ColMeta { id, name: "TICKET_ALLOWED_GROUP_TICKET_ID", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2225 => ColMeta { id, name: "TICKET_ALLOWED_GROUP_NAME", table: TicketAllowed, sql_expr: "NULL::text", is_numeric: false },
        2226 => ColMeta { id, name: "TICKET_DATA_NAME", table: Tickets, sql_expr: "td.name", is_numeric: false },
        2227 => ColMeta { id, name: "TICKET_DATA_COLL_NAME", table: Tickets, sql_expr: "tdc.path", is_numeric: false },
        2228 => ColMeta { id, name: "TICKET_COLL_NAME", table: Tickets, sql_expr: "tc.path", is_numeric: false },
        2229 => ColMeta { id, name: "TICKET_OWNER_NAME", table: Tickets, sql_expr: "tu.name", is_numeric: false },
        2230 => ColMeta { id, name: "TICKET_OWNER_ZONE", table: Tickets, sql_expr: "tz.name", is_numeric: false },
        _ => return None,
    };
    Some(m)
}

pub fn lookup_col_id_by_name(name: &str) -> Option<i32> {
    let n = name.trim().to_ascii_uppercase();
    let id = match n.as_str() {
        "ZONE_ID" => 101,
        "ZONE_NAME" => 102,
        "ZONE_TYPE" => 103,
        "USER_ID" => 201,
        "USER_NAME" => 202,
        "USER_TYPE" => 203,
        "USER_ZONE" => 204,
        "USER_INFO" => 206,
        "USER_COMMENT" => 207,
        "USER_CREATE_TIME" => 208,
        "USER_MODIFY_TIME" => 209,
        "RESC_ID" | "R_RESC_ID" => 301,
        "RESC_NAME" | "R_RESC_NAME" => 302,
        "RESC_ZONE_NAME" | "R_ZONE_NAME" => 303,
        "RESC_TYPE_NAME" | "R_TYPE_NAME" => 304,
        "RESC_CLASS_NAME" | "R_CLASS_NAME" => 305,
        "RESC_LOC" | "R_LOC" => 306,
        "RESC_VAULT_PATH" | "R_VAULT_PATH" => 307,
        "RESC_FREE_SPACE" | "R_FREE_SPACE" => 308,
        "RESC_INFO" | "R_RESC_INFO" => 309,
        "RESC_COMMENT" | "R_RESC_COMMENT" => 310,
        "RESC_CREATE_TIME" | "R_CREATE_TIME" => 311,
        "RESC_MODIFY_TIME" | "R_MODIFY_TIME" => 312,
        "RESC_STATUS" | "R_RESC_STATUS" => 313,
        "RESC_FREE_SPACE_TIME" | "R_FREE_SPACE_TIME" => 314,
        "RESC_CHILDREN" | "R_RESC_CHILDREN" => 315,
        "RESC_CONTEXT" | "R_RESC_CONTEXT" => 316,
        "RESC_PARENT" | "R_RESC_PARENT" => 317,
        "RESC_PARENT_CONTEXT" | "R_RESC_PARENT_CONTEXT" => 318,
        "DATA_ID" | "D_DATA_ID" => 401,
        "DATA_COLL_ID" | "D_COLL_ID" => 402,
        "DATA_NAME" => 403,
        "DATA_REPL_NUM" => 404,
        "DATA_VERSION" => 405,
        "DATA_TYPE_NAME" => 406,
        "DATA_SIZE" => 407,
        "DATA_RESC_NAME" | "D_RESC_NAME" => 409,
        "DATA_PATH" | "D_DATA_PATH" => 410,
        "DATA_OWNER_NAME" | "D_OWNER_NAME" => 411,
        "DATA_OWNER_ZONE" | "D_OWNER_ZONE" => 412,
        "DATA_REPL_STATUS" | "D_REPL_STATUS" => 413,
        "DATA_STATUS" | "D_DATA_STATUS" => 414,
        "DATA_CHECKSUM" | "D_DATA_CHECKSUM" => 415,
        "DATA_EXPIRY" | "D_EXPIRY" => 416,
        "DATA_MAP_ID" | "D_MAP_ID" => 417,
        "DATA_COMMENTS" | "D_COMMENTS" => 418,
        "DATA_CREATE_TIME" | "D_CREATE_TIME" => 419,
        "DATA_MODIFY_TIME" | "D_MODIFY_TIME" => 420,
        "DATA_RESC_HIER" | "D_RESC_HIER" => 422,
        "DATA_RESC_ID" | "D_RESC_ID" => 423,
        "DATA_ACCESS_TIME" | "D_ACCESS_TIME" => 424,
        "COLL_ID" => 500,
        "COLL_NAME" => 501,
        "COLL_PARENT_NAME" => 502,
        "COLL_OWNER_NAME" => 503,
        "COLL_OWNER_ZONE" => 504,
        "COLL_MAP_ID" => 505,
        "COLL_INHERITANCE" => 506,
        "COLL_COMMENTS" => 507,
        "COLL_CREATE_TIME" => 508,
        "COLL_MODIFY_TIME" => 509,
        "COLL_TYPE" => 510,
        "COLL_INFO1" => 511,
        "COLL_INFO2" => 512,
        "META_DATA_ATTR_NAME" => 600,
        "META_DATA_ATTR_VALUE" => 601,
        "META_DATA_ATTR_UNITS" => 602,
        "META_DATA_ATTR_ID" => 603,
        "META_DATA_CREATE_TIME" => 604,
        "META_DATA_MODIFY_TIME" => 605,
        "META_COLL_ATTR_NAME" => 610,
        "META_COLL_ATTR_VALUE" => 611,
        "META_COLL_ATTR_UNITS" => 612,
        "META_COLL_ATTR_ID" => 613,
        "META_COLL_CREATE_TIME" => 614,
        "META_COLL_MODIFY_TIME" => 615,
        "META_RESC_ATTR_NAME" => 630,
        "META_RESC_ATTR_VALUE" => 631,
        "META_RESC_ATTR_UNITS" => 632,
        "META_RESC_ATTR_ID" => 633,
        "META_RESC_CREATE_TIME" => 634,
        "META_RESC_MODIFY_TIME" => 635,
        "META_USER_ATTR_NAME" => 640,
        "META_USER_ATTR_VALUE" => 641,
        "META_USER_ATTR_UNITS" => 642,
        "META_USER_ATTR_ID" => 643,
        "META_USER_CREATE_TIME" => 644,
        "META_USER_MODIFY_TIME" => 645,
        "DATA_ACCESS_TYPE" => 700,
        "DATA_ACCESS_NAME" => 701,
        "DATA_TOKEN_NAMESPACE" => 702,
        "DATA_ACCESS_USER_ID" => 703,
        "DATA_ACCESS_DATA_ID" => 704,
        "DATA_ACCESS_USER_NAME" => 705,
        "DATA_USER_NAME" => 1310,
        "DATA_ZONE_NAME" => 1311,
        "COLL_ACCESS_TYPE" => 710,
        "COLL_ACCESS_NAME" => 711,
        "COLL_TOKEN_NAMESPACE" => 712,
        "COLL_ACCESS_USER_ID" => 713,
        "COLL_ACCESS_COLL_ID" => 714,
        "COLL_ACCESS_USER_NAME" => 715,
        "COLL_USER_NAME" => 1300,
        "COLL_USER_ZONE" => 1301,
        "COLL_ZONE_NAME" => 1301,
        "USER_GROUP_ID" => 900,
        "USER_GROUP_NAME" => 901,
        "RULE_EXEC_ID" => 1000,
        "RULE_EXEC_NAME" => 1001,
        "RULE_EXEC_REI_FILE_PATH" => 1002,
        "RULE_EXEC_USER_NAME" => 1003,
        "RULE_EXEC_ADDRESS" => 1004,
        "RULE_EXEC_TIME" => 1005,
        "RULE_EXEC_FREQUENCY" => 1006,
        "RULE_EXEC_PRIORITY" => 1007,
        "RULE_EXEC_ESTIMATED_EXE_TIME" => 1008,
        "RULE_EXEC_NOTIFICATION_ADDR" => 1009,
        "RULE_EXEC_LAST_EXE_TIME" => 1010,
        "RULE_EXEC_STATUS" => 1011,
        _ => return (1600..=2230).find(|&id| lookup_col_by_id(id).is_some_and(|m| m.name == n)),
    };
    Some(id)
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenQuery1Req {
    /// List of `(col_id, select_flags)` pairs.
    pub selects: Vec<(i32, i32)>,
    /// List of `(col_id, condition_expr)` pairs (e.g. `= 'foo'`, `like 'bar%'`, `in ('a','b')`).
    pub conditions: Vec<(i32, String)>,
    #[serde(default = "default_max_rows")]
    pub max_rows: i32,
    #[serde(default)]
    pub row_offset: i32,
    #[serde(default)]
    pub options: i32,
}

fn default_max_rows() -> i32 {
    256
}

#[derive(Debug, Clone, Serialize)]
pub struct GenQuery1Resp {
    pub col_ids: Vec<i32>,
    pub rows: Vec<Vec<String>>,
    pub total_row_count: i64,
    pub has_more: bool,
}

/// Split a condition string on `||` / `&&` outside single quotes. Each part carries
/// the operator that precedes it (the first part gets "").
fn split_compound(s: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut op: &'static str = "";
    let mut in_q = false;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            in_q = !in_q;
        } else if !in_q
            && i + 1 < chars.len()
            && ((c == '|' && chars[i + 1] == '|') || (c == '&' && chars[i + 1] == '&'))
        {
            out.push((op, cur.trim().to_string()));
            cur.clear();
            op = if c == '|' { "||" } else { "&&" };
            i += 2;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    out.push((op, cur.trim().to_string()));
    out.retain(|(_, p)| !p.is_empty());
    out
}

/// Parse a GenQuery1 condition string like `= 'foo'`, `!= 'bar'`, `like 'a%'`, `in ('x','y')`, `n= '5'`, `> '10'`, `between 'a' 'b'`.
fn parse_cond_expr(
    col: ColMeta,
    raw: &str,
    upper_case: bool,
    params: &mut Vec<String>,
) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok("TRUE".into());
    }

    // Compound conditions on one column: `like 'a%' || like 'b%'`, `>= '1' && <= '5'`.
    let parts = split_compound(s);
    if parts.len() > 1 {
        let mut sql = String::from("(");
        for (i, (op, part)) in parts.iter().enumerate() {
            if i > 0 {
                sql.push_str(if *op == "||" { " OR " } else { " AND " });
            }
            sql.push_str(&parse_cond_expr(col, part, upper_case, params)?);
        }
        sql.push(')');
        return Ok(sql);
    }

    let lhs = if upper_case && !col.is_numeric {
        format!("UPPER({})", col.sql_expr)
    } else {
        col.sql_expr.to_string()
    };

    // Extract operator prefix (case-insensitive)
    let lower = s.to_ascii_lowercase();

    if lower.starts_with("in ")
        || lower.starts_with("in(")
        || lower.starts_with("not in ")
        || lower.starts_with("not in(")
    {
        let is_not = lower.starts_with("not ");
        let vals = extract_quoted_values(s);
        if vals.is_empty() {
            return Ok(if is_not {
                "TRUE".into()
            } else {
                "FALSE".into()
            });
        }
        let mut placeholders = Vec::with_capacity(vals.len());
        for v in vals {
            let v = if upper_case && !col.is_numeric {
                v.to_ascii_uppercase()
            } else {
                v
            };
            params.push(v);
            let idx = params.len();
            if col.is_numeric {
                placeholders.push(format!("${idx}::bigint"));
            } else {
                placeholders.push(format!("${idx}"));
            }
        }
        let op = if is_not { "NOT IN" } else { "IN" };
        return Ok(format!("{lhs} {op} ({})", placeholders.join(", ")));
    }

    if lower.starts_with("between ") {
        let vals = extract_quoted_values(s);
        if vals.len() >= 2 {
            params.push(vals[0].clone());
            let i1 = params.len();
            params.push(vals[1].clone());
            let i2 = params.len();
            return if col.is_numeric {
                Ok(format!("{lhs} BETWEEN ${i1}::bigint AND ${i2}::bigint"))
            } else {
                Ok(format!("{lhs} BETWEEN ${i1} AND ${i2}"))
            };
        }
    }

    if lower.starts_with("not like ") || lower.starts_with("like ") {
        let is_not = lower.starts_with("not ");
        let val = extract_first_value(if is_not { &s[9..] } else { &s[5..] });
        let val = if upper_case && !col.is_numeric {
            val.to_ascii_uppercase()
        } else {
            val
        };
        params.push(val);
        let idx = params.len();
        let op = if is_not { "NOT LIKE" } else { "LIKE" };
        return Ok(format!("{lhs} {op} ${idx}"));
    }

    if lower.starts_with("parent_of ") {
        let val = extract_first_value(&s[10..]);
        params.push(val);
        let idx = params.len();
        return Ok(format!("({lhs} = ${idx} OR ${idx} LIKE ({lhs} || '/%'))"));
    }

    // Standard comparison operators (including numeric prefixes n=, n<, n>, n<=, n>=, n!=)
    let ops = [
        ("n<=", "<=", true),
        ("n>=", ">=", true),
        ("n!=", "<>", true),
        ("n<>", "<>", true),
        ("n=", "=", true),
        ("n<", "<", true),
        ("n>", ">", true),
        ("<=", "<=", false),
        (">=", ">=", false),
        ("!=", "<>", false),
        ("<>", "<>", false),
        // The iRODS rule language writes equality as `==` in SELECT ... WHERE.
        ("==", "=", false),
        ("=", "=", false),
        ("<", "<", false),
        (">", ">", false),
    ];
    for (prefix, sql_op, force_num) in ops {
        if let Some(rest) = s.strip_prefix(prefix) {
            let val = extract_first_value(rest);
            let val = if upper_case && !col.is_numeric && !force_num {
                val.to_ascii_uppercase()
            } else {
                val
            };
            params.push(val);
            let idx = params.len();
            return if col.is_numeric || force_num {
                Ok(format!("({lhs})::bigint {sql_op} ${idx}::bigint"))
            } else {
                Ok(format!("{lhs} {sql_op} ${idx}"))
            };
        }
    }

    // Fallback: treat raw as equality value
    let val = extract_first_value(s);
    params.push(val);
    let idx = params.len();
    Ok(format!("{lhs} = ${idx}"))
}

fn extract_quoted_values(s: &str) -> Vec<String> {
    let mut vals = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\'' {
            i += 1;
            let mut cur = String::new();
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        cur.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                cur.push(chars[i]);
                i += 1;
            }
            vals.push(cur);
        } else {
            i += 1;
        }
    }
    vals
}

fn extract_first_value(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('\'') {
        let vals = extract_quoted_values(t);
        if let Some(v) = vals.into_iter().next() {
            return v;
        }
    }
    t.trim_matches('\'').to_string()
}

pub async fn execute_genquery1(
    pool: &PgPool,
    principal_id: Uuid,
    is_admin: bool,
    req: &GenQuery1Req,
) -> Result<GenQuery1Resp> {
    if req.selects.is_empty() {
        bail!("GenQuery1 requires at least one selected column");
    }

    let mut tables = BTreeSet::new();
    let mut select_cols = Vec::with_capacity(req.selects.len());
    let mut col_ids = Vec::with_capacity(req.selects.len());
    let mut has_agg = false;
    let mut order_clauses = Vec::new();
    let mut hidden_sort_cols: Vec<String> = Vec::new();
    let mut non_agg_exprs = Vec::new();

    for &(cid, flags) in &req.selects {
        let meta = lookup_col_by_id(cid)
            .ok_or_else(|| anyhow!("unsupported GenQuery1 column id: {cid}"))?;
        tables.insert(meta.table);
        col_ids.push(cid);

        let agg_mask = flags & 0x0f;
        let expr = match agg_mask {
            SELECT_COUNT => {
                has_agg = true;
                format!("COUNT({})::text", meta.sql_expr)
            }
            SELECT_SUM => {
                has_agg = true;
                format!("COALESCE(SUM(({})::bigint), 0)::text", meta.sql_expr)
            }
            SELECT_MIN => {
                has_agg = true;
                format!("COALESCE(MIN({})::text, '')", meta.sql_expr)
            }
            SELECT_MAX => {
                has_agg = true;
                format!("COALESCE(MAX({})::text, '')", meta.sql_expr)
            }
            SELECT_AVG => {
                has_agg = true;
                format!("COALESCE(AVG(({})::numeric), 0)::text", meta.sql_expr)
            }
            _ => {
                non_agg_exprs.push(meta.sql_expr.to_string());
                format!("COALESCE(({})::text, '')", meta.sql_expr)
            }
        };
        let col_idx = select_cols.len() + 1;
        select_cols.push(format!("{expr} AS c{col_idx}"));

        // Results are returned as text, but numeric columns (DATA_SIZE, ...) must sort as
        // numbers, like on iRODS: order those by a hidden numeric column appended after
        // the returned ones.
        let sort_key = if meta.is_numeric && (flags & (ORDER_BY | ORDER_BY_DESC)) != 0 {
            let num = match agg_mask {
                SELECT_COUNT => format!("COUNT({})", meta.sql_expr),
                SELECT_SUM => format!("SUM(({})::bigint)", meta.sql_expr),
                SELECT_MIN => format!("MIN(({})::numeric)", meta.sql_expr),
                SELECT_MAX => format!("MAX(({})::numeric)", meta.sql_expr),
                SELECT_AVG => format!("AVG(({})::numeric)", meta.sql_expr),
                _ => format!("({})::numeric", meta.sql_expr),
            };
            let k = format!("o{col_idx}");
            hidden_sort_cols.push(format!("{num} AS {k}"));
            k
        } else {
            format!("c{col_idx}")
        };

        if (flags & ORDER_BY_DESC) != 0 {
            order_clauses.push(format!("{sort_key} DESC"));
        } else if (flags & ORDER_BY) != 0 {
            order_clauses.push(format!("{sort_key} ASC"));
        }
    }

    let upper_case = (req.options & UPPER_CASE_WHERE) != 0;
    let mut params: Vec<String> = Vec::new();
    let mut where_parts: Vec<String> = Vec::new();

    for (cid, cond_str) in &req.conditions {
        let meta = lookup_col_by_id(*cid)
            .ok_or_else(|| anyhow!("unsupported GenQuery1 condition column id: {cid}"))?;
        tables.insert(meta.table);
        // Special handling for `USER_GROUP_NAME` + `USER_TYPE = 'rodsgroup'` pattern used by Yoda
        let expr = parse_cond_expr(meta, cond_str, upper_case, &mut params)?;
        where_parts.push(expr);
    }

    // Build FROM + JOIN plan based on the required tables
    use Table::*;
    // Ticket restrictions, quotas and DNs are not stored: no rows, whatever else is selected
    // (iticket ls also probes them together with USER_COMMENT).
    if tables.contains(&TicketAllowed) {
        return Ok(GenQuery1Resp {
            col_ids,
            rows: Vec::new(),
            total_row_count: 0,
            has_more: false,
        });
    }
    let has_data = tables.contains(&DataObjects)
        || tables.contains(&Replicas)
        || tables.contains(&MetaData)
        || tables.contains(&DataAcl);
    let has_coll = tables.contains(&Collections)
        || tables.contains(&MetaColl)
        || tables.contains(&CollAcl)
        || has_data;
    let has_resc = tables.contains(&Resources) || tables.contains(&MetaResc);
    let has_user = tables.contains(&Principals) || tables.contains(&MetaUser);
    let has_group = tables.contains(&UserGroup);
    let has_rule = tables.contains(&RuleExec);
    let has_zone = tables.contains(&Zones);
    let has_ticket = tables.contains(&Tickets) || tables.contains(&TicketAllowed);

    let mut from_sql = String::new();
    let mut acl_checks: Vec<String> = Vec::new();

    if has_ticket {
        // iRODS keeps collection tickets (TICKET_COLL_NAME) and data tickets
        // (TICKET_DATA_NAME, TICKET_DATA_COLL_NAME) apart; users see their own tickets.
        from_sql.push_str(
            "FROM tickets t \
             JOIN principals tu ON tu.principal_id = t.owner_id \
             JOIN zones tz ON tz.zone_id = tu.zone_id \
             LEFT JOIN collections tc ON t.target_kind = 'collection' AND tc.collection_id = t.target_id \
             LEFT JOIN data_objects td ON t.target_kind = 'object' AND td.object_id = t.target_id \
             LEFT JOIN collections tdc ON tdc.collection_id = td.collection_id",
        );
        if has_user {
            // iticket probes "does this ticket exist" with USER_COMMENT + a ticket condition.
            from_sql.push_str(" JOIN principals u ON u.principal_id = t.owner_id JOIN zones uz ON uz.zone_id = u.zone_id");
        }
        let used = |ids: &[i32]| {
            req.selects.iter().any(|(c, _)| ids.contains(c))
                || req.conditions.iter().any(|(c, _)| ids.contains(c))
        };
        if used(&[2228]) {
            where_parts.push("t.target_kind = 'collection'".into());
        }
        if used(&[2226, 2227]) {
            where_parts.push("t.target_kind = 'object'".into());
        }
        if !is_admin {
            params.push(principal_id.to_string());
            acl_checks.push(format!("t.owner_id = ${}::uuid", params.len()));
        }
    } else if has_rule && !has_data && !has_coll && !has_user && !has_resc {
        from_sql.push_str("FROM rule_exec re");
    } else if has_zone && !has_data && !has_coll && !has_user && !has_resc && !has_group {
        from_sql.push_str("FROM zones z");
    } else if has_resc && !has_data && !has_coll && !has_user && !has_group {
        from_sql.push_str("FROM resources r");
        if tables.contains(&MetaResc) {
            from_sql.push_str(
                " JOIN avus mr ON mr.target_kind = 'resource' AND mr.target_id = r.resource_id",
            );
        }
    } else if (has_user || has_group) && !has_data && !has_coll {
        if has_user && has_group {
            // Join principals u with groups ug via principal_memberships (or self if u is a group)
            from_sql.push_str(
                "FROM principals u \
                 JOIN zones uz ON uz.zone_id = u.zone_id \
                 LEFT JOIN principal_memberships pm ON pm.member_id = u.principal_id \
                 JOIN principals ug ON ug.principal_id = COALESCE(pm.group_id, u.principal_id)",
            );
        } else if has_group {
            from_sql.push_str("FROM principals ug");
            where_parts.push("ug.kind = 'group'".into());
        } else {
            from_sql.push_str("FROM principals u JOIN zones uz ON uz.zone_id = u.zone_id");
        }
        if tables.contains(&MetaUser) {
            let target_alias = if has_user { "u" } else { "ug" };
            from_sql.push_str(&format!(
                " JOIN avus mu ON mu.target_kind = 'principal' AND mu.target_id = {target_alias}.principal_id"
            ));
        }
    } else if has_data {
        from_sql.push_str(
            "FROM data_objects d \
             JOIN collections c ON c.collection_id = d.collection_id \
             LEFT JOIN collections cp ON cp.collection_id = c.parent_id \
             JOIN principals do_u ON do_u.principal_id = d.owner_id \
             JOIN zones do_z ON do_z.zone_id = do_u.zone_id \
             JOIN principals co_u ON co_u.principal_id = c.owner_id \
             JOIN zones co_z ON co_z.zone_id = co_u.zone_id",
        );
        if tables.contains(&Replicas) || has_resc {
            from_sql.push_str(" JOIN replicas rep ON rep.object_id = d.object_id");
            if has_resc
                || req
                    .selects
                    .iter()
                    .any(|(c, _)| matches!(c, 409 | 422 | 423))
                || req
                    .conditions
                    .iter()
                    .any(|(c, _)| matches!(c, 409 | 422 | 423))
            {
                from_sql.push_str(" JOIN resources r ON r.resource_id = rep.resource_id");
            }
        }
        if tables.contains(&MetaData) {
            from_sql.push_str(
                " JOIN avus md ON md.target_kind = 'object' AND md.target_id = d.object_id",
            );
        }
        if tables.contains(&MetaColl) {
            from_sql.push_str(
                " JOIN avus mc ON mc.target_kind = 'collection' AND mc.target_id = c.collection_id",
            );
        }
        if tables.contains(&DataAcl) {
            from_sql.push_str(
                " JOIN acls da ON da.target_kind = 'object' AND da.target_id = d.object_id \
                  JOIN principals dau ON dau.principal_id = da.principal_id",
            );
        }
        if tables.contains(&CollAcl) {
            from_sql.push_str(
                " JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id \
                  JOIN principals cau ON cau.principal_id = ca.principal_id \
                  JOIN zones cauz ON cauz.zone_id = cau.zone_id",
            );
        }
        if has_user {
            let join_pid = if tables.contains(&DataAcl) {
                "da.principal_id"
            } else if tables.contains(&CollAcl) {
                "ca.principal_id"
            } else {
                "d.owner_id"
            };
            from_sql.push_str(&format!(
                " JOIN principals u ON u.principal_id = {join_pid} \
                  JOIN zones uz ON uz.zone_id = u.zone_id"
            ));
            if tables.contains(&MetaUser) {
                from_sql.push_str(" JOIN avus mu ON mu.target_kind = 'principal' AND mu.target_id = u.principal_id");
            }
        }
        if !is_admin {
            params.push(principal_id.to_string());
            let pidx = params.len();
            acl_checks.push(format!(
                "(d.owner_id = ${pidx}::uuid OR EXISTS (\
                    SELECT 1 FROM acls a \
                    WHERE a.target_kind = 'object' AND a.target_id = d.object_id AND a.permission_level >= 1020 \
                      AND (a.principal_id = ${pidx}::uuid OR EXISTS (\
                          SELECT 1 FROM principal_memberships pm \
                          WHERE pm.group_id = a.principal_id AND pm.member_id = ${pidx}::uuid\
                      ))\
                ))"
            ));
        }
    } else if has_coll {
        from_sql.push_str(
            "FROM collections c \
             LEFT JOIN collections cp ON cp.collection_id = c.parent_id \
             JOIN principals co_u ON co_u.principal_id = c.owner_id \
             JOIN zones co_z ON co_z.zone_id = co_u.zone_id",
        );
        if tables.contains(&MetaColl) {
            from_sql.push_str(
                " JOIN avus mc ON mc.target_kind = 'collection' AND mc.target_id = c.collection_id",
            );
        }
        if tables.contains(&CollAcl) {
            from_sql.push_str(
                " JOIN acls ca ON ca.target_kind = 'collection' AND ca.target_id = c.collection_id \
                  JOIN principals cau ON cau.principal_id = ca.principal_id \
                  JOIN zones cauz ON cauz.zone_id = cau.zone_id",
            );
        }
        if has_user {
            let join_pid = if tables.contains(&CollAcl) {
                "ca.principal_id"
            } else {
                "c.owner_id"
            };
            from_sql.push_str(&format!(
                " JOIN principals u ON u.principal_id = {join_pid} \
                  JOIN zones uz ON uz.zone_id = u.zone_id"
            ));
            if tables.contains(&MetaUser) {
                from_sql.push_str(" JOIN avus mu ON mu.target_kind = 'principal' AND mu.target_id = u.principal_id");
            }
        }
        if !is_admin {
            params.push(principal_id.to_string());
            let pidx = params.len();
            acl_checks.push(format!(
                "(c.owner_id = ${pidx}::uuid OR EXISTS (\
                    SELECT 1 FROM acls a \
                    WHERE a.target_kind = 'collection' AND a.target_id = c.collection_id AND a.permission_level >= 1020 \
                      AND (a.principal_id = ${pidx}::uuid OR EXISTS (\
                          SELECT 1 FROM principal_memberships pm \
                          WHERE pm.group_id = a.principal_id AND pm.member_id = ${pidx}::uuid\
                      ))\
                ))"
            ));
        }
    } else {
        from_sql.push_str("FROM zones z");
    }

    // Combine WHERE clauses with safe parenthesization around user conditions + ACL
    let mut where_sql = String::new();
    if !where_parts.is_empty() || !acl_checks.is_empty() {
        where_sql.push_str(" WHERE ");
        let mut segments = Vec::new();
        if !where_parts.is_empty() {
            segments.push(format!("({})", where_parts.join(" AND ")));
        }
        if !acl_checks.is_empty() {
            segments.push(format!("({})", acl_checks.join(" AND ")));
        }
        where_sql.push_str(&segments.join(" AND "));
    }

    let distinct_kw = if (req.options & NO_DISTINCT) != 0 || has_agg {
        ""
    } else {
        "DISTINCT "
    };

    let group_sql = if has_agg && !non_agg_exprs.is_empty() {
        format!(" GROUP BY {}", non_agg_exprs.join(", "))
    } else {
        String::new()
    };

    let order_sql = if !order_clauses.is_empty() {
        format!(" ORDER BY {}", order_clauses.join(", "))
    } else {
        String::new()
    };

    let max_rows = if req.max_rows <= 0 {
        256
    } else {
        req.max_rows.min(10000)
    };
    let offset = req.row_offset.max(0);
    let fetch_limit = max_rows + 1;

    let all_cols: Vec<&String> = select_cols.iter().chain(hidden_sort_cols.iter()).collect();
    let sql = format!(
        "SELECT {distinct_kw}{} {from_sql}{where_sql}{group_sql}{order_sql} LIMIT {fetch_limit} OFFSET {offset}",
        all_cols.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")
    );

    let mut c = pool.acquire().await?;
    let mut out_rows =
        crate::catalog::dynamic::text_rows(&mut c, &sql, &params, col_ids.len()).await?;
    let has_more = out_rows.len() > max_rows as usize;
    out_rows.truncate(max_rows as usize);

    let total_row_count = if (req.options & RETURN_TOTAL_ROW_COUNT) != 0 {
        let count_sql = format!(
            "SELECT COUNT(*)::bigint FROM (SELECT {distinct_kw}{} {from_sql}{where_sql}{group_sql}) _sub",
            select_cols.join(", ")
        );
        crate::catalog::dynamic::count(&mut c, &count_sql, &params)
            .await
            .unwrap_or(out_rows.len() as i64)
    } else {
        out_rows.len() as i64
    };

    Ok(GenQuery1Resp {
        col_ids,
        rows: out_rows,
        total_row_count,
        has_more,
    })
}

#[cfg(test)]
mod compound_cond_tests {
    use super::split_compound;

    #[test]
    fn splits_or_and_outside_quotes() {
        let p = split_compound("LIKE 'research-%' || LIKE 'a||b%'  || LIKE 'grp-%' ");
        assert_eq!(
            p,
            vec![
                ("", "LIKE 'research-%'".to_string()),
                ("||", "LIKE 'a||b%'".to_string()),
                ("||", "LIKE 'grp-%'".to_string()),
            ]
        );
        assert_eq!(split_compound(">= '1' && <= '5'").len(), 2);
        assert_eq!(split_compound("= 'x'").len(), 1);
    }
}
