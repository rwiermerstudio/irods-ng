use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// --- Auth ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub zone_name: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    pub username: String,
    pub zone_name: String,
    pub is_admin: bool,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub kind: String, // user | admin
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifyUserRequest {
    pub field: String, // password | type | kind
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub principal_id: Uuid,
    pub name: String,
    pub kind: String, // user | admin
    pub zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInfo {
    pub principal_id: Uuid,
    pub name: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MovePathRequest {
    pub src: String,
    pub dst: String,
}

// --- Resources ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateResourceRequest {
    pub name: String,
    pub kind: String, // posix | unixfilesystem | s3 | replication | random | passthru | ...
    #[serde(default)]
    pub mover_url: String,
    #[serde(default)]
    pub vault_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifyResourceRequest {
    pub field: String, // status | host | mover_url | path | vault_path | type | kind | name
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceInfo {
    pub resource_id: Uuid,
    pub name: String,
    pub kind: String,
    pub mover_url: String,
    pub vault_path: String,
    pub status: String,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub parent_name: Option<String>,
}

// --- Collections & Objects ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCollectionRequest {
    pub path: String,
    #[serde(default)]
    pub parents: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaInfo {
    pub replica_id: Uuid,
    pub replica_num: i32,
    pub resource_name: String,
    pub physical_path: String,
    pub size_bytes: i64,
    pub checksum: Option<String>,
    pub status: crate::ReplicaStatus,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataObjectInfo {
    pub object_id: Uuid,
    pub name: String,
    pub owner: String,
    pub replicas: Vec<ReplicaInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCollectionResponse {
    pub path: String,
    pub subcollections: Vec<String>,
    pub objects: Vec<DataObjectInfo>,
}

// --- Transfers (Signed Capability Ticket Flow) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitiateUploadRequest {
    pub logical_path: String,
    pub resource_name: Option<String>,
    pub size_bytes: u64,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitiateUploadResponse {
    pub replica_id: Uuid,
    pub mover_url: String,
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizeMoverResponse {
    pub signed_receipt: String,
    pub bytes_written: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteUploadRequest {
    pub signed_receipt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitiateDownloadRequest {
    pub logical_path: String,
    pub resource_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitiateDownloadResponse {
    pub replica_id: Uuid,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub mover_url: String,
    pub ticket: String,
}

// --- AVU Metadata ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvuItem {
    pub attribute: String,
    pub value: String,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvuMutationRequest {
    pub target_kind: String, // object | collection | resource | principal
    pub logical_path: String,
    pub avu: AvuItem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAvusResponse {
    pub logical_path: String,
    pub avus: Vec<AvuItem>,
}

// --- GenQuery2 ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryRequest {
    pub query: String,
    #[serde(default)]
    pub sql_only: bool,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResponse {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub params: Option<Vec<serde_json::Value>>,
}

// --- ACLs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetAclRequest {
    pub path: String,
    pub principal: String,
    pub permission: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclEntry {
    pub principal_name: String,
    pub principal_kind: String,
    pub zone_name: String,
    pub permission_level: i16,
    pub permission_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAclsResponse {
    pub path: String,
    pub target_kind: String,
    pub owner: String,
    pub acls: Vec<AclEntry>,
}

// --- Groups ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMemberRequest {
    pub group_name: String,
    pub username: String,
}

// --- Resource Hierarchy ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceChildRequest {
    pub parent_name: String,
    pub child_name: String,
}

// --- Replication & Trim ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicateRequest {
    pub logical_path: String,
    #[serde(default)]
    pub target_resource: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicateResponse {
    pub replica_id: Uuid,
    pub replica_num: i32,
    pub resource_name: String,
    pub size_bytes: i64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrimRequest {
    pub logical_path: String,
    #[serde(default)]
    pub resource_name: Option<String>,
    #[serde(default)]
    pub min_copies: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrimResponse {
    pub trimmed_replicas: Vec<i32>,
    pub remaining_good_replicas: usize,
}

// --- Rule Execution & Delay Server ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRuleRequest {
    pub rule_text: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// INPUT parameters (`*name`, value as written, e.g. `"text"` or `1`), like the
    /// MsParamArray of a native ExecMyRuleInp.
    #[serde(default)]
    pub params: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRuleResponse {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleDelayRuleRequest {
    pub rule_name: String,
    pub rule_body: String,
    #[serde(default)]
    pub delay_seconds: i64,
    #[serde(default)]
    pub frequency: String, // e.g. "", "60s", "5m REPEAT FOREVER", "1h REPEAT 3 TIMES"
    #[serde(default)]
    pub priority: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifyDelayRuleRequest {
    pub field: String, // priority | frequency | delay_seconds | rule_body | status
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelayRuleInfo {
    pub rule_exec_id: i64,
    pub rule_name: String,
    pub user_name: String,
    pub exe_frequency: String,
    pub priority: String,
    pub exe_status: String,
    pub next_run_at: DateTime<Utc>,
    pub last_exe_time: String,
    pub last_error: String,
}

// --- User-Facing Tickets (iticket) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTicketRequest {
    pub ticket_type: String, // read | write
    pub logical_path: String,
    #[serde(default)]
    pub ticket_string: Option<String>,
    #[serde(default)]
    pub uses_limit: Option<i64>,
    #[serde(default)]
    pub write_file_limit: Option<i64>,
    #[serde(default)]
    pub write_byte_limit: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifyTicketRequest {
    pub field: String, // uses | write-file | write-byte | expire
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketInfo {
    pub ticket_id: Uuid,
    pub ticket_string: String,
    pub ticket_type: String,
    pub target_kind: String,
    pub target_path: String,
    pub owner_name: String,
    pub uses_limit: i64,
    pub uses_count: i64,
    pub write_file_limit: i64,
    pub write_file_count: i64,
    pub write_byte_limit: i64,
    pub write_byte_count: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

// --- Built-in Logical Quotas (iRODS 5.1) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetLogicalQuotaRequest {
    pub collection_path: String,
    #[serde(default)]
    pub max_objects: Option<i64>,
    #[serde(default)]
    pub max_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalQuotaInfo {
    pub collection_path: String,
    pub max_objects: Option<i64>,
    pub max_bytes: Option<i64>,
    pub current_objects: i64,
    pub current_bytes: i64,
}

// --- Resource Rebalance ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebalanceResponse {
    pub resource_name: String,
    pub replicated: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

// --- Server Version & Compatibility ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerVersionInfo {
    pub server_version: String,
    pub irods_compat_version: String,
    pub api_version: String,
    pub zone_name: String,
}

// --- Registration (ireg) & System Metadata (isysmeta) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterObjectRequest {
    pub physical_path: String,
    pub logical_path: String,
    #[serde(default)]
    pub resource_name: Option<String>,
    #[serde(default)]
    pub size_bytes: i64,
    #[serde(default)]
    pub checksum: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysMetaInfo {
    pub logical_path: String,
    pub object_id: Uuid,
    pub data_type_name: String,
    pub comment: String,
    pub expiry_ts: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifySysMetaRequest {
    pub logical_path: String,
    pub field: String, // datatype | comment | expiry
    pub value: String,
}

/// Default `rods-mover` HTTP port used when an iCommands `host:/vault/path`
/// location omits an explicit port.
pub const DEFAULT_MOVER_PORT: u16 = 8450;

/// Normalize a mover endpoint or bare hostname into a full `http(s)://host:port` URL.
/// Returns an empty string if `raw` is blank (e.g. for coordinating resources).
pub fn normalize_mover_url(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        return String::new();
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return s.to_string();
    }
    // IPv6 literal: "[::1]" vs "[::1]:9000"
    if let Some(after_bracket) = s.strip_prefix('[') {
        if let Some(close) = after_bracket.find(']') {
            let tail = &after_bracket[close + 1..];
            if tail.starts_with(':') && tail.len() > 1 {
                return format!("http://{s}");
            }
            return format!("http://{s}:{DEFAULT_MOVER_PORT}");
        }
    }
    if s.contains(':') {
        format!("http://{s}")
    } else {
        format!("http://{s}:{DEFAULT_MOVER_PORT}")
    }
}

/// Parse an iRODS `iadmin mkresc` location (`host[:port]:/vault/path` or
/// `http(s)://host:port:/vault/path`) and optional semicolon-delimited context
/// string (supporting `mover_url=...`) into `(mover_url, vault_path)`.
pub fn parse_resc_location(location: &str, context: &str) -> (String, String) {
    let loc = location.trim();
    let (mut mover_url, vault_path) = if loc.is_empty() {
        (String::new(), String::new())
    } else if let Some(scheme_idx) = loc.find("://") {
        let after_scheme = &loc[scheme_idx + 3..];
        if let Some(split) = after_scheme.find(":/") {
            let host_end = scheme_idx + 3 + split;
            (loc[..host_end].to_string(), loc[host_end + 1..].to_string())
        } else {
            (loc.to_string(), String::new())
        }
    } else if let Some(split) = loc.find(":/") {
        (
            normalize_mover_url(&loc[..split]),
            loc[split + 1..].to_string(),
        )
    } else if let Some((host, path)) = loc.rsplit_once(':') {
        // Distinguish "host:8450" (port, no vault path) from "host:relative/vault"
        if !path.is_empty() && path.chars().all(|c| c.is_ascii_digit()) {
            (normalize_mover_url(loc), String::new())
        } else {
            (normalize_mover_url(host), path.to_string())
        }
    } else {
        (normalize_mover_url(loc), String::new())
    };

    for pair in context.split(';') {
        let pair = pair.trim();
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim().eq_ignore_ascii_case("mover_url") && !v.trim().is_empty() {
                mover_url = normalize_mover_url(v);
            }
        }
    }

    (mover_url, vault_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_icommand_host_vault() {
        assert_eq!(
            parse_resc_location("node2.cluster:/var/lib/irods-ng/vault", ""),
            (
                "http://node2.cluster:8450".to_string(),
                "/var/lib/irods-ng/vault".to_string()
            )
        );
    }

    #[test]
    fn parses_host_port_vault_and_scheme() {
        assert_eq!(
            parse_resc_location("node2.cluster:9001:/data/vault", ""),
            (
                "http://node2.cluster:9001".to_string(),
                "/data/vault".to_string()
            )
        );
        assert_eq!(
            parse_resc_location("https://node2.cluster:9443:/data/vault", ""),
            (
                "https://node2.cluster:9443".to_string(),
                "/data/vault".to_string()
            )
        );
    }

    #[test]
    fn parses_ipv6_and_context_override() {
        assert_eq!(
            parse_resc_location("[::1]:/vault", ""),
            ("http://[::1]:8450".to_string(), "/vault".to_string())
        );
        assert_eq!(
            parse_resc_location(
                "node2.cluster:/vault",
                "foo=bar;mover_url=https://mover2.internal:8451"
            ),
            (
                "https://mover2.internal:8451".to_string(),
                "/vault".to_string()
            )
        );
    }

    #[test]
    fn empty_location_for_coordinating_resc() {
        assert_eq!(parse_resc_location("", ""), (String::new(), String::new()));
    }
}

