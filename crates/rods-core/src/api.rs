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

// --- Resources ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateResourceRequest {
    pub name: String,
    pub kind: String, // posix | s3 | replication | random | passthru
    #[serde(default)]
    pub mover_url: String,
    #[serde(default)]
    pub vault_path: String,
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
    pub status: String,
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
