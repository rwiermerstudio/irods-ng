//! High-efficiency Policy Enforcement Point (PEP) dispatcher for `rods-ctrl`.
//!
//! Design highlights:
//! - **Zero-cost unregistered PEPs**: At startup (and on reload), `PepDispatcher`
//!   fetches `/v1/peps` from `rods-rule-engine` and populates an atomic `[u64; 4]`
//!   bitset. Unregistered PEPs short-circuit in a single bit-test without
//!   allocating `PepContext`, minting a JWT, or touching IPC.
//! - **Sync pre / configurable async post**: Pre-PEPs run synchronously and
//!   abort with the returned iRODS error code on denial. Post-PEPs default to
//!   `AsyncQueued` (bounded Tokio worker pool) so write latency stays minimal,
//!   or `Sync` via `RODS_PEP_POST_MODE=sync`.
//! - **Unix Domain Socket & HTTP/1.1 keep-alive**: Supports both `unix:///...`
//!   and `http://...` endpoints via pooled `reqwest::Client`.
//! - **Re-entrancy guard**: Enforces `max_depth` to prevent infinite PEP loops.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use rods_core::irods::err;
use rods_core::{
    AuditAccess, AuditActor, AuditEvent, AuditOutcome, AuditPolicyTrace, AuditTarget,
    PepAuditEntry, AUDIT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::audit::AuditEmitter;

/// Known static and dynamic iRODS PEPs mapped to bitset indices for O(1) lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum PepId {
    // Dynamic DataObj API PEPs
    ApiDataObjPutPre = 0,
    ApiDataObjCreatePre = 1,
    ApiDataObjCreateAndStatPre = 2,
    ApiDataObjCopyPre = 3,
    ApiDataObjTrimPre = 4,
    ApiDataObjTruncatePre = 5,

    // Dynamic Access / Auth / Query / Resource PEPs
    ApiModAccessControlPre = 6,
    ApiAuthRequestPre = 7,
    ApiAuthenticatePre = 8,
    ApiAuthenticatePost = 9,
    DatabaseGenQueryPre = 10,
    ResourceModifiedPost = 11,
    ResourceResolveHierarchyPre = 12,

    // Static ac* / py_ac* PEPs
    AcPreprocForCollCreate = 13,
    AcPreprocForRmColl = 14,
    AcPreprocForDataObjOpen = 15,
    AcDataDeletePolicy = 16,
    AcPreProcForObjRename = 17,
    AcPostProcForPut = 18,
    AcPostProcForCopy = 19,
    AcPostProcForObjRename = 20,
    AcPreProcForModifyAVUMetadata = 21,
    AcPostProcForModifyAVUMetadata = 22,
}

impl PepId {
    /// Canonical function names accepted in the rule-engine manifest.
    /// First entry is preferred when dispatching to Python PREP (Yoda uses `py_ac*`).
    pub const fn candidate_names(self) -> &'static [&'static str] {
        match self {
            Self::ApiDataObjPutPre => &["pep_api_data_obj_put_pre"],
            Self::ApiDataObjCreatePre => &["pep_api_data_obj_create_pre"],
            Self::ApiDataObjCreateAndStatPre => &["pep_api_data_obj_create_and_stat_pre"],
            Self::ApiDataObjCopyPre => &["pep_api_data_obj_copy_pre"],
            Self::ApiDataObjTrimPre => &["pep_api_data_obj_trim_pre"],
            Self::ApiDataObjTruncatePre => &["pep_api_data_obj_truncate_pre"],
            Self::ApiModAccessControlPre => &["pep_api_mod_access_control_pre"],
            Self::ApiAuthRequestPre => &["pep_api_auth_request_pre"],
            Self::ApiAuthenticatePre => &["pep_api_authenticate_pre"],
            Self::ApiAuthenticatePost => &["pep_api_authenticate_post"],
            Self::DatabaseGenQueryPre => &["pep_database_gen_query_pre"],
            Self::ResourceModifiedPost => &["pep_resource_modified_post"],
            Self::ResourceResolveHierarchyPre => &["pep_resource_resolve_hierarchy_pre"],
            Self::AcPreprocForCollCreate => &["py_acPreprocForCollCreate", "acPreprocForCollCreate"],
            Self::AcPreprocForRmColl => &["py_acPreprocForRmColl", "acPreprocForRmColl"],
            Self::AcPreprocForDataObjOpen => &["py_acPreprocForDataObjOpen", "acPreprocForDataObjOpen"],
            Self::AcDataDeletePolicy => &["py_acDataDeletePolicy", "acDataDeletePolicy"],
            Self::AcPreProcForObjRename => &["py_acPreProcForObjRename", "acPreProcForObjRename"],
            Self::AcPostProcForPut => &["py_acPostProcForPut", "acPostProcForPut"],
            Self::AcPostProcForCopy => &["py_acPostProcForCopy", "acPostProcForCopy"],
            Self::AcPostProcForObjRename => &["py_acPostProcForObjRename", "acPostProcForObjRename"],
            Self::AcPreProcForModifyAVUMetadata => &[
                "py_acPreProcForModifyAVUMetadata",
                "acPreProcForModifyAVUMetadata",
            ],
            Self::AcPostProcForModifyAVUMetadata => &[
                "py_acPostProcForModifyAVUMetadata",
                "acPostProcForModifyAVUMetadata",
            ],
        }
    }

    pub const fn all() -> &'static [PepId] {
        &[
            Self::ApiDataObjPutPre,
            Self::ApiDataObjCreatePre,
            Self::ApiDataObjCreateAndStatPre,
            Self::ApiDataObjCopyPre,
            Self::ApiDataObjTrimPre,
            Self::ApiDataObjTruncatePre,
            Self::ApiModAccessControlPre,
            Self::ApiAuthRequestPre,
            Self::ApiAuthenticatePre,
            Self::ApiAuthenticatePost,
            Self::DatabaseGenQueryPre,
            Self::ResourceModifiedPost,
            Self::ResourceResolveHierarchyPre,
            Self::AcPreprocForCollCreate,
            Self::AcPreprocForRmColl,
            Self::AcPreprocForDataObjOpen,
            Self::AcDataDeletePolicy,
            Self::AcPreProcForObjRename,
            Self::AcPostProcForPut,
            Self::AcPostProcForCopy,
            Self::AcPostProcForObjRename,
            Self::AcPreProcForModifyAVUMetadata,
            Self::AcPostProcForModifyAVUMetadata,
        ]
    }
}

/// Lock-free 256-bit PEP presence mask for ~1 ns fast-path checks.
pub struct AtomicPepBitset([AtomicU64; 4]);

impl AtomicPepBitset {
    pub fn empty() -> Self {
        Self([
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
        ])
    }

    #[inline(always)]
    pub fn contains(&self, id: PepId) -> bool {
        let idx = id as usize;
        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        (self.0[word].load(Ordering::Relaxed) & bit) != 0
    }

    pub fn replace(&self, words: [u64; 4]) {
        for (slot, val) in self.0.iter().zip(words.iter()) {
            slot.store(*val, Ordering::Release);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PepPostMode {
    AsyncQueued,
    Sync,
}

impl PepPostMode {
    pub fn from_env() -> Self {
        match std::env::var("RODS_PEP_POST_MODE")
            .unwrap_or_else(|_| "async".to_string())
            .to_lowercase()
            .as_str()
        {
            "sync" => Self::Sync,
            _ => Self::AsyncQueued,
        }
    }
}

/// Minimal flat context passed to `/v1/exec_pep`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PepContext {
    pub pep: String,
    pub client_user: String,
    pub client_zone: String,
    pub proxy_user: String,
    pub proxy_zone: String,
    pub is_admin: bool,
    pub session_token: String,
    pub pep_depth: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub obj_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dst_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub coll_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resc_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub physical_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub option: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub attr: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub val: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub unit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub access_level: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_zone: String,
    pub recursive: bool,
    pub write_flag: i32,
    pub open_flags: i32,
    pub opr_type: i32,
    pub data_size: i64,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub cond_input: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PepDecision {
    Allow,
    Deny { code: i32, reason: String },
}

/// Resolution returned by a native Rust `PepHandler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PepResolution {
    /// Policy definitively allows the operation; bypass Python IPC.
    AllowFast,
    /// Policy definitively denies the operation; bypass Python IPC.
    Deny { code: i32, reason: String },
    /// Handler does not cover this case; fall through to Python rule engine.
    DeferToEngine,
}

/// Extensible native Rust PEP handler trait for ultra-hot-path policies.
pub trait PepHandler: Send + Sync {
    fn handles(&self, id: PepId) -> bool;
    fn evaluate<'a>(
        &'a self,
        id: PepId,
        ctx: &'a PepContext,
    ) -> Pin<Box<dyn Future<Output = PepResolution> + Send + 'a>>;
}

/// In-memory cache of Yoda `org_lock` root paths, invalidated immediately on
/// any `org_lock` AVU mutation in `rods-ctrl`.
pub struct YodaLockCache {
    locks: RwLock<HashSet<String>>,
}

impl YodaLockCache {
    pub fn new() -> Self {
        Self {
            locks: RwLock::new(HashSet::new()),
        }
    }

    pub async fn refresh_from_db(&self, pool: &sqlx::PgPool) -> anyhow::Result<usize> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT value FROM avus WHERE attribute = 'org_lock' AND value <> ''",
        )
        .fetch_all(pool)
        .await?;
        let count = rows.len();
        let mut guard = self.locks.write().unwrap();
        guard.clear();
        for r in rows {
            guard.insert(r.trim_end_matches('/').to_string());
        }
        Ok(count)
    }

    #[cfg(test)]
    pub fn add_lock(&self, root: &str) {
        let norm = root.trim_end_matches('/');
        if !norm.is_empty() {
            self.locks.write().unwrap().insert(norm.to_string());
        }
    }

    #[cfg(test)]
    pub fn remove_lock(&self, root: &str) {
        let norm = root.trim_end_matches('/');
        self.locks.write().unwrap().remove(norm);
    }

    /// True if `path` itself or any ancestor of `path` is locked.
    pub fn is_locked(&self, path: &str) -> bool {
        let norm = path.trim_end_matches('/');
        let guard = self.locks.read().unwrap();
        if guard.is_empty() {
            return false;
        }
        guard.iter().any(|root| {
            norm == root || (norm.starts_with(root.as_str()) && norm.as_bytes().get(root.len()) == Some(&b'/'))
        })
    }

    /// True if `path`, any ancestor, or any descendant of `path` is locked.
    pub fn has_locks(&self, path: &str) -> bool {
        let norm = path.trim_end_matches('/');
        let guard = self.locks.read().unwrap();
        if guard.is_empty() {
            return false;
        }
        guard.iter().any(|root| {
            norm == root
                || (norm.starts_with(root.as_str()) && norm.as_bytes().get(root.len()) == Some(&b'/'))
                || (root.starts_with(norm) && root.as_bytes().get(norm.len()) == Some(&b'/'))
        })
    }
}

/// Native Rust fast-path implementation of Yoda's hottest `policies.py` PEPs.
/// Resolves research/deposit lock & ichmod checks in ~10 µs with zero Python IPC,
/// while deferring intake or custom rules to the Python worker pool.
pub struct YodaFastPepHandler {
    lock_cache: Arc<YodaLockCache>,
}

impl YodaFastPepHandler {
    pub fn new(lock_cache: Arc<YodaLockCache>) -> Self {
        Self { lock_cache }
    }

    fn space_of(path: &str) -> &'static str {
        // /<zone>/home/<group>/...
        let mut parts = path.trim_start_matches('/').split('/');
        let _zone = parts.next();
        let home = parts.next();
        let group = parts.next().unwrap_or("");
        if home != Some("home") {
            return "other";
        }
        if group.starts_with("research-") {
            "research"
        } else if group.starts_with("deposit-") {
            "deposit"
        } else if group.starts_with("grp-intake-") || group.starts_with("intake-") {
            "intake"
        } else if group.starts_with("vault-") {
            "vault"
        } else {
            "other"
        }
    }

    fn parent_of(path: &str) -> &str {
        path.trim_end_matches('/')
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("/")
    }

    fn is_direct_home_child(path: &str) -> bool {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        parts.len() == 3 && parts[1] == "home"
    }

    fn check_sync(&self, id: PepId, ctx: &PepContext) -> PepResolution {
        match id {
            PepId::ApiDataObjPutPre | PepId::ApiDataObjCopyPre => {
                if ctx.cond_input.contains_key("filePath") {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Physical path specification is not allowed".into(),
                    };
                }
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if id == PepId::ApiDataObjCopyPre {
                    &ctx.dst_path
                } else {
                    &ctx.obj_path
                };
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(target))
                            || self.lock_cache.is_locked(target)
                        {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::ApiDataObjCreatePre
            | PepId::ApiDataObjCreateAndStatPre
            | PepId::AcPreprocForDataObjOpen
            | PepId::ApiDataObjTruncatePre => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                match Self::space_of(&ctx.obj_path) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path))
                            || self.lock_cache.is_locked(&ctx.obj_path)
                        {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreprocForCollCreate => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.coll_path.is_empty() {
                    &ctx.coll_path
                } else {
                    &ctx.obj_path
                };
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(target)) {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Parent folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreprocForRmColl => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.coll_path.is_empty() {
                    &ctx.coll_path
                } else {
                    &ctx.obj_path
                };
                if Self::is_direct_home_child(target) {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Cannot delete or move collections directly under /home".into(),
                    };
                }
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.has_locks(target) {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder or subfolder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcDataDeletePolicy => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                match Self::space_of(&ctx.obj_path) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(&ctx.obj_path)
                            || self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path))
                        {
                            PepResolution::Deny {
                                code: err::CAT_NO_ACCESS_PERMISSION,
                                reason: "Data object is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreProcForObjRename => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let src_space = Self::space_of(&ctx.obj_path);
                let dst_space = Self::space_of(&ctx.dst_path);
                if src_space == "intake" || dst_space == "intake" {
                    return PepResolution::DeferToEngine;
                }
                if ctx.opr_type == 12 && Self::is_direct_home_child(&ctx.obj_path) {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Cannot delete or move collections directly under /home".into(),
                    };
                }
                if matches!(src_space, "research" | "deposit")
                    && (self.lock_cache.has_locks(&ctx.obj_path)
                        || self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path)))
                {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Source is locked".into(),
                    };
                }
                if matches!(dst_space, "research" | "deposit")
                    && (self.lock_cache.is_locked(Self::parent_of(&ctx.dst_path))
                        || self.lock_cache.is_locked(&ctx.dst_path))
                {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Destination is locked".into(),
                    };
                }
                PepResolution::AllowFast
            }
            PepId::ApiModAccessControlPre => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.path.is_empty() {
                    &ctx.path
                } else {
                    &ctx.obj_path
                };
                if matches!(Self::space_of(target), "research" | "deposit") {
                    PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Mod access control not allowed".into(),
                    }
                } else {
                    PepResolution::AllowFast
                }
            }
            _ => PepResolution::DeferToEngine,
        }
    }
}

impl PepHandler for YodaFastPepHandler {
    fn handles(&self, id: PepId) -> bool {
        matches!(
            id,
            PepId::ApiDataObjPutPre
                | PepId::ApiDataObjCreatePre
                | PepId::ApiDataObjCreateAndStatPre
                | PepId::ApiDataObjCopyPre
                | PepId::ApiDataObjTruncatePre
                | PepId::AcPreprocForCollCreate
                | PepId::AcPreprocForRmColl
                | PepId::AcPreprocForDataObjOpen
                | PepId::AcDataDeletePolicy
                | PepId::AcPreProcForObjRename
                | PepId::ApiModAccessControlPre
        )
    }

    fn evaluate<'a>(
        &'a self,
        id: PepId,
        ctx: &'a PepContext,
    ) -> Pin<Box<dyn Future<Output = PepResolution> + Send + 'a>> {
        let res = self.check_sync(id, ctx);
        Box::pin(async move { res })
    }
}

#[derive(Debug, Deserialize)]
struct PepManifestResp {
    peps: Vec<String>,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize)]
struct ExecPepResp {
    allowed: bool,
    #[serde(default)]
    code: i32,
    #[serde(default)]
    reason: String,
}

struct PostPepJob {
    ctx: PepContext,
}

/// A duration in seconds from the environment; 0 means "no limit" (a year, as reqwest has no
/// way to switch a client-level timeout off for one request).
fn env_secs(name: &str, default: u64) -> Duration {
    let secs = std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default);
    if secs == 0 {
        Duration::from_secs(365 * 24 * 3600)
    } else {
        Duration::from_secs(secs)
    }
}

pub struct PepDispatcher {
    enabled: bool,
    bitset: AtomicPepBitset,
    resolved_names: RwLock<HashMap<PepId, String>>,
    manifest_version: RwLock<String>,
    engine_base_url: Option<String>,
    engine_is_uds: bool,
    http: reqwest::Client,
    post_mode: PepPostMode,
    post_tx: Option<mpsc::Sender<PostPepJob>>,
    max_depth: u8,
    /// Per-request timeout for `EXEC_MY_RULE` / `/v1/rules/exec` / delayed rules
    /// (`RODS_RULE_EXEC_TIMEOUT_SECS`, 0 = none). Separate from the PEP timeout because a
    /// rule such as Yoda's copy-to-vault legitimately runs for minutes.
    rule_exec_timeout: Duration,
    native_handlers: Vec<Arc<dyn PepHandler>>,
    pub lock_cache: Arc<YodaLockCache>,
    audit: AuditEmitter,
}

impl PepDispatcher {
    /// AVUs with these attributes were just changed (and committed) somewhere. Keeps the
    /// Yoda `org_lock` cache current; it moves behind an observer in its own module next.
    pub async fn avus_changed(&self, pool: &sqlx::PgPool, attributes: &[&str]) {
        if attributes.contains(&"org_lock") {
            crate::best_effort::log_and_continue(self.lock_cache.refresh_from_db(pool).await, "org_lock cache refresh");
        }
    }

    /// Build a `PepDispatcher` from an optional rule-engine URL (`http://...` or `unix:///...`).
    /// When `RODS_PEPS_ENABLED=0` or `engine_url` is `None`, all PEP checks are no-ops (~1 ns).
    #[allow(dead_code)]
    pub fn new(engine_url: Option<String>, enabled: bool) -> Arc<Self> {
        Self::new_with_audit(engine_url, enabled, AuditEmitter::noop())
    }

    pub fn new_with_audit(
        engine_url: Option<String>,
        enabled: bool,
        audit: AuditEmitter,
    ) -> Arc<Self> {
        let post_mode = PepPostMode::from_env();
        let max_depth = std::env::var("RODS_PEP_MAX_DEPTH")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(4);

        let pep_timeout = env_secs("RODS_PEP_TIMEOUT_SECS", 15);
        let rule_exec_timeout = env_secs("RODS_RULE_EXEC_TIMEOUT_SECS", 0);
        let (http, engine_base_url, engine_is_uds) = match engine_url {
            Some(ref u) if u.starts_with("unix://") => {
                let sock = u.trim_start_matches("unix://");
                let client = reqwest::Client::builder()
                    .unix_socket(sock)
                    .pool_max_idle_per_host(32)
                    .timeout(pep_timeout)
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                (client, Some("http://localhost".to_string()), true)
            }
            Some(u) => {
                let client = reqwest::Client::builder()
                    .pool_max_idle_per_host(32)
                    .tcp_nodelay(true)
                    .timeout(pep_timeout)
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                (client, Some(u.trim_end_matches('/').to_string()), false)
            }
            None => (reqwest::Client::new(), None, false),
        };

        let (post_tx, mut post_rx) = if enabled && engine_base_url.is_some() {
            let (tx, rx) = mpsc::channel::<PostPepJob>(1024);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        if let (Some(base), Some(mut rx)) = (engine_base_url.clone(), post_rx.take()) {
            let worker_http = http.clone();
            let worker_audit = audit.clone();
            let engine_label = if engine_is_uds {
                "python_uds"
            } else {
                "python_http"
            };
            tokio::spawn(async move {
                while let Some(job) = rx.recv().await {
                    let http = worker_http.clone();
                    let audit = worker_audit.clone();
                    let url = format!("{base}/v1/exec_pep");
                    tokio::spawn(async move {
                        let started = Instant::now();
                        let res = http.post(&url).json(&job.ctx).send().await;
                        let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
                        let (decision, code, err_msg) = match res {
                            Ok(r) if r.status().is_success() => ("allow", 0, None),
                            Ok(r) => (
                                "error",
                                r.status().as_u16() as i32,
                                Some(format!("HTTP {}", r.status())),
                            ),
                            Err(e) => {
                                tracing::warn!(pep = %job.ctx.pep, error = %e, "async post-PEP dispatch failed");
                                ("error", err::FAIL_ACTION_ENCOUNTERED_ERR, Some(e.to_string()))
                            }
                        };
                        emit_pep_audit(&audit, &job.ctx, "post", engine_label, decision, code, err_msg, dur_ms);
                    });
                }
            });
        }

        let lock_cache = Arc::new(YodaLockCache::new());
        let fast_yoda = std::env::var("RODS_YODA_FAST_PEPS")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let mut native_handlers: Vec<Arc<dyn PepHandler>> = Vec::new();
        if fast_yoda {
            native_handlers.push(Arc::new(YodaFastPepHandler::new(lock_cache.clone())));
        }

        Arc::new(Self {
            enabled: enabled && engine_base_url.is_some(),
            bitset: AtomicPepBitset::empty(),
            resolved_names: RwLock::new(HashMap::new()),
            manifest_version: RwLock::new(String::new()),
            engine_base_url,
            engine_is_uds,
            http,
            post_mode,
            post_tx,
            max_depth,
            rule_exec_timeout,
            native_handlers,
            lock_cache,
            audit,
        })
    }

    /// Fetch `GET /v1/peps` from `rods-rule-engine` and populate the lock-free bitset.
    pub async fn reload_from_engine(&self) -> anyhow::Result<usize> {
        if !self.enabled {
            return Ok(0);
        }
        let Some(ref base) = self.engine_base_url else {
            return Ok(0);
        };
        let resp: PepManifestResp = self
            .http
            .get(format!("{base}/v1/peps"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let count = self.load_manifest(&resp.peps, &resp.version);
        tracing::info!(
            registered = count,
            manifest_total = resp.peps.len(),
            version = %resp.version,
            post_mode = ?self.post_mode,
            "Loaded PEP hook manifest from rods-rule-engine"
        );
        Ok(count)
    }

    /// Populate bitset from a list of PEP hook names (also used by unit tests).
    pub fn load_manifest(&self, names: &[String], version: &str) -> usize {
        let set: HashSet<&str> = names.iter().map(String::as_str).collect();
        let mut words = [0u64; 4];
        let mut resolved = HashMap::new();
        for &id in PepId::all() {
            if let Some(&matched) = id.candidate_names().iter().find(|&&cand| set.contains(cand)) {
                let idx = id as usize;
                words[idx / 64] |= 1u64 << (idx % 64);
                resolved.insert(id, matched.to_string());
            }
        }
        let count = resolved.len();
        *self.resolved_names.write().unwrap() = resolved;
        *self.manifest_version.write().unwrap() = version.to_string();
        self.bitset.replace(words);
        count
    }

    #[inline(always)]
    pub fn is_registered(&self, id: PepId) -> bool {
        self.enabled && self.bitset.contains(id)
    }

    pub fn manifest_version(&self) -> String {
        self.manifest_version.read().unwrap().clone()
    }

    /// Timeout to set on a rule-execution request (it overrides the client's PEP timeout).
    pub fn rule_exec_timeout(&self) -> Duration {
        self.rule_exec_timeout
    }

    /// Returns the UDS-or-TCP pooled HTTP client and resolved base URL for `rods-rule-engine`.
    pub fn engine_http(&self) -> (&reqwest::Client, Option<&str>) {
        (&self.http, self.engine_base_url.as_deref())
    }

    fn resolve_name(&self, id: PepId) -> Option<String> {
        self.resolved_names.read().unwrap().get(&id).cloned()
    }

    /// Evaluate a synchronous pre-PEP. If the PEP is not registered, `build_ctx`
    /// is NEVER called (zero allocation, zero IPC).
    pub async fn check_pre<F>(&self, id: PepId, depth: u8, build_ctx: F) -> PepDecision
    where
        F: FnOnce() -> PepContext,
    {
        if !self.is_registered(id) || depth >= self.max_depth {
            return PepDecision::Allow;
        }
        let Some(pep_name) = self.resolve_name(id) else {
            return PepDecision::Allow;
        };
        let mut ctx = build_ctx();
        ctx.pep = pep_name;
        ctx.pep_depth = depth.saturating_add(1);

        let started = Instant::now();
        // Native Rust fast-path handlers (~10 µs, bypasses Python IPC when resolved)
        for h in &self.native_handlers {
            if h.handles(id) {
                match h.evaluate(id, &ctx).await {
                    PepResolution::AllowFast => {
                        let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
                        emit_pep_audit(&self.audit, &ctx, "pre", "rust_fast", "allow", 0, None, dur_ms);
                        return PepDecision::Allow;
                    }
                    PepResolution::Deny { code, reason } => {
                        let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
                        emit_pep_audit(
                            &self.audit,
                            &ctx,
                            "pre",
                            "rust_fast",
                            "deny",
                            code,
                            Some(reason.clone()),
                            dur_ms,
                        );
                        return PepDecision::Deny { code, reason };
                    }
                    PepResolution::DeferToEngine => {}
                }
            }
        }

        let decision = self.call_engine(&ctx).await;
        let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
        let engine_label = if self.engine_is_uds {
            "python_uds"
        } else {
            "python_http"
        };
        match &decision {
            PepDecision::Allow => {
                emit_pep_audit(&self.audit, &ctx, "pre", engine_label, "allow", 0, None, dur_ms);
            }
            PepDecision::Deny { code, reason } => {
                emit_pep_audit(
                    &self.audit,
                    &ctx,
                    "pre",
                    engine_label,
                    "deny",
                    *code,
                    Some(reason.clone()),
                    dur_ms,
                );
            }
        }
        decision
    }

    /// Fire a post-PEP (`AsyncQueued` or `Sync` depending on `RODS_PEP_POST_MODE`).
    /// Zero-cost if the PEP is not registered.
    pub async fn fire_post<F>(&self, id: PepId, depth: u8, build_ctx: F)
    where
        F: FnOnce() -> PepContext,
    {
        if !self.is_registered(id) || depth >= self.max_depth {
            return;
        }
        let Some(pep_name) = self.resolve_name(id) else {
            return;
        };
        let mut ctx = build_ctx();
        ctx.pep = pep_name;
        ctx.pep_depth = depth.saturating_add(1);

        match self.post_mode {
            PepPostMode::Sync => {
                let started = Instant::now();
                let dec = self.call_engine(&ctx).await;
                let dur_ms = started.elapsed().as_secs_f64() * 1000.0;
                let engine_label = if self.engine_is_uds {
                    "python_uds"
                } else {
                    "python_http"
                };
                match dec {
                    PepDecision::Allow => {
                        emit_pep_audit(&self.audit, &ctx, "post", engine_label, "allow", 0, None, dur_ms);
                    }
                    PepDecision::Deny { code, reason } => {
                        emit_pep_audit(&self.audit, &ctx, "post", engine_label, "deny", code, Some(reason), dur_ms);
                    }
                }
            }
            PepPostMode::AsyncQueued => {
                if let Some(ref tx) = self.post_tx {
                    if let Err(e) = tx.try_send(PostPepJob { ctx }) {
                        tracing::warn!(error = %e, "post-PEP queue full; dropping event");
                    }
                }
            }
        }
    }

    async fn call_engine(&self, ctx: &PepContext) -> PepDecision {
        let Some(ref base) = self.engine_base_url else {
            return PepDecision::Allow;
        };
        match self
            .http
            .post(format!("{base}/v1/exec_pep"))
            .json(ctx)
            .send()
            .await
        {
            Ok(resp) => match resp.json::<ExecPepResp>().await {
                Ok(parsed) if parsed.allowed => PepDecision::Allow,
                Ok(parsed) => PepDecision::Deny {
                    code: if parsed.code != 0 { parsed.code } else { err::SYS_INVALID_INPUT_PARAM },
                    reason: parsed.reason,
                },
                Err(e) => {
                    tracing::warn!(pep = %ctx.pep, error = %e, "failed to decode PEP response");
                    PepDecision::Deny {
                        code: err::FAIL_ACTION_ENCOUNTERED_ERR,
                        reason: format!("PEP decode error: {e}"),
                    }
                }
            },
            Err(e) => {
                tracing::warn!(pep = %ctx.pep, error = %e, "PEP IPC call failed");
                PepDecision::Deny {
                    code: err::FAIL_ACTION_ENCOUNTERED_ERR,
                    reason: format!("PEP IPC error: {e}"),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_pep_audit(
    audit: &AuditEmitter,
    ctx: &PepContext,
    phase: &str,
    engine: &str,
    decision: &str,
    code: i32,
    error: Option<String>,
    duration_ms: f64,
) {
    if !audit.is_enabled() || !audit.audit_peps() {
        return;
    }
    let logical_path = if !ctx.obj_path.is_empty() {
        Some(ctx.obj_path.clone())
    } else if !ctx.coll_path.is_empty() {
        Some(ctx.coll_path.clone())
    } else if !ctx.path.is_empty() {
        Some(ctx.path.clone())
    } else {
        None
    };
    let status = match decision {
        "allow" => "ok",
        "deny" => "denied",
        _ => "error",
    };
    audit.emit(AuditEvent {
        schema_version: AUDIT_SCHEMA_VERSION.to_string(),
        event_id: Uuid::new_v4(),
        request_id: None,
        timestamp: Utc::now(),
        duration_ms,
        outcome: AuditOutcome {
            status: status.to_string(),
            code,
            error,
        },
        actor: AuditActor {
            principal_id: None,
            username: ctx.client_user.clone(),
            zone: ctx.client_zone.clone(),
            proxy_user: if ctx.proxy_user.is_empty() || ctx.proxy_user == ctx.client_user {
                None
            } else {
                Some(ctx.proxy_user.clone())
            },
            is_admin: ctx.is_admin,
            auth_scheme: None,
            source_ip: None,
        },
        access: AuditAccess {
            category: "policy".to_string(),
            action: "pep.exec".to_string(),
            protocol: engine.to_string(),
            api: ctx.pep.clone(),
            client_app: "pep-dispatcher".to_string(),
            is_read: false,
        },
        target: AuditTarget {
            kind: Some("pep".to_string()),
            logical_path,
            dst_path: if ctx.dst_path.is_empty() {
                None
            } else {
                Some(ctx.dst_path.clone())
            },
            resource: if ctx.resc_name.is_empty() {
                None
            } else {
                Some(ctx.resc_name.clone())
            },
            ..Default::default()
        },
        policy: AuditPolicyTrace {
            peps: vec![PepAuditEntry {
                pep: ctx.pep.clone(),
                phase: phase.to_string(),
                engine: engine.to_string(),
                decision: decision.to_string(),
                duration_ms,
            }],
            rules: Vec::new(),
        },
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bitset_fast_path_and_manifest_resolution() {
        let disp = PepDispatcher::new(Some("http://127.0.0.1:18090".into()), true);
        assert!(!disp.is_registered(PepId::ApiDataObjPutPre));
        assert!(!disp.is_registered(PepId::AcPreprocForCollCreate));

        let n = disp.load_manifest(
            &[
                "pep_api_data_obj_put_pre".into(),
                "py_acPreprocForCollCreate".into(),
                "pep_resource_modified_post".into(),
                "unrelated_rule".into(),
            ],
            "v1",
        );
        assert_eq!(n, 3);
        assert!(disp.is_registered(PepId::ApiDataObjPutPre));
        assert!(disp.is_registered(PepId::AcPreprocForCollCreate));
        assert!(disp.is_registered(PepId::ResourceModifiedPost));
        assert!(!disp.is_registered(PepId::ApiDataObjCopyPre));
        assert_eq!(disp.manifest_version(), "v1");
    }

    #[tokio::test]
    async fn unregistered_pep_skips_closure_and_reentrancy_guard_works() {
        let disp = PepDispatcher::new(Some("http://127.0.0.1:18090".into()), true);
        let mut called = false;
        let d = disp
            .check_pre(PepId::ApiDataObjPutPre, 0, || {
                called = true;
                PepContext::default()
            })
            .await;
        assert_eq!(d, PepDecision::Allow);
        assert!(!called, "closure must not run for unregistered PEP");

        // Even if registered, depth >= max_depth must short-circuit without IPC
        disp.load_manifest(&["pep_api_data_obj_put_pre".into()], "v2");
        let mut called_at_depth = false;
        let d2 = disp
            .check_pre(PepId::ApiDataObjPutPre, 4, || {
                called_at_depth = true;
                PepContext::default()
            })
            .await;
        assert_eq!(d2, PepDecision::Allow);
        assert!(!called_at_depth, "re-entrancy guard must block at max_depth");
    }

    #[tokio::test]
    async fn yoda_fast_pep_handler_enforces_locks_and_ichmod() {
        let cache = Arc::new(YodaLockCache::new());
        let handler = YodaFastPepHandler::new(cache.clone());
        let mut ctx = PepContext {
            obj_path: "/tempZone/home/research-initial/proj/file.txt".into(),
            ..Default::default()
        };

        // Unlocked research folder -> AllowFast
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );

        // Lock folder -> Deny for researcher, AllowFast for admin
        cache.add_lock("/tempZone/home/research-initial/proj");
        assert!(matches!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::Deny { code: err::SYS_INVALID_INPUT_PARAM, .. }
        ));
        assert!(matches!(
            handler.evaluate(PepId::AcDataDeletePolicy, &ctx).await,
            PepResolution::Deny { code: err::CAT_NO_ACCESS_PERMISSION, .. }
        ));
        ctx.is_admin = true;
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );

        // ichmod in research space -> Deny for non-admin
        ctx.is_admin = false;
        ctx.path = "/tempZone/home/research-initial/proj".into();
        assert!(matches!(
            handler.evaluate(PepId::ApiModAccessControlPre, &ctx).await,
            PepResolution::Deny { code: err::SYS_INVALID_INPUT_PARAM, .. }
        ));

        // Intake space -> DeferToEngine
        ctx.obj_path = "/tempZone/home/grp-intake-test/file.txt".into();
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::DeferToEngine
        );

        // Unlock -> AllowFast again
        cache.remove_lock("/tempZone/home/research-initial/proj");
        ctx.obj_path = "/tempZone/home/research-initial/proj/file.txt".into();
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );
    }
}
