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
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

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

/// Extensible native Rust PEP handler trait for ultra-hot-path policies.
pub trait PepHandler: Send + Sync {
    fn handles(&self, id: PepId) -> bool;
    fn evaluate<'a>(
        &'a self,
        id: PepId,
        ctx: &'a PepContext,
    ) -> Pin<Box<dyn Future<Output = PepDecision> + Send + 'a>>;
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

pub struct PepDispatcher {
    enabled: bool,
    bitset: AtomicPepBitset,
    resolved_names: RwLock<HashMap<PepId, String>>,
    manifest_version: RwLock<String>,
    engine_base_url: Option<String>,
    http: reqwest::Client,
    post_mode: PepPostMode,
    post_tx: Option<mpsc::Sender<PostPepJob>>,
    max_depth: u8,
    native_handlers: Vec<Arc<dyn PepHandler>>,
}

impl PepDispatcher {
    /// Build a `PepDispatcher` from an optional rule-engine URL (`http://...` or `unix:///...`).
    /// When `RODS_PEPS_ENABLED=0` or `engine_url` is `None`, all PEP checks are no-ops (~1 ns).
    pub fn new(engine_url: Option<String>, enabled: bool) -> Arc<Self> {
        let post_mode = PepPostMode::from_env();
        let max_depth = std::env::var("RODS_PEP_MAX_DEPTH")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(4);

        let (http, engine_base_url) = match engine_url {
            Some(ref u) if u.starts_with("unix://") => {
                let sock = u.trim_start_matches("unix://");
                let client = reqwest::Client::builder()
                    .unix_socket(sock)
                    .pool_max_idle_per_host(32)
                    .timeout(Duration::from_secs(15))
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                (client, Some("http://localhost".to_string()))
            }
            Some(u) => {
                let client = reqwest::Client::builder()
                    .pool_max_idle_per_host(32)
                    .tcp_nodelay(true)
                    .timeout(Duration::from_secs(15))
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                (client, Some(u.trim_end_matches('/').to_string()))
            }
            None => (reqwest::Client::new(), None),
        };

        let (post_tx, mut post_rx) = if enabled && engine_base_url.is_some() {
            let (tx, rx) = mpsc::channel::<PostPepJob>(1024);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        if let (Some(base), Some(mut rx)) = (engine_base_url.clone(), post_rx.take()) {
            let worker_http = http.clone();
            tokio::spawn(async move {
                while let Some(job) = rx.recv().await {
                    let http = worker_http.clone();
                    let url = format!("{base}/v1/exec_pep");
                    tokio::spawn(async move {
                        if let Err(e) = http.post(&url).json(&job.ctx).send().await {
                            tracing::warn!(pep = %job.ctx.pep, error = %e, "async post-PEP dispatch failed");
                        }
                    });
                }
            });
        }

        Arc::new(Self {
            enabled: enabled && engine_base_url.is_some(),
            bitset: AtomicPepBitset::empty(),
            resolved_names: RwLock::new(HashMap::new()),
            manifest_version: RwLock::new(String::new()),
            engine_base_url,
            http,
            post_mode,
            post_tx,
            max_depth,
            native_handlers: Vec::new(),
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

        // Native Rust fast-path handlers (if any)
        for h in &self.native_handlers {
            if h.handles(id) {
                match h.evaluate(id, &ctx).await {
                    PepDecision::Allow => {}
                    deny => return deny,
                }
            }
        }

        self.call_engine(&ctx).await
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
                let _ = self.call_engine(&ctx).await;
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
                    code: if parsed.code != 0 { parsed.code } else { -130000 },
                    reason: parsed.reason,
                },
                Err(e) => {
                    tracing::warn!(pep = %ctx.pep, error = %e, "failed to decode PEP response");
                    PepDecision::Deny {
                        code: -1097000,
                        reason: format!("PEP decode error: {e}"),
                    }
                }
            },
            Err(e) => {
                tracing::warn!(pep = %ctx.pep, error = %e, "PEP IPC call failed");
                PepDecision::Deny {
                    code: -1097000,
                    reason: format!("PEP IPC error: {e}"),
                }
            }
        }
    }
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
}
