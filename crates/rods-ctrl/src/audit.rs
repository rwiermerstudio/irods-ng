//! Structured, machine-processable auditing subsystem for `rods-ctrl`.
//!
//! Captures **who** (`actor`), **what** (`access.category` / `access.action` / `target`),
//! **when & timing** (`timestamp` / `duration_ms`), **route of access** (`access.protocol` /
//! `access.api` / `access.client_app`), and optional **PEP / rule execution traces** (`policy`).
//!
//! Events are queued on a bounded non-blocking channel (`try_send`, capacity 8192) and
//! dispatched in micro-batches (up to 64 events or 100 ms) to one or more sinks:
//! - Rotating JSONL (NDJSON) file (`--audit-file`)
//! - HTTP NDJSON webhook (`--audit-webhook-url`)
//! - AMQP 0-9-1 topic exchange (`--audit-amqp-url-file`, behind `--features audit-amqp`)

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::Json;
use chrono::Utc;
use rods_core::{AuditEvent, AuditStats, Zeroizing};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::{authenticate, ApiError, AppState};

const AUDIT_CHANNEL_CAPACITY: usize = 8192;
const AUDIT_BATCH_SIZE: usize = 64;
const AUDIT_FLUSH_INTERVAL_MS: u64 = 100;

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub file_path: Option<PathBuf>,
    pub max_file_bytes: u64,
    pub webhook_url: Option<String>,
    pub amqp_url: Option<Zeroizing<String>>,
    #[cfg_attr(not(feature = "audit-amqp"), allow(dead_code))]
    pub amqp_exchange: String,
    pub audit_reads: bool,
    pub audit_peps: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            file_path: None,
            max_file_bytes: 100 * 1024 * 1024, // 100 MiB
            webhook_url: None,
            amqp_url: None,
            amqp_exchange: "irods_ng.audit".to_string(),
            audit_reads: false,
            audit_peps: true,
        }
    }
}

struct AuditInner {
    tx: Option<mpsc::Sender<AuditEvent>>,
    audit_reads: bool,
    audit_peps: bool,
    sinks: Vec<String>,
    emitted_total: AtomicU64,
    written_total: AtomicU64,
    dropped_total: AtomicU64,
    sink_errors_total: AtomicU64,
}

#[derive(Clone)]
pub struct AuditEmitter {
    inner: Arc<AuditInner>,
}

impl AuditEmitter {
    /// Disabled no-op emitter (zero allocations, zero background tasks).
    pub fn noop() -> Self {
        Self {
            inner: Arc::new(AuditInner {
                tx: None,
                audit_reads: false,
                audit_peps: false,
                sinks: Vec::new(),
                emitted_total: AtomicU64::new(0),
                written_total: AtomicU64::new(0),
                dropped_total: AtomicU64::new(0),
                sink_errors_total: AtomicU64::new(0),
            }),
        }
    }

    /// Initialize configured audit sinks and spawn the background batching dispatcher.
    /// Returns a no-op emitter if no sinks are configured.
    pub fn start(cfg: AuditConfig) -> Result<Self> {
        let mut sink_labels = Vec::new();

        let file_sink = match cfg.file_path {
            Some(ref path) => {
                let sink = JsonlFileSink::open(path.clone(), cfg.max_file_bytes)?;
                sink_labels.push(format!("file:{}", path.display()));
                Some(sink)
            }
            None => None,
        };

        let webhook_sink = cfg.webhook_url.as_ref().map(|url| {
            sink_labels.push(format!("webhook:{url}"));
            WebhookSink::new(url.clone())
        });

        #[cfg(feature = "audit-amqp")]
        let amqp_sink = cfg.amqp_url.as_ref().map(|url| {
            sink_labels.push(format!("amqp:{}", cfg.amqp_exchange));
            AmqpSink::new(url.clone(), cfg.amqp_exchange.clone())
        });

        #[cfg(not(feature = "audit-amqp"))]
        if cfg.amqp_url.is_some() {
            warn!(
                "AMQP audit URL configured, but rods-ctrl was compiled without `--features audit-amqp`; AMQP sink disabled"
            );
        }

        if sink_labels.is_empty() {
            return Ok(Self::noop());
        }

        let (tx, rx) = mpsc::channel::<AuditEvent>(AUDIT_CHANNEL_CAPACITY);
        let inner = Arc::new(AuditInner {
            tx: Some(tx),
            audit_reads: cfg.audit_reads,
            audit_peps: cfg.audit_peps,
            sinks: sink_labels.clone(),
            emitted_total: AtomicU64::new(0),
            written_total: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            sink_errors_total: AtomicU64::new(0),
        });

        info!(
            sinks = ?sink_labels,
            audit_reads = cfg.audit_reads,
            audit_peps = cfg.audit_peps,
            "Audit subsystem started"
        );

        let bg_inner = inner.clone();
        tokio::spawn(async move {
            run_dispatcher(
                rx,
                bg_inner,
                file_sink,
                webhook_sink,
                #[cfg(feature = "audit-amqp")]
                amqp_sink,
            )
            .await;
        });

        Ok(Self { inner })
    }

    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        self.inner.tx.is_some()
    }

    #[inline(always)]
    pub fn audit_reads(&self) -> bool {
        self.inner.audit_reads
    }

    #[inline(always)]
    pub fn audit_peps(&self) -> bool {
        self.inner.audit_peps
    }

    /// Non-blocking enqueue of an `AuditEvent`. Drops silently (incrementing `dropped_total`)
    /// if the bounded channel is full, so auditing never stalls data-plane requests.
    pub fn emit(&self, mut ev: AuditEvent) {
        let Some(ref tx) = self.inner.tx else {
            return;
        };
        if ev.access.is_read && !self.inner.audit_reads {
            return;
        }
        ev.redact_secrets();
        self.inner.emitted_total.fetch_add(1, Ordering::Relaxed);
        if tx.try_send(ev).is_err() {
            self.inner.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> AuditStats {
        AuditStats {
            enabled: self.is_enabled(),
            audit_reads: self.inner.audit_reads,
            audit_peps: self.inner.audit_peps,
            sinks: self.inner.sinks.clone(),
            emitted_total: self.inner.emitted_total.load(Ordering::Relaxed),
            written_total: self.inner.written_total.load(Ordering::Relaxed),
            dropped_total: self.inner.dropped_total.load(Ordering::Relaxed),
            sink_errors_total: self.inner.sink_errors_total.load(Ordering::Relaxed),
        }
    }
}

async fn run_dispatcher(
    mut rx: mpsc::Receiver<AuditEvent>,
    inner: Arc<AuditInner>,
    mut file_sink: Option<JsonlFileSink>,
    webhook_sink: Option<WebhookSink>,
    #[cfg(feature = "audit-amqp")] mut amqp_sink: Option<AmqpSink>,
) {
    let mut batch: Vec<AuditEvent> = Vec::with_capacity(AUDIT_BATCH_SIZE);
    let mut ticker = tokio::time::interval(Duration::from_millis(AUDIT_FLUSH_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe_ev = rx.recv() => {
                match maybe_ev {
                    Some(ev) => {
                        batch.push(ev);
                        while batch.len() < AUDIT_BATCH_SIZE {
                            match rx.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= AUDIT_BATCH_SIZE {
                            flush_batch(
                                &mut batch,
                                &inner,
                                &mut file_sink,
                                &webhook_sink,
                                #[cfg(feature = "audit-amqp")]
                                &mut amqp_sink,
                            ).await;
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_batch(
                                &mut batch,
                                &inner,
                                &mut file_sink,
                                &webhook_sink,
                                #[cfg(feature = "audit-amqp")]
                                &mut amqp_sink,
                            ).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    flush_batch(
                        &mut batch,
                        &inner,
                        &mut file_sink,
                        &webhook_sink,
                        #[cfg(feature = "audit-amqp")]
                        &mut amqp_sink,
                    ).await;
                }
            }
        }
    }
}

async fn flush_batch(
    batch: &mut Vec<AuditEvent>,
    inner: &AuditInner,
    file_sink: &mut Option<JsonlFileSink>,
    webhook_sink: &Option<WebhookSink>,
    #[cfg(feature = "audit-amqp")] amqp_sink: &mut Option<AmqpSink>,
) {
    let mut serialized: Vec<(String, String)> = Vec::with_capacity(batch.len());
    for ev in batch.drain(..) {
        match serde_json::to_string(&ev) {
            Ok(line) => serialized.push((ev.routing_key(), line)),
            Err(e) => {
                warn!(error = %e, "failed to serialize audit event");
                inner.sink_errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if serialized.is_empty() {
        return;
    }

    let count = serialized.len() as u64;
    let mut any_ok = false;

    if let Some(ref mut fsink) = file_sink {
        match fsink.write_batch(&serialized) {
            Ok(()) => any_ok = true,
            Err(e) => {
                warn!(error = %e, "audit file sink write failed");
                inner.sink_errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    if let Some(ref wsink) = webhook_sink {
        match wsink.send_batch(&serialized).await {
            Ok(()) => any_ok = true,
            Err(e) => {
                warn!(error = %e, "audit webhook sink delivery failed");
                inner.sink_errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(feature = "audit-amqp")]
    if let Some(ref mut asink) = amqp_sink {
        match asink.publish_batch(&serialized).await {
            Ok(()) => any_ok = true,
            Err(e) => {
                warn!(error = %e, "audit AMQP sink publish failed");
                inner.sink_errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    if any_ok {
        inner.written_total.fetch_add(count, Ordering::Relaxed);
    }
}

/// Rotating JSONL (NDJSON) file sink with `0640` permissions on Unix.
struct JsonlFileSink {
    path: PathBuf,
    max_bytes: u64,
    current_bytes: u64,
    writer: BufWriter<File>,
}

impl JsonlFileSink {
    fn open(path: PathBuf, max_bytes: u64) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create audit log dir {}", parent.display()))?;
            }
        }
        let file = open_audit_file(&path)?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            current_bytes,
            writer: BufWriter::new(file),
        })
    }

    fn write_batch(&mut self, lines: &[(String, String)]) -> Result<()> {
        let batch_bytes: u64 = lines.iter().map(|(_, s)| s.len() as u64 + 1).sum();
        if self.max_bytes > 0
            && self.current_bytes > 0
            && self.current_bytes.saturating_add(batch_bytes) > self.max_bytes
        {
            self.rotate()?;
        }
        for (_, line) in lines {
            self.writer.write_all(line.as_bytes())?;
            self.writer.write_all(b"\n")?;
        }
        self.writer.flush()?;
        self.current_bytes = self.current_bytes.saturating_add(batch_bytes);
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        self.writer.flush()?;
        let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let rotated = rotated_path(&self.path, &ts.to_string());
        fs::rename(&self.path, &rotated).with_context(|| {
            format!(
                "rotate audit log {} -> {}",
                self.path.display(),
                rotated.display()
            )
        })?;
        let file = open_audit_file(&self.path)?;
        self.writer = BufWriter::new(file);
        self.current_bytes = 0;
        Ok(())
    }
}

fn open_audit_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o640);
    }
    opts.open(path)
        .with_context(|| format!("open audit log file {}", path.display()))
}

fn rotated_path(path: &Path, stamp: &str) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit");
    let ext = path.extension().and_then(|s| s.to_str());
    let name = match ext {
        Some(e) => format!("{stem}.{stamp}.{e}"),
        None => format!("{stem}.{stamp}"),
    };
    parent.join(name)
}

/// Batched NDJSON HTTP webhook sink (compatible with Vector, Fluent Bit, Loki, OpenSearch).
struct WebhookSink {
    url: String,
    client: reqwest::Client,
}

impl WebhookSink {
    fn new(url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { url, client }
    }

    async fn send_batch(&self, lines: &[(String, String)]) -> Result<()> {
        let mut body = String::new();
        for (_, line) in lines {
            body.push_str(line);
            body.push('\n');
        }
        let resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("webhook returned HTTP {}", resp.status());
        }
        Ok(())
    }
}

/// AMQP 0-9-1 topic exchange sink (RabbitMQ / LavinMQ), enabled via `--features audit-amqp`.
#[cfg(feature = "audit-amqp")]
struct AmqpSink {
    url: Zeroizing<String>,
    exchange: String,
    channel: Option<lapin::Channel>,
}

#[cfg(feature = "audit-amqp")]
impl AmqpSink {
    fn new(url: Zeroizing<String>, exchange: String) -> Self {
        Self {
            url,
            exchange,
            channel: None,
        }
    }

    async fn ensure_channel(&mut self) -> Result<&lapin::Channel> {
        let need_connect = match self.channel {
            Some(ref ch) => !ch.status().connected(),
            None => true,
        };
        if need_connect {
            let conn =
                lapin::Connection::connect(&self.url, lapin::ConnectionProperties::default())
                    .await
                    .context("connect to AMQP broker")?;
            let ch = conn.create_channel().await.context("create AMQP channel")?;
            ch.exchange_declare(
                &self.exchange,
                lapin::ExchangeKind::Topic,
                lapin::options::ExchangeDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                lapin::types::FieldTable::default(),
            )
            .await
            .with_context(|| format!("declare AMQP topic exchange '{}'", self.exchange))?;
            self.channel = Some(ch);
        }
        Ok(self.channel.as_ref().expect("channel just initialized"))
    }

    async fn publish_batch(&mut self, lines: &[(String, String)]) -> Result<()> {
        let exchange = self.exchange.clone();
        let ch = match self.ensure_channel().await {
            Ok(c) => c.clone(),
            Err(e) => {
                self.channel = None;
                return Err(e);
            }
        };
        let props = lapin::BasicProperties::default()
            .with_content_type("application/json".into())
            .with_delivery_mode(2); // persistent
        for (routing_key, payload) in lines {
            let res = ch
                .basic_publish(
                    &exchange,
                    routing_key,
                    lapin::options::BasicPublishOptions::default(),
                    payload.as_bytes(),
                    props.clone(),
                )
                .await;
            if let Err(e) = res {
                self.channel = None;
                return Err(e.into());
            }
        }
        Ok(())
    }
}

/// `GET /v1/audit/stats` — admin-only telemetry for the audit subsystem.
pub(crate) async fn audit_stats_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuditStats>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    Ok(Json(state.audit.stats()))
}

/// Classify an HTTP `(Method, MatchedPath)` into `(category, action, is_read)`.
/// Returns `None` for health/probe endpoints that should not be audited.
pub(crate) fn classify_http_route(
    method: &Method,
    matched_path: &str,
) -> Option<(&'static str, &'static str, bool)> {
    match (method.as_str(), matched_path) {
        ("GET", "/healthz") | ("GET", "/readyz") | ("GET", "/v1/version") => None,
        ("GET", "/v1/audit/stats") => Some(("admin", "admin.audit.stats", true)),
        ("POST", "/v1/auth/login") => Some(("auth", "auth.login", false)),

        // Users & groups
        ("POST", "/v1/users") => Some(("admin", "admin.user.create", false)),
        ("GET", "/v1/users") => Some(("admin", "admin.user.list", true)),
        ("PATCH", "/v1/users/{name}") => Some(("admin", "admin.user.modify", false)),
        ("DELETE", "/v1/users/{name}") => Some(("admin", "admin.user.delete", false)),
        ("POST", "/v1/groups") => Some(("admin", "admin.group.create", false)),
        ("GET", "/v1/groups") => Some(("admin", "admin.group.list", true)),
        ("DELETE", "/v1/groups/{name}") => Some(("admin", "admin.group.delete", false)),
        ("POST", "/v1/groups/members") => Some(("admin", "admin.group.add_member", false)),
        ("DELETE", "/v1/groups/members") => Some(("admin", "admin.group.remove_member", false)),

        // Resources
        ("POST", "/v1/resources") => Some(("admin", "admin.resource.create", false)),
        ("GET", "/v1/resources") => Some(("admin", "admin.resource.list", true)),
        ("PATCH", "/v1/resources/{name}") => Some(("admin", "admin.resource.modify", false)),
        ("DELETE", "/v1/resources/{name}") => Some(("admin", "admin.resource.delete", false)),
        ("POST", "/v1/resources/children") => Some(("admin", "admin.resource.add_child", false)),
        ("DELETE", "/v1/resources/children") => {
            Some(("admin", "admin.resource.remove_child", false))
        }
        ("POST", "/v1/resources/{name}/rebalance") => {
            Some(("admin", "admin.resource.rebalance", false))
        }

        // Collections & Data Objects
        ("POST", "/v1/collections") => Some(("collection", "collection.create", false)),
        ("GET", "/v1/collections/list") => Some(("collection", "collection.list", true)),
        ("DELETE", "/v1/objects") => Some(("data", "data.delete", false)),
        ("POST", "/v1/objects/move") => Some(("data", "data.move", false)),
        ("POST", "/v1/objects/register") => Some(("data", "data.register", false)),
        ("GET", "/v1/objects/sysmeta") => Some(("data", "data.stat", true)),
        ("PATCH", "/v1/objects/sysmeta") => Some(("data", "data.sysmeta.modify", false)),
        ("POST", "/v1/objects/replicate") => Some(("data", "data.replicate", false)),
        ("POST", "/v1/objects/trim") => Some(("data", "data.trim", false)),
        ("POST", "/v1/objects/restore") => Some(("data", "data.restore", false)),
        ("GET", "/v1/objects/restore") => Some(("data", "data.restore.status", true)),

        // Transfers
        ("POST", "/v1/transfers/upload/initiate") => Some(("data", "data.upload.initiate", false)),
        ("POST", "/v1/transfers/upload/complete") => Some(("data", "data.upload", false)),
        ("POST", "/v1/transfers/download/initiate") => Some(("data", "data.download", true)),

        // Metadata & ACLs
        ("POST", "/v1/avus") => Some(("metadata", "metadata.add", false)),
        ("GET", "/v1/avus") => Some(("metadata", "metadata.list", true)),
        ("DELETE", "/v1/avus") => Some(("metadata", "metadata.delete", false)),
        ("POST", "/v1/acls") => Some(("acl", "acl.modify", false)),
        ("GET", "/v1/acls") => Some(("acl", "acl.list", true)),

        // Query, Rules, Quotas, Tickets, PEPs
        ("POST", "/v1/query") => Some(("query", "query.exec", true)),
        ("POST", "/v1/rules/exec") => Some(("policy", "rule.exec", false)),
        ("POST", "/v1/rules/delay") => Some(("policy", "rule.delay.schedule", false)),
        ("GET", "/v1/rules/delay") => Some(("policy", "rule.delay.list", true)),
        ("PATCH", "/v1/rules/delay/{id}") => Some(("policy", "rule.delay.modify", false)),
        ("DELETE", "/v1/rules/delay/{id}") => Some(("policy", "rule.delay.delete", false)),
        ("POST", "/v1/quotas") => Some(("admin", "admin.quota.set", false)),
        ("GET", "/v1/quotas") => Some(("admin", "admin.quota.list", true)),
        ("DELETE", "/v1/quotas") => Some(("admin", "admin.quota.delete", false)),
        ("POST", "/v1/tickets") => Some(("ticket", "ticket.create", false)),
        ("GET", "/v1/tickets") => Some(("ticket", "ticket.list", true)),
        ("PATCH", "/v1/tickets/{ticket}") => Some(("ticket", "ticket.modify", false)),
        ("DELETE", "/v1/tickets/{ticket}") => Some(("ticket", "ticket.delete", false)),
        ("POST", "/v1/admin/reload_peps") => Some(("admin", "admin.pep.reload", false)),
        ("POST", "/v1/internal/genquery1") => Some(("query", "query.internal", true)),
        ("POST", "/v1/internal/msi") => Some(("policy", "msi.exec", false)),

        _ => Some(("other", "http.request", method == Method::GET)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rods_core::{
        AuditAccess, AuditActor, AuditOutcome, AuditPolicyTrace, AuditTarget, AUDIT_SCHEMA_VERSION,
    };
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn sample_event(action: &str, is_read: bool) -> AuditEvent {
        let mut details = BTreeMap::new();
        details.insert("password".into(), "top-secret".into());
        details.insert("note".into(), "ok".into());
        AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION.into(),
            event_id: Uuid::new_v4(),
            request_id: Some("req-test".into()),
            timestamp: Utc::now(),
            duration_ms: 4.2,
            outcome: AuditOutcome {
                status: "ok".into(),
                code: 200,
                error: None,
            },
            actor: AuditActor {
                username: "alice".into(),
                zone: "tempZone".into(),
                is_admin: false,
                ..Default::default()
            },
            access: AuditAccess {
                category: "data".into(),
                action: action.into(),
                protocol: "http_rest".into(),
                api: "POST /v1/transfers/upload/complete".into(),
                client_app: "rods-cli/iput".into(),
                is_read,
            },
            target: AuditTarget {
                kind: Some("object".into()),
                logical_path: Some("/tempZone/home/alice/data.csv".into()),
                details,
                ..Default::default()
            },
            policy: AuditPolicyTrace::default(),
        }
    }

    #[tokio::test]
    async fn file_sink_writes_redacted_jsonl_and_filters_reads_by_default() {
        let dir = std::env::temp_dir().join(format!("rods_audit_test_{}", Uuid::new_v4()));
        let file = dir.join("audit.jsonl");

        let emitter = AuditEmitter::start(AuditConfig {
            file_path: Some(file.clone()),
            max_file_bytes: 1024 * 1024,
            audit_reads: false,
            ..Default::default()
        })
        .unwrap();

        emitter.emit(sample_event("data.download", true)); // filtered out
        emitter.emit(sample_event("data.upload", false)); // kept

        tokio::time::sleep(Duration::from_millis(250)).await;

        let stats = emitter.stats();
        assert!(stats.enabled);
        assert!(!stats.audit_reads);
        assert_eq!(stats.emitted_total, 1);
        assert_eq!(stats.written_total, 1);
        assert_eq!(stats.dropped_total, 0);

        let content = fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("top-secret"));
        assert!(lines[0].contains("[REDACTED]"));
        let parsed: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.access.action, "data.upload");
        assert_eq!(parsed.actor.username, "alice");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_sink_rotates_when_max_bytes_exceeded() {
        let dir = std::env::temp_dir().join(format!("rods_audit_rot_{}", Uuid::new_v4()));
        let file = dir.join("audit.jsonl");

        let mut sink = JsonlFileSink::open(file.clone(), 200).unwrap();
        let line = serde_json::to_string(&sample_event("data.upload", false)).unwrap();
        sink.write_batch(&[("data.upload.http_rest".into(), line.clone())])
            .unwrap();
        // Second write exceeds 200 bytes and triggers rotation
        sink.write_batch(&[("data.upload.http_rest".into(), line)])
            .unwrap();

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 2, "expected active audit.jsonl + 1 rotated file");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_classification_marks_reads_and_mutations() {
        assert_eq!(classify_http_route(&Method::GET, "/healthz"), None);
        assert_eq!(
            classify_http_route(&Method::POST, "/v1/transfers/upload/complete"),
            Some(("data", "data.upload", false))
        );
        assert_eq!(
            classify_http_route(&Method::POST, "/v1/transfers/download/initiate"),
            Some(("data", "data.download", true))
        );
        assert_eq!(
            classify_http_route(&Method::GET, "/v1/collections/list"),
            Some(("collection", "collection.list", true))
        );
        assert_eq!(
            classify_http_route(&Method::POST, "/v1/avus"),
            Some(("metadata", "metadata.add", false))
        );
    }
}
