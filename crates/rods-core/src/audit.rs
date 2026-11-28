//! Machine-processable structured audit event schema (`AuditEvent` v1).
//!
//! Designed for JSONL (NDJSON) file logs, AMQP topic exchanges, and webhook/SIEM ingestion.
//! Every event captures **who** (`actor`), **what** (`access.category` / `access.action` /
//! `target`), **when & timing** (`timestamp` / `duration_ms`), **route of access**
//! (`access.protocol` / `access.api` / `access.client_app`), and optional **policy/rule**
//! execution traces (`policy`).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const AUDIT_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: String,
    pub event_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub duration_ms: f64,
    pub outcome: AuditOutcome,
    pub actor: AuditActor,
    pub access: AuditAccess,
    pub target: AuditTarget,
    #[serde(default, skip_serializing_if = "AuditPolicyTrace::is_empty")]
    pub policy: AuditPolicyTrace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditOutcome {
    /// `"ok"` | `"denied"` | `"error"`
    pub status: String,
    pub code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditActor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<Uuid>,
    pub username: String,
    pub zone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_user: Option<String>,
    pub is_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAccess {
    /// High-level access group: `data` | `collection` | `metadata` | `acl` | `auth` | `admin` | `ticket` | `policy` | `query`
    pub category: String,
    /// Specific normalized action, e.g. `data.upload`, `metadata.add`, `admin.resource.create`
    pub action: String,
    /// Access route protocol: `http_rest` | `irods_xml` | `irods_native` | `delay_server`
    pub protocol: String,
    /// API endpoint or iRODS API number, e.g. `POST /v1/resources` or `DATA_OBJ_PUT_AN (606)`
    pub api: String,
    /// Calling client application, e.g. `rods-cli/iput`, `davrods`, `yoda-portal`, `python-irodsclient`
    pub client_app: String,
    /// True for read-only operations (controlled by `--audit-reads` opt-in).
    #[serde(default)]
    pub is_read: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditTarget {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditPolicyTrace {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peps: Vec<PepAuditEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleAuditEntry>,
}

impl AuditPolicyTrace {
    pub fn is_empty(&self) -> bool {
        self.peps.is_empty() && self.rules.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PepAuditEntry {
    pub pep: String,
    /// `"pre"` | `"post"`
    pub phase: String,
    /// `"rust_fast"` | `"python_uds"` | `"python_http"`
    pub engine: String,
    /// `"allow"` | `"deny"` | `"error"`
    pub decision: String,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleAuditEntry {
    pub rule_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_exec_id: Option<i64>,
    pub status: i32,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditStats {
    pub enabled: bool,
    pub audit_reads: bool,
    pub audit_peps: bool,
    pub sinks: Vec<String>,
    pub emitted_total: u64,
    pub written_total: u64,
    pub dropped_total: u64,
    pub sink_errors_total: u64,
}

impl AuditEvent {
    /// AMQP topic routing key: `<action>.<protocol>` (e.g. `data.upload.irods_native`,
    /// `admin.resource.create.http_rest`), allowing consumers to bind on `data.#`, `*.http_rest`, etc.
    pub fn routing_key(&self) -> String {
        format!("{}.{}", self.access.action, self.access.protocol)
    }

    /// Redact any sensitive keys from `target.details` in place before serialization.
    pub fn redact_secrets(&mut self) {
        for (k, v) in self.target.details.iter_mut() {
            let lower = k.to_ascii_lowercase();
            if lower.contains("pass")
                || lower.contains("secret")
                || lower.contains("token")
                || lower.contains("key")
                || lower == "a_pw"
            {
                *v = "[REDACTED]".to_string();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_key_and_secret_redaction_work() {
        let mut details = BTreeMap::new();
        details.insert("password".into(), "supersecret".into());
        details.insert("a_pw".into(), "hunter2".into());
        details.insert("resource".into(), "irodsResc".into());

        let mut ev = AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION.into(),
            event_id: Uuid::new_v4(),
            request_id: Some("req-1".into()),
            timestamp: Utc::now(),
            duration_ms: 12.5,
            outcome: AuditOutcome {
                status: "ok".into(),
                code: 200,
                error: None,
            },
            actor: AuditActor {
                username: "rods".into(),
                zone: "tempZone".into(),
                is_admin: true,
                ..Default::default()
            },
            access: AuditAccess {
                category: "data".into(),
                action: "data.upload".into(),
                protocol: "irods_native".into(),
                api: "DATA_OBJ_PUT_AN (606)".into(),
                client_app: "davrods".into(),
                is_read: false,
            },
            target: AuditTarget {
                kind: Some("object".into()),
                logical_path: Some("/tempZone/home/rods/a.txt".into()),
                details,
                ..Default::default()
            },
            policy: AuditPolicyTrace::default(),
        };

        assert_eq!(ev.routing_key(), "data.upload.irods_native");
        ev.redact_secrets();
        assert_eq!(ev.target.details["password"], "[REDACTED]");
        assert_eq!(ev.target.details["a_pw"], "[REDACTED]");
        assert_eq!(ev.target.details["resource"], "irodsResc");

        let json = serde_json::to_string(&ev).unwrap();
        assert!(!json.contains("supersecret"));
        assert!(!json.contains("hunter2"));
    }
}
