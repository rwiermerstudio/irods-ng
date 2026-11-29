mod acl;
mod best_effort;
mod audit;
mod auth;
#[cfg(all(test, feature = "db-tests"))]
mod db_tests;
mod delay;
mod genquery1;
mod internal_api;
mod irods;
mod irods_native;
mod irods_wire;
mod mover_io;
mod native_pw;
mod pam_temp;
mod pep;
mod query;
mod quota;
mod repl;
mod resc;
mod tickets;

use rods_core::{ReplicaStatus, TargetKind};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use axum::extract::{MatchedPath, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rods_core::{
    encode_signing_key, encode_verifying_key, sign_payload, signing_key_from_b64, verify_receipt,
    verify_session, verifying_key_from_b64, AuditAccess, AuditActor, AuditEvent, AuditOutcome,
    AuditPolicyTrace, AuditTarget, AvuItem, AvuMutationRequest, CapabilityTicket,
    CompleteUploadRequest, CreateCollectionRequest, CreateResourceRequest, CreateUserRequest,
    DataObjectInfo, InitiateDownloadRequest, InitiateDownloadResponse, InitiateUploadRequest,
    InitiateUploadResponse, ListAvusResponse, ListCollectionResponse, LoginRequest, LoginResponse,
    ModifySysMetaRequest, MovePathRequest, PermissionLevel, RegisterObjectRequest, ReplicaInfo,
    ResourceInfo, ServerVersionInfo, SessionClaims, SysMetaInfo, TicketOp, AUDIT_SCHEMA_VERSION,
};
use serde::Deserialize;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use tower_http::trace::TraceLayer;
use tracing::info;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[derive(Parser, Debug)]
#[command(name = "rods-ctrl", about = "Stateless async iRODS-ng Control Plane")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Generate Ed25519 keypairs for rods-ctrl and rods-mover
    Keygen {
        /// Write the keys as files into this directory (private keys 0600:
        /// `ctrl_private_key`, `mover_private_key`; public keys 0644:
        /// `ctrl_public_key`, `mover_public_key`) instead of printing them
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Set (or reset) a user's password in the catalog. Reads the new password from
    /// --password-file, or from the first line of stdin. Also revokes the user's
    /// outstanding PAM temporary passwords.
    SetPassword {
        #[arg(long, env = "RODS_DATABASE_URL_FILE")]
        database_url_file: Option<String>,
        #[arg(long, env = "RODS_ZONE_NAME", default_value = "tempZone")]
        zone_name: String,
        /// User whose password is set
        #[arg(long)]
        user: String,
        /// File holding the new password (must be 0600 or stricter)
        #[arg(long)]
        password_file: Option<String>,
    },
    /// Run PostgreSQL migrations and idempotently bootstrap default zone & admin user
    Migrate {
        #[arg(long, env = "RODS_DATABASE_URL_FILE")]
        database_url_file: Option<String>,
        #[arg(long, env = "RODS_ZONE_NAME", default_value = "tempZone")]
        zone_name: String,
        #[arg(long, env = "RODS_ADMIN_USER", default_value = "rods")]
        admin_user: String,
        #[arg(long, env = "RODS_ADMIN_PASSWORD_FILE")]
        admin_password_file: Option<String>,
    },
    /// Run the stateless async Control Plane HTTP/2 API server (+ optional native iRODS port 1247)
    Serve {
        #[arg(long, env = "RODS_CTRL_BIND", default_value = "0.0.0.0:8080")]
        bind: SocketAddr,
        #[arg(long, env = "RODS_IRODS_BIND")]
        irods_bind: Option<SocketAddr>,
        #[arg(long, env = "RODS_IRODS_TLS_CERT")]
        irods_tls_cert: Option<String>,
        #[arg(long, env = "RODS_IRODS_TLS_KEY")]
        irods_tls_key: Option<String>,
        #[arg(long, env = "RODS_RULE_ENGINE_URL")]
        rule_engine_url: Option<String>,
        #[arg(long, env = "RODS_INTERNAL_UDS")]
        internal_uds: Option<String>,
        #[arg(long, env = "RODS_INTERNAL_SECRET_FILE")]
        internal_secret_file: Option<String>,
        #[arg(long, env = "RODS_DATABASE_URL_FILE")]
        database_url_file: Option<String>,
        #[arg(long, env = "RODS_DB_MAX_CONNS", default_value_t = 50)]
        db_max_conns: u32,
        /// Connect through PgBouncer in transaction pooling mode: skip the
        /// `extra_float_digits` startup parameter PgBouncer rejects and refuse
        /// `--auto-migrate`. Needs PgBouncer >= 1.21 with `max_prepared_statements > 0`
        /// (see README); run `migrate` directly against PostgreSQL.
        #[arg(
            long,
            env = "RODS_DB_PGBOUNCER",
            default_value_t = false,
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        db_pgbouncer: bool,
        #[arg(long, env = "RODS_CTRL_PRIVATE_KEY_FILE")]
        ctrl_private_key_file: Option<String>,
        #[arg(long, env = "RODS_MOVER_PUBLIC_KEY")]
        mover_public_key: Option<String>,
        #[arg(long, env = "RODS_MOVER_PUBLIC_KEY_FILE")]
        mover_public_key_file: Option<String>,
        #[arg(long, env = "RODS_ZONE_NAME", default_value = "tempZone")]
        zone_name: String,
        #[arg(long, env = "RODS_ADMIN_USER", default_value = "rods")]
        admin_user: String,
        #[arg(long, env = "RODS_ADMIN_PASSWORD_FILE")]
        admin_password_file: Option<String>,
        #[arg(long, env = "RODS_AUTO_MIGRATE", default_value_t = false)]
        auto_migrate: bool,
        /// Lifetime of the temporary password handed out after a PAM login and accepted
        /// by the follow-up `native` auth step (iRODS default: 14 days)
        #[arg(long, env = "RODS_PAM_PASSWORD_TTL_SECS", default_value_t = pam_temp::DEFAULT_TTL_SECS)]
        pam_password_ttl_secs: i64,
        #[arg(long, env = "RODS_QUERY_TIMEOUT_MS", default_value_t = 5000)]
        query_timeout_ms: u64,
        #[arg(long, env = "RODS_QUERY_DEFAULT_LIMIT", default_value_t = 1000)]
        query_default_limit: i64,
        #[arg(long, env = "RODS_QUERY_MAX_LIMIT", default_value_t = 10000)]
        query_max_limit: i64,
        /// Path to structured JSONL audit log file (enables file audit sink)
        #[arg(long, env = "RODS_AUDIT_FILE")]
        audit_file: Option<PathBuf>,
        /// Max bytes per audit JSONL file before automatic rotation (default: 100 MiB)
        #[arg(long, env = "RODS_AUDIT_MAX_BYTES", default_value_t = 104_857_600)]
        audit_max_bytes: u64,
        /// Optional HTTP webhook URL for batched NDJSON audit delivery
        #[arg(long, env = "RODS_AUDIT_WEBHOOK_URL")]
        audit_webhook_url: Option<String>,
        /// Path to file containing AMQP 0-9-1 broker URL (requires `--features audit-amqp`)
        #[arg(long, env = "RODS_AUDIT_AMQP_URL_FILE")]
        audit_amqp_url_file: Option<String>,
        /// AMQP topic exchange name for audit events
        #[arg(long, env = "RODS_AUDIT_AMQP_EXCHANGE", default_value = "irods_ng.audit")]
        audit_amqp_exchange: String,
        /// Opt-in: also audit read-only operations (list, download, stat, query)
        #[arg(long, env = "RODS_AUDIT_READS", default_value_t = false)]
        audit_reads: bool,
        /// Audit PEP hook evaluations (pre/post, engine, decision, duration)
        #[arg(long, env = "RODS_AUDIT_PEPS", default_value_t = true)]
        audit_peps: bool,
    },
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub pool: PgPool,
    pub ctrl_sk: SigningKey,
    pub ctrl_vk: VerifyingKey,
    pub mover_vk: VerifyingKey,
    pub http: reqwest::Client,
    pub zone_name: String,
    pub internal_secret: Option<std::sync::Arc<rods_core::Zeroizing<String>>>,
    /// HMAC key for PAM temporary passwords (derived from `ctrl_sk`, see `pam_temp`).
    pub pam_temp_key: std::sync::Arc<rods_core::Zeroizing<[u8; 32]>>,
    pub pam_password_ttl_secs: i64,
    /// Key for stored native-auth password secrets; `Some` only with `RODS_NATIVE_PASSWORDS=1`.
    pub native_pw_key: Option<std::sync::Arc<rods_core::Zeroizing<[u8; 32]>>>,
    pub query_timeout_ms: u64,
    pub query_default_limit: i64,
    pub query_max_limit: i64,
    pub auth: std::sync::Arc<dyn auth::AuthProvider>,
    pub resc_cache: resc::RescCache,
    pub pep: std::sync::Arc<pep::PepDispatcher>,
    pub audit: audit::AuditEmitter,
}

#[derive(Debug)]
pub(crate) struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

/// For the CLI commands that set passwords: the native-password key, loaded from the ctrl
/// private key (`RODS_CTRL_PRIVATE_KEY_FILE` or the credentials directory) when
/// `RODS_NATIVE_PASSWORDS` is on.
fn native_pw_key_for_cli() -> Result<Option<rods_core::Zeroizing<[u8; 32]>>> {
    if !native_pw::enabled_from_env() {
        return Ok(None);
    }
    let file = std::env::var("RODS_CTRL_PRIVATE_KEY_FILE").ok();
    let key = rods_core::require_secret(rods_core::SecretSpec {
        cred_name: "ctrl_private_key",
        file_path: file.as_deref(),
        legacy_env: "RODS_CTRL_PRIVATE_KEY",
    })
    .context("RODS_NATIVE_PASSWORDS needs the ctrl private key to store the password secret")?;
    let sk = signing_key_from_b64(&key)?;
    Ok(Some(rods_core::Zeroizing::new(native_pw::key_from_signing_key(&sk))))
}

fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))?
        .to_string();
    Ok(hash)
}

pub(crate) fn normalize_path(path: &str) -> Result<String, ApiError> {
    let trimmed = path.trim().trim_end_matches('/');
    if !trimmed.starts_with('/') || trimmed.contains("..") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("invalid logical path: {path}"),
        ));
    }
    Ok(trimmed.to_string())
}

/// Escape `\\`, `%` and `_` so `s` matches only itself in a SQL `LIKE` pattern (the
/// default escape character is the backslash). Use it for every path prefix such as
/// `format!("{}/%", like_escape(coll))`: collection names may contain `_` and `%`.
pub(crate) fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

pub(crate) fn split_logical_path(path: &str) -> Result<(String, String), ApiError> {
    let norm = normalize_path(path)?;
    let (coll, name) = norm
        .rsplit_once('/')
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "path must include collection".into()))?;
    if coll.is_empty() || name.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("invalid data object path: {path}"),
        ));
    }
    Ok((coll.to_string(), name.to_string()))
}

pub(crate) fn authenticate(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<SessionClaims, ApiError> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    verify_session(auth, &state.ctrl_vk)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("invalid session: {e}")))
}

/// Build PostgreSQL connect options from a URL, optionally in PgBouncer-compatible mode.
///
/// PgBouncer rejects the `extra_float_digits` startup parameter sqlx sends by default
/// (`unsupported startup parameter`), so it is omitted in PgBouncer mode. PostgreSQL 12+
/// already emits shortest-exact float text, so nothing is lost.
///
/// Prepared statements are left as sqlx's named, cached statements on purpose. sqlx's
/// unnamed-statement path sends Parse and Bind in separate protocol syncs, which
/// PgBouncer may route to different server connections in transaction mode (`unnamed
/// prepared statement does not exist`, `bind message supplies N parameters`). Named
/// statements work once PgBouncer >= 1.21 tracks them (`max_prepared_statements > 0`).
fn db_connect_options(database_url: &str, pgbouncer: bool) -> Result<PgConnectOptions> {
    let opts: PgConnectOptions = database_url
        .parse()
        .context("parse PostgreSQL connection URL")?;
    Ok(if pgbouncer {
        opts.extra_float_digits(None)
    } else {
        opts
    })
}

async fn connect_db(database_url: &str, max_conns: u32, pgbouncer: bool) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_conns)
        .connect_with(db_connect_options(database_url, pgbouncer)?)
        .await
        .context("connect to PostgreSQL")?;
    if pgbouncer {
        info!(
            "PgBouncer mode: requires PgBouncer >= 1.21 with max_prepared_statements > 0 \
             when pool_mode is transaction or statement"
        );
    }
    Ok(pool)
}

fn write_keygen_files(dir: &std::path::Path, ctrl_sk: &SigningKey, mover_sk: &SigningKey) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let files = [
        ("ctrl_private_key", encode_signing_key(ctrl_sk), 0o600),
        ("mover_private_key", encode_signing_key(mover_sk), 0o600),
        ("ctrl_public_key", encode_verifying_key(&ctrl_sk.verifying_key()), 0o644),
        ("mover_public_key", encode_verifying_key(&mover_sk.verifying_key()), 0o644),
    ];
    for (name, value, mode) in files {
        let path = dir.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .with_context(|| format!("create {} (refusing to overwrite)", path.display()))?;
        writeln!(f, "{value}")?;
    }
    info!(dir = %dir.display(), "wrote keypairs");
    Ok(())
}

async fn run_migrations_and_bootstrap(
    pool: &PgPool,
    zone_name: &str,
    admin_user: &str,
    admin_password: Option<&str>,
    native_key: Option<&[u8; 32]>,
) -> Result<()> {
    info!("Running PostgreSQL catalog migrations...");
    MIGRATOR.run(pool).await.context("run sqlx migrations")?;

    let existing_zone: Option<Uuid> =
        sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1")
            .bind(zone_name)
            .fetch_optional(pool)
            .await?;

    let zone_id = if let Some(id) = existing_zone {
        id
    } else {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO zones (zone_id, name, is_local) VALUES ($1, $2, TRUE)")
            .bind(id)
            .bind(zone_name)
            .execute(pool)
            .await?;
        info!(zone = zone_name, "Bootstrapped default zone");
        id
    };

    let existing_admin: Option<Uuid> =
        sqlx::query_scalar("SELECT principal_id FROM principals WHERE zone_id = $1 AND name = $2")
            .bind(zone_id)
            .bind(admin_user)
            .fetch_optional(pool)
            .await?;

    let admin_id = if let Some(id) = existing_admin {
        id
    } else {
        let Some(admin_password) = admin_password else {
            anyhow::bail!(
                "admin user '{admin_user}' does not exist yet: provide its initial password in a \
                 0600 file via --admin-password-file, $CREDENTIALS_DIRECTORY/admin_password or \
                 /run/secrets/admin_password (only needed for the first bootstrap)"
            );
        };
        let id = Uuid::new_v4();
        let pw_hash = hash_password(admin_password)?;
        sqlx::query(
            "INSERT INTO principals (principal_id, zone_id, name, kind, password_hash) \
             VALUES ($1, $2, $3, 'admin', $4)",
        )
        .bind(id)
        .bind(zone_id)
        .bind(admin_user)
        .bind(pw_hash)
        .execute(pool)
        .await?;
        native_pw::store(pool, native_key, id, admin_password).await?;
        info!(admin = admin_user, "Bootstrapped admin user");
        id
    };

    // Ensure /<zone>, /<zone>/home, /<zone>/home/<admin> collections exist
    let paths = [
        format!("/{zone_name}"),
        format!("/{zone_name}/home"),
        format!("/{zone_name}/home/{admin_user}"),
    ];
    let mut parent_id: Option<Uuid> = None;
    for p in paths {
        let cid: Option<Uuid> =
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(&p)
                .fetch_optional(pool)
                .await?;
        parent_id = Some(if let Some(id) = cid {
            id
        } else {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(parent_id)
            .bind(&p)
            .bind(admin_id)
            .execute(pool)
            .await?;
            id
        });
    }

    // The built-in `public` group, with every existing user of the zone as member
    // (migration 0008 adds users created later).
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
         VALUES ($1, $2, 'public', 'group', nextval('rods_legacy_id_seq')) \
         ON CONFLICT (zone_id, name) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(zone_id)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO principal_memberships (group_id, member_id) \
         SELECT g.principal_id, u.principal_id FROM principals g JOIN principals u ON u.zone_id = g.zone_id \
         WHERE g.zone_id = $1 AND g.name = 'public' AND g.kind = 'group' AND u.kind <> 'group' \
         ON CONFLICT DO NOTHING",
    )
    .bind(zone_id)
    .execute(pool)
    .await?;

    Ok(())
}

// --- HTTP Handlers ---

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("db not ready: {e}")))?;
    Ok("ready")
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let principal = state
        .auth
        .lookup_principal(&state.pool, &req.username, &req.zone_name)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "invalid credentials".into()))?;

    if !state.auth.verify_password(&principal, &req.password) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid credentials".into(),
        ));
    }

    let exp = Utc::now().timestamp() + 86_400;
    let claims = SessionClaims {
        principal_id: principal.principal_id,
        username: principal.username.clone(),
        zone_name: principal.zone_name.clone(),
        is_admin: principal.is_admin(),
        exp,
    };
    let token = sign_payload(&claims, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(LoginResponse {
        token,
        username: req.username,
        zone_name: req.zone_name,
        is_admin: principal.is_admin(),
        expires_at: exp,
    }))
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1")
        .bind(&claims.zone_name)
        .fetch_one(&state.pool)
        .await?;
    let pw_hash = hash_password(&req.password)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let uid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind, password_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(uid)
    .bind(zone_id)
    .bind(&req.username)
    .bind(&req.kind)
    .bind(pw_hash)
    .execute(&state.pool)
    .await?;
    native_pw::store(&state.pool, state.native_pw_key.as_deref().map(|k| &**k), uid, &req.password).await?;

    // Create home collection
    let home_parent: Option<Uuid> =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(format!("/{}/home", claims.zone_name))
            .fetch_optional(&state.pool)
            .await?;
    if let Some(pid) = home_parent {
        sqlx::query(
            "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(pid)
        .bind(format!("/{}/home/{}", claims.zone_name, req.username))
        .bind(uid)
        .execute(&state.pool)
        .await?;
    }

    Ok(StatusCode::CREATED)
}

async fn create_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceRequest>,
) -> Result<Json<ResourceInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let created = resc::create_resource_inner(
        &state,
        &req.name,
        &req.kind,
        &req.mover_url,
        &req.vault_path,
    )
    .await?;
    Ok(Json(created))
}

async fn list_resources(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let rows = sqlx::query(
        "SELECT r.resource_id, r.name, r.kind, r.mover_url, r.vault_path, r.status, \
                r.parent_id, p.name AS parent_name \
         FROM resources r \
         LEFT JOIN resources p ON r.parent_id = p.resource_id \
         ORDER BY r.name",
    )
    .fetch_all(&state.pool)
    .await?;

    let list = rows
        .into_iter()
        .map(|r| ResourceInfo {
            resource_id: r.get("resource_id"),
            name: r.get("name"),
            kind: r.get("kind"),
            mover_url: r.get("mover_url"),
            vault_path: r.get("vault_path"),
            status: r.get("status"),
            parent_id: r.get("parent_id"),
            parent_name: r.get("parent_name"),
        })
        .collect();
    Ok(Json(list))
}

async fn create_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCollectionRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target = normalize_path(&req.path)?;
    let segments: Vec<&str> = target.trim_start_matches('/').split('/').collect();
    if segments.len() < 2 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "cannot create zone root".into(),
        ));
    }

    if req.parents {
        // First find the deepest existing ancestor and verify CreateObject permission on it.
        let mut cur = String::new();
        let mut deepest_existing: Option<Uuid> = None;
        let mut all_exist = true;
        for seg in &segments {
            cur.push('/');
            cur.push_str(seg);
            let existing: Option<Uuid> =
                sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                    .bind(&cur)
                    .fetch_optional(&state.pool)
                    .await?;
            if let Some(id) = existing {
                deepest_existing = Some(id);
            } else {
                all_exist = false;
                break;
            }
        }
        if !all_exist {
            let anc_id = deepest_existing.ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    "no existing ancestor collection found".into(),
                )
            })?;
            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Collection,
                anc_id,
                PermissionLevel::CreateObject,
            )
            .await?;
        }

        let mut cur = String::new();
        let mut parent_id: Option<Uuid> = None;
        for seg in segments {
            cur.push('/');
            cur.push_str(seg);
            let existing: Option<Uuid> =
                sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                    .bind(&cur)
                    .fetch_optional(&state.pool)
                    .await?;
            parent_id = Some(if let Some(id) = existing {
                id
            } else {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(parent_id)
                .bind(&cur)
                .bind(claims.principal_id)
                .execute(&state.pool)
                .await?;
                if let Some(pid) = parent_id {
                    acl::inherit_parent_acls(&state.pool, pid, TargetKind::Collection, id).await?;
                }
                id
            });
        }
    } else {
        let (parent_path, _) = split_logical_path(&target)?;
        let parent_id: Uuid =
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(&parent_path)
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| {
                    ApiError(
                        StatusCode::NOT_FOUND,
                        format!("parent collection not found: {parent_path}"),
                    )
                })?;
        acl::require_permission(
            &state.pool,
            &claims,
            TargetKind::Collection,
            parent_id,
            PermissionLevel::CreateObject,
        )
        .await?;
        sqlx::query(
            "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(parent_id)
        .bind(&target)
        .bind(claims.principal_id)
        .execute(&state.pool)
        .await?;
    }

    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub(crate) struct PathQuery {
    pub path: String,
}

async fn list_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListCollectionResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let path = normalize_path(&q.path)?;

    let coll_id: Uuid = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
        .bind(&path)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("collection not found: {path}")))?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Collection,
        coll_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    let min_read_meta = PermissionLevel::ReadMetadata.as_i16();
    let subcollections: Vec<String> = if claims.is_admin {
        sqlx::query_scalar("SELECT path FROM collections WHERE parent_id = $1 ORDER BY path")
            .bind(coll_id)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT c.path FROM collections c \
             WHERE c.parent_id = $1 \
               AND (c.owner_id = $2 \
                    OR EXISTS (SELECT 1 FROM acls a \
                               WHERE a.target_kind = 'collection' \
                                 AND a.target_id = c.collection_id \
                                 AND a.permission_level >= $3 \
                                 AND (a.principal_id = $2 \
                                      OR a.principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $2)))) \
             ORDER BY c.path",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .bind(min_read_meta)
        .fetch_all(&state.pool)
        .await?
    };

    let obj_rows = if claims.is_admin {
        sqlx::query(
            "SELECT o.object_id, o.name, p.name AS owner \
             FROM data_objects o JOIN principals p ON o.owner_id = p.principal_id \
             WHERE o.collection_id = $1 ORDER BY o.name",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT o.object_id, o.name, p.name AS owner \
             FROM data_objects o JOIN principals p ON o.owner_id = p.principal_id \
             WHERE o.collection_id = $1 \
               AND (o.owner_id = $2 \
                    OR EXISTS (SELECT 1 FROM acls a \
                               WHERE a.target_kind = 'object' \
                                 AND a.target_id = o.object_id \
                                 AND a.permission_level >= $3 \
                                 AND (a.principal_id = $2 \
                                      OR a.principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $2)))) \
             ORDER BY o.name",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .bind(min_read_meta)
        .fetch_all(&state.pool)
        .await?
    };

    let mut objects = Vec::with_capacity(obj_rows.len());
    for row in obj_rows {
        let object_id: Uuid = row.get("object_id");
        let rep_rows = sqlx::query(
            "SELECT r.replica_id, r.replica_num, res.name AS resource_name, \
                    r.physical_path, r.size_bytes, r.checksum, r.status, r.modified_at \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 ORDER BY r.replica_num",
        )
        .bind(object_id)
        .fetch_all(&state.pool)
        .await?;

        let replicas = rep_rows
            .into_iter()
            .map(|rr| ReplicaInfo {
                replica_id: rr.get("replica_id"),
                replica_num: rr.get("replica_num"),
                resource_name: rr.get("resource_name"),
                physical_path: rr.get("physical_path"),
                size_bytes: rr.get("size_bytes"),
                checksum: rr.get("checksum"),
                status: rr.get("status"),
                modified_at: rr.get("modified_at"),
            })
            .collect();

        objects.push(DataObjectInfo {
            object_id,
            name: row.get("name"),
            owner: row.get("owner"),
            replicas,
        });
    }

    Ok(Json(ListCollectionResponse {
        path,
        subcollections,
        objects,
    }))
}

#[derive(Deserialize)]
struct DeleteObjectQuery {
    path: String,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    unregister: bool,
}

async fn require_object_unlocked(pool: &PgPool, object_id: Uuid) -> Result<(), ApiError> {
    let locked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM replicas WHERE object_id = $1 AND status IN ('intermediate', 'write_locked'))",
    )
    .bind(object_id)
    .fetch_one(pool)
    .await?;
    if locked {
        return Err(ApiError(
            StatusCode::LOCKED,
            "data object is logically locked by an active write".into(),
        ));
    }
    Ok(())
}

async fn ensure_trash_collection(
    pool: &PgPool,
    zone_name: &str,
    owner_id: Uuid,
    username: &str,
) -> Result<Uuid, ApiError> {
    let zone_root_id: Uuid =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(format!("/{zone_name}"))
            .fetch_one(pool)
            .await?;
    let segments = [
        format!("/{zone_name}/trash"),
        format!("/{zone_name}/trash/home"),
        format!("/{zone_name}/trash/home/{username}"),
    ];
    let mut parent = zone_root_id;
    for path in &segments {
        if let Some(cid) =
            sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
                .bind(path)
                .fetch_optional(pool)
                .await?
        {
            parent = cid;
        } else {
            let cid = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(cid)
            .bind(parent)
            .bind(path)
            .bind(owner_id)
            .execute(pool)
            .await?;
            parent = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(path)
                .fetch_one(pool)
                .await?;
        }
    }
    Ok(parent)
}

async fn delete_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeleteObjectQuery>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, name) = split_logical_path(&q.path)?;

    let object_id: Uuid = sqlx::query_scalar(
        "SELECT o.object_id FROM data_objects o \
         JOIN collections c ON o.collection_id = c.collection_id \
         WHERE c.path = $1 AND o.name = $2",
    )
    .bind(&coll_path)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", q.path),
        )
    })?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::DeleteObject,
    )
    .await?;

    require_object_unlocked(&state.pool, object_id).await?;

    let obj_size: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(size_bytes), 0)::BIGINT FROM replicas WHERE object_id = $1 AND status = 'good'",
    )
    .bind(object_id)
    .fetch_one(&state.pool)
    .await?;

    // Soft-delete to /<zone>/trash/home/<user> unless force=true, unregister=true, or already in trash
    let trash_prefix = format!("/{}/trash", claims.zone_name);
    if !q.force
        && !q.unregister
        && coll_path != trash_prefix
        && !coll_path.starts_with(&format!("{trash_prefix}/"))
    {
        let trash_coll_id = ensure_trash_collection(
            &state.pool,
            &claims.zone_name,
            claims.principal_id,
            &claims.username,
        )
        .await?;
        let mut trash_name = name.clone();
        let exists_in_trash: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM data_objects WHERE collection_id = $1 AND name = $2)",
        )
        .bind(trash_coll_id)
        .bind(&trash_name)
        .fetch_one(&state.pool)
        .await?;
        if exists_in_trash {
            trash_name = format!("{}.{}", name, Utc::now().timestamp());
        }
        sqlx::query(
            "UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() \
             WHERE object_id = $3",
        )
        .bind(trash_coll_id)
        .bind(&trash_name)
        .bind(object_id)
        .execute(&state.pool)
        .await?;
            best_effort::log_and_continue(
            quota::record_logical_quota_delta(&state.pool, &coll_path, -1, -obj_size).await,
            "logical quota counter update",
        );
        return Ok(StatusCode::NO_CONTENT);
    }

    // Collect physical replicas for best-effort mover cleanup after DB deletion
    let rep_rows = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url \
         FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
         WHERE r.object_id = $1",
    )
    .bind(object_id)
    .fetch_all(&state.pool)
    .await?;

    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM avus WHERE target_kind = 'object' AND target_id = $1")
        .bind(object_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM acls WHERE target_kind = 'object' AND target_id = $1")
        .bind(object_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM data_objects WHERE object_id = $1")
        .bind(object_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    best_effort::log_and_continue(
        quota::record_logical_quota_delta(&state.pool, &coll_path, -1, -obj_size).await,
        "logical quota counter update",
    );

    if !q.unregister {
        for r in rep_rows {
            let replica_id: Uuid = r.get("replica_id");
            let physical_path: String = r.get("physical_path");
            let mover_url: String = r.get("mover_url");
            repl::delete_mover_replica_best_effort(&state, replica_id, &physical_path, &mover_url)
                .await;
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

async fn version_header_middleware(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-rods-server-version"),
        HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    headers.insert(
        HeaderName::from_static("x-rods-compat-version"),
        HeaderValue::from_static("5.1.0"),
    );
    resp
}

async fn server_version(State(state): State<AppState>) -> Json<ServerVersionInfo> {
    Json(ServerVersionInfo {
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        irods_compat_version: "5.1.0".to_string(),
        api_version: "1".to_string(),
        zone_name: state.zone_name.clone(),
    })
}

/// `POST /v1/objects/register` (admin-only, `ireg`) — register an existing physical vault file
/// into the catalog without copying bytes (honoring logical locking and parent ACL inheritance).
async fn register_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterObjectRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;
    let coll_id: Uuid =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(&coll_path)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("collection not found: {coll_path}"),
                )
            })?;

    let leaf = resc::resolve_upload_leaf(&state, req.resource_name.as_deref()).await?;

    let existing_obj: Option<Uuid> = sqlx::query_scalar(
        "SELECT object_id FROM data_objects WHERE collection_id = $1 AND name = $2",
    )
    .bind(coll_id)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?;

    let is_new = existing_obj.is_none();
    if let Some(oid) = existing_obj {
        require_object_unlocked(&state.pool, oid).await?;
    }

    quota::check_logical_quota_for_write(
        &state.pool,
        &coll_path,
        if is_new { 1 } else { 0 },
        req.size_bytes.max(0),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let object_id = match existing_obj {
        Some(id) => id,
        None => {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO data_objects (object_id, collection_id, name, owner_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(coll_id)
            .bind(&obj_name)
            .bind(claims.principal_id)
            .execute(&mut *tx)
            .await?;
            id
        }
    };

    let replica_num: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(replica_num) + 1, 0) FROM replicas WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO replicas \
         (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, checksum, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(object_id)
    .bind(leaf.resource_id)
    .bind(replica_num)
    .bind(req.physical_path.trim())
    .bind(req.size_bytes.max(0))
    .bind(req.checksum.as_deref())
    .bind(ReplicaStatus::Good)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if is_new {
        acl::inherit_parent_acls(&state.pool, coll_id, TargetKind::Object, object_id).await?;
    }
    best_effort::log_and_continue(
        quota::record_logical_quota_delta(
            &state.pool,
            &coll_path,
            if is_new { 1 } else { 0 },
            req.size_bytes.max(0),
        )
        .await,
        "logical quota counter update",
    );

    Ok(StatusCode::CREATED)
}

/// `GET /v1/objects/sysmeta?path=...` (`isysmeta ls`) — inspect system metadata for a data object.
async fn get_sysmeta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<SysMetaInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&q.path)?;
    let row = sqlx::query(
        "SELECT d.object_id, d.data_type_name, d.comment, d.created_at, d.modified_at, \
                COALESCE((SELECT r.expiry_ts FROM replicas r WHERE r.object_id = d.object_id ORDER BY r.replica_num LIMIT 1), '') AS expiry_ts \
         FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(&coll_path)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", q.path),
        )
    })?;

    let object_id: Uuid = row.get("object_id");
    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    Ok(Json(SysMetaInfo {
        logical_path: format!("{coll_path}/{obj_name}"),
        object_id,
        data_type_name: row.get("data_type_name"),
        comment: row.get("comment"),
        expiry_ts: row.get("expiry_ts"),
        created_at: row.get("created_at"),
        modified_at: row.get("modified_at"),
    }))
}

/// `PATCH /v1/objects/sysmeta` (`isysmeta mod`) — modify data_type_name, comment, or expiry_ts.
async fn modify_sysmeta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ModifySysMetaRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;
    let object_id: Uuid = sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(&coll_path)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", req.logical_path),
        )
    })?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ModifyMetadata,
    )
    .await?;

    match req.field.trim().to_ascii_lowercase().as_str() {
        "datatype" | "data_type_name" => {
            sqlx::query(
                "UPDATE data_objects SET data_type_name = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(req.value.trim())
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        "comment" => {
            sqlx::query(
                "UPDATE data_objects SET comment = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(&req.value)
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        "expiry" | "expiry_ts" => {
            sqlx::query(
                "UPDATE replicas SET expiry_ts = $1, modified_at = NOW() WHERE object_id = $2",
            )
            .bind(req.value.trim())
            .bind(object_id)
            .execute(&state.pool)
            .await?;
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported sysmeta field '{other}' (expected datatype|comment|expiry)"),
            ));
        }
    }

    Ok(StatusCode::OK)
}

async fn move_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MovePathRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let src = normalize_path(&req.src)?;
    let dst = normalize_path(&req.dst)?;
    if src == dst {
        return Ok(StatusCode::OK);
    }

    // 1. Check if src is a data object
    if let Ok((src_coll, src_name)) = split_logical_path(&src) {
        let obj_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT d.object_id FROM data_objects d \
             JOIN collections c ON c.collection_id = d.collection_id \
             WHERE c.path = $1 AND d.name = $2",
        )
        .bind(&src_coll)
        .bind(&src_name)
        .fetch_optional(&state.pool)
        .await?;

        if let Some(oid) = obj_id {
            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Object,
                oid,
                PermissionLevel::ModifyObject,
            )
            .await?;
            require_object_unlocked(&state.pool, oid).await?;

            // If dst is an existing collection, move inside it keeping src_name
            let dst_is_coll: Option<Uuid> =
                sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                    .bind(&dst)
                    .fetch_optional(&state.pool)
                    .await?;
            let (dst_coll_id, dst_name) = if let Some(cid) = dst_is_coll {
                (cid, src_name)
            } else {
                let (d_coll, d_name) = split_logical_path(&dst)?;
                let cid: Uuid =
                    sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                        .bind(&d_coll)
                        .fetch_optional(&state.pool)
                        .await?
                        .ok_or_else(|| {
                            ApiError(
                                StatusCode::NOT_FOUND,
                                format!("destination collection not found: {d_coll}"),
                            )
                        })?;
                (cid, d_name)
            };

            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Collection,
                dst_coll_id,
                PermissionLevel::CreateObject,
            )
            .await?;

            sqlx::query(
                "UPDATE data_objects SET collection_id = $1, name = $2, modified_at = now() \
                 WHERE object_id = $3",
            )
            .bind(dst_coll_id)
            .bind(&dst_name)
            .bind(oid)
            .execute(&state.pool)
            .await?;
            return Ok(StatusCode::OK);
        }
    }

    // 2. Otherwise check if src is a collection
    let src_cid: Uuid =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(&src)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("path not found: {src}")))?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Collection,
        src_cid,
        PermissionLevel::ModifyObject,
    )
    .await?;

    let (dst_parent_path, _) = split_logical_path(&dst)?;
    let dst_parent_id: Uuid =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(&dst_parent_path)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("destination parent collection not found: {dst_parent_path}"),
                )
            })?;

    if dst == src || dst.starts_with(&format!("{src}/")) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "cannot move a collection into itself".into(),
        ));
    }

    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE collections SET parent_id = $1, path = $2 WHERE collection_id = $3")
        .bind(dst_parent_id)
        .bind(&dst)
        .bind(src_cid)
        .execute(&mut *tx)
        .await?;
    // Character offsets (not bytes) and an escaped prefix: see `like_escape`.
    sqlx::query(
        "UPDATE collections SET path = $1 || substring(path FROM char_length($2) + 1) WHERE path LIKE $3",
    )
    .bind(&dst)
    .bind(&src)
    .bind(format!("{}/%", like_escape(&src)))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct RestoreObjectQuery {
    path: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    days: Option<u32>,
    #[serde(default)]
    tier: Option<String>,
}

async fn resolve_replica_for_restore(
    state: &AppState,
    claims: &SessionClaims,
    logical_path: &str,
    resource: Option<&str>,
) -> Result<(Uuid, String, String), ApiError> {
    let (coll_path, name) = split_logical_path(logical_path)?;
    let object_id: Uuid = sqlx::query_scalar(
        "SELECT d.object_id FROM data_objects d \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(&coll_path)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {logical_path}"),
        )
    })?;

    acl::require_permission(
        &state.pool,
        claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ReadObject,
    )
    .await?;

    let row = if let Some(resc_name) = resource {
        sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND res.name = $2 AND r.status = 'good' \
             ORDER BY r.replica_num ASC LIMIT 1",
        )
        .bind(object_id)
        .bind(resc_name)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM replicas r JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND r.status = 'good' \
             ORDER BY (res.kind = 's3') DESC, r.replica_num ASC LIMIT 1",
        )
        .bind(object_id)
        .fetch_optional(&state.pool)
        .await?
    }
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("no good replica found for {logical_path}"),
        )
    })?;

    Ok((
        row.get("replica_id"),
        row.get("physical_path"),
        row.get("mover_url"),
    ))
}

async fn restore_object_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RestoreObjectQuery>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (replica_id, physical_path, mover_url) =
        resolve_replica_for_restore(&state, &claims, &q.path, q.resource.as_deref()).await?;

    let ticket = CapabilityTicket {
        replica_id,
        op: TicketOp::Download,
        physical_path,
        max_bytes: u64::MAX,
        mover_url: mover_url.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let tok = sign_payload(&ticket, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut url = format!(
        "{}/v1/objects/{replica_id}/restore",
        mover_url.trim_end_matches('/')
    );
    let mut sep = '?';
    if let Some(days) = q.days {
        url.push_str(&format!("{sep}days={days}"));
        sep = '&';
    }
    if let Some(ref tier) = q.tier {
        url.push_str(&format!("{sep}tier={tier}"));
    }

    let resp = state
        .http
        .post(&url)
        .header("x-rods-ticket", tok)
        .send()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("mover restore failed: {e}")))?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "status": "unknown" }));
    Ok((status, Json(body)))
}

async fn restore_status_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RestoreObjectQuery>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (replica_id, physical_path, mover_url) =
        resolve_replica_for_restore(&state, &claims, &q.path, q.resource.as_deref()).await?;

    let ticket = CapabilityTicket {
        replica_id,
        op: TicketOp::Download,
        physical_path,
        max_bytes: u64::MAX,
        mover_url: mover_url.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let tok = sign_payload(&ticket, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let url = format!(
        "{}/v1/objects/{replica_id}/restore",
        mover_url.trim_end_matches('/')
    );
    let resp = state
        .http
        .get(&url)
        .header("x-rods-ticket", tok)
        .send()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("mover restore status failed: {e}")))?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "error": "invalid mover response" }));
    Ok((status, Json(body)))
}

/// Lifetime of an HTTP API transfer ticket. The client uses one ticket for every chunk of
/// the transfer, so it has to outlast the whole transfer: 15 minutes, plus enough for the
/// object at 1 MiB/s, capped at 7 days.
fn transfer_ticket_ttl_secs(size_bytes: u64) -> i64 {
    let at_slow_link = size_bytes / (1024 * 1024);
    (900 + at_slow_link).min(7 * 24 * 3600) as i64
}

async fn initiate_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InitiateUploadRequest>,
) -> Result<Json<InitiateUploadResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;

    let coll_id: Uuid = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
        .bind(&coll_path)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("collection not found: {coll_path}"),
            )
        })?;

    // Check existing object + enforce ACL before allocating replicas
    let existing_obj_pre: Option<Uuid> = sqlx::query_scalar(
        "SELECT object_id FROM data_objects WHERE collection_id = $1 AND name = $2",
    )
    .bind(coll_id)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?;

    match existing_obj_pre {
        Some(id) if req.force => {
            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Object,
                id,
                PermissionLevel::ModifyObject,
            )
            .await?;
        }
        Some(_) => {
            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Collection,
                coll_id,
                PermissionLevel::CreateObject,
            )
            .await?;
            return Err(ApiError(
                StatusCode::CONFLICT,
                "data object already exists (use -f to overwrite)".into(),
            ));
        }
        None => {
            acl::require_permission(
                &state.pool,
                &claims,
                TargetKind::Collection,
                coll_id,
                PermissionLevel::CreateObject,
            )
            .await?;
        }
    }

    // Resolve target leaf storage resource via composable resource hierarchy
    let leaf = resc::resolve_upload_leaf(&state, req.resource_name.as_deref()).await?;
    let resource_id = leaf.resource_id;
    let mover_url = leaf.mover_url;

    let mut tx = state.pool.begin().await?;

    let existing_obj: Option<Uuid> = sqlx::query_scalar(
        "SELECT object_id FROM data_objects WHERE collection_id = $1 AND name = $2",
    )
    .bind(coll_id)
    .bind(&obj_name)
    .fetch_optional(&mut *tx)
    .await?;

    let is_new_object = existing_obj.is_none();
    let delta_objects = if is_new_object { 1 } else { 0 };
    quota::check_logical_quota_for_write(
        &state.pool,
        &coll_path,
        delta_objects,
        i64::try_from(req.size_bytes).unwrap_or(i64::MAX),
    )
    .await?;

    let object_id = match existing_obj {
        Some(id) if req.force => {
            require_object_unlocked(&state.pool, id).await?;
            sqlx::query(
                "UPDATE replicas SET status = $2, modified_at = NOW() WHERE object_id = $1",
            )
            .bind(id)
            .bind(ReplicaStatus::WriteLocked)
            .execute(&mut *tx)
            .await?;
            id
        }
        Some(_) => {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "data object already exists (use -f to overwrite)".into(),
            ));
        }
        None => {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO data_objects (object_id, collection_id, name, owner_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(coll_id)
            .bind(&obj_name)
            .bind(claims.principal_id)
            .execute(&mut *tx)
            .await?;
            id
        }
    };

    let replica_id = Uuid::new_v4();
    let replica_num: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(replica_num) + 1, 0) FROM replicas WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_one(&mut *tx)
    .await?;
    let rel_physical = format!(
        "{}/{}",
        coll_path.trim_start_matches('/'),
        obj_name
    );

    sqlx::query(
        "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
    )
    .bind(replica_id)
    .bind(object_id)
    .bind(resource_id)
    .bind(replica_num)
    .bind(&rel_physical)
    .bind(ReplicaStatus::Intermediate)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    if is_new_object {
        acl::inherit_parent_acls(&state.pool, coll_id, TargetKind::Object, object_id).await?;
    }

    let ticket_payload = CapabilityTicket {
        replica_id,
        op: TicketOp::Upload,
        physical_path: rel_physical,
        max_bytes: req.size_bytes.max(1),
        mover_url: mover_url.clone(),
        exp: Utc::now().timestamp() + transfer_ticket_ttl_secs(req.size_bytes),
    };
    let ticket = sign_payload(&ticket_payload, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(InitiateUploadResponse {
        replica_id,
        mover_url,
        ticket,
    }))
}

async fn complete_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CompleteUploadRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let receipt = verify_receipt(&req.signed_receipt, &state.mover_vk)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("invalid commit receipt: {e}")))?;

    let meta_row = sqlx::query(
        "SELECT object_id, resource_id FROM replicas WHERE replica_id = $1 AND status = 'intermediate'",
    )
    .bind(receipt.replica_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "intermediate replica not found".into()))?;

    let object_id: Uuid = meta_row.get("object_id");
    let resource_id: Uuid = meta_row.get("resource_id");

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ModifyObject,
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = $4, modified_at = NOW() \
         WHERE replica_id = $3 AND status = $5",
    )
    .bind(receipt.bytes_written as i64)
    .bind(&receipt.sha256)
    .bind(receipt.replica_id)
    .bind(ReplicaStatus::Good)
    .bind(ReplicaStatus::Intermediate)
    .execute(&mut *tx)
    .await?;

    if updated.rows_affected() == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "intermediate replica not found".into(),
        ));
    }

    // Release logical lock on overwritten siblings (mark stale)
    let had_siblings = sqlx::query(
        "UPDATE replicas SET status = $3, modified_at = NOW() \
         WHERE object_id = $1 AND replica_id <> $2 AND status = $4",
    )
    .bind(object_id)
    .bind(receipt.replica_id)
    .bind(ReplicaStatus::Stale)
    .bind(ReplicaStatus::WriteLocked)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;

    // Transactional outbox event for async PEPs (auditing, tiering, replication)
    let event_payload = serde_json::json!({
        "replica_id": receipt.replica_id,
        "physical_path": receipt.physical_path,
        "bytes_written": receipt.bytes_written,
        "sha256": receipt.sha256,
        "actor": claims.username,
    });
    sqlx::query("INSERT INTO outbox_events (topic, payload) VALUES ('object.put', $1)")
        .bind(event_payload)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    // Update built-in logical quota counters on monitored ancestor collections
    if let Ok(Some(cpath)) = sqlx::query_scalar::<_, String>(
        "SELECT c.path FROM collections c JOIN data_objects d ON d.collection_id = c.collection_id WHERE d.object_id = $1",
    )
    .bind(object_id)
    .fetch_optional(&state.pool)
    .await
    {
        let obj_delta = if had_siblings { 0 } else { 1 };
        best_effort::log_and_continue(
            quota::record_logical_quota_delta(&state.pool, &cpath, obj_delta, receipt.bytes_written as i64)
                .await,
            "logical quota counter update",
        );
    }

    // Synchronous replication fan-out when committed leaf sits under a 'replication' ancestor
    let repl_targets = resc::find_replication_targets(&state, resource_id).await?;
    for target_leaf in repl_targets {
        repl::replicate_object_to_leaf(&state, object_id, &target_leaf, &claims.username, false)
            .await?;
    }

    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct CopyObjectRequest {
    src_path: String,
    dst_path: String,
    #[serde(default)]
    resource_name: Option<String>,
    #[serde(default)]
    force: bool,
}

/// `POST /v1/objects/copy`: server-side copy of one data object. The data streams from the
/// source replica's mover to the destination's in chunks; it does not pass through the
/// client. The same ACL, quota, lock and replication rules apply as for a download followed
/// by an upload (`initiate_download`, `initiate_upload`, `complete_upload` are reused), and
/// the destination is committed only after the mover's receipt matches the bytes read.
async fn copy_object_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CopyObjectRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let src_path = req.src_path.trim_end_matches('/').to_string();
    let dst_path = req.dst_path.trim_end_matches('/').to_string();
    if src_path == dst_path {
        return Err(ApiError(StatusCode::BAD_REQUEST, "source and destination are the same object".into()));
    }
    let Json(src) = initiate_download(
        State(state.clone()),
        headers.clone(),
        Json(InitiateDownloadRequest { logical_path: src_path.clone(), resource_name: None }),
    )
    .await?;
    let src_ppath: String = sqlx::query_scalar("SELECT physical_path FROM replicas WHERE replica_id = $1")
        .bind(src.replica_id)
        .fetch_one(&state.pool)
        .await?;
    let Json(up) = initiate_upload(
        State(state.clone()),
        headers.clone(),
        Json(InitiateUploadRequest {
            logical_path: dst_path.clone(),
            resource_name: req.resource_name.clone(),
            size_bytes: src.size_bytes,
            force: req.force,
        }),
    )
    .await?;
    let (dst_oid, dst_ppath): (Uuid, String) =
        sqlx::query_as("SELECT object_id, physical_path FROM replicas WHERE replica_id = $1")
            .bind(up.replica_id)
            .fetch_one(&state.pool)
            .await?;
    let src_loc = mover_io::ReplicaLoc { replica_id: src.replica_id, physical_path: src_ppath, mover_url: src.mover_url };
    let dst_loc = mover_io::ReplicaLoc { replica_id: up.replica_id, physical_path: dst_ppath, mover_url: up.mover_url };

    let written = match mover_io::copy_replica(&state, &src_loc, &dst_loc).await {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(src = %src_path, dst = %dst_path, error = %format!("{e:#}"), "server-side copy failed");
            // Drop the new replica; an overwritten object keeps its old replicas.
            mover_io::delete_quietly(&state, &dst_loc).await;
            best_effort::log_and_continue(
                sqlx::query("DELETE FROM replicas WHERE replica_id = $1").bind(up.replica_id).execute(&state.pool).await,
                "copy cleanup: drop new replica",
            );
            best_effort::log_and_continue(
                sqlx::query("UPDATE replicas SET status = $2 WHERE object_id = $1 AND status = $3")
                    .bind(dst_oid)
                    .bind(ReplicaStatus::Good)
                    .bind(ReplicaStatus::WriteLocked)
                    .execute(&state.pool)
                    .await,
                "copy cleanup: unlock old replicas",
            );
            best_effort::log_and_continue(
                sqlx::query("DELETE FROM data_objects d WHERE object_id = $1 AND NOT EXISTS (SELECT 1 FROM replicas r WHERE r.object_id = d.object_id)")
                    .bind(dst_oid)
                    .execute(&state.pool)
                    .await,
                "copy cleanup: drop empty object",
            );
            return Err(ApiError(StatusCode::BAD_GATEWAY, format!("copy failed: {e:#}")));
        }
    };
    complete_upload(
        State(state.clone()),
        headers,
        Json(CompleteUploadRequest { signed_receipt: written.signed_receipt.clone() }),
    )
    .await?;
    Ok(Json(serde_json::json!({
        "bytes": written.bytes,
        "sha256": written.sha256_hex,
    })))
}

async fn initiate_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InitiateDownloadRequest>,
) -> Result<Json<InitiateDownloadResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let (coll_path, obj_name) = split_logical_path(&req.logical_path)?;

    let object_id: Uuid = sqlx::query_scalar(
        "SELECT o.object_id FROM data_objects o \
         JOIN collections c ON o.collection_id = c.collection_id \
         WHERE c.path = $1 AND o.name = $2",
    )
    .bind(&coll_path)
    .bind(&obj_name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("data object not found: {}", req.logical_path),
        )
    })?;

    acl::require_permission(
        &state.pool,
        &claims,
        TargetKind::Object,
        object_id,
        PermissionLevel::ReadObject,
    )
    .await?;

    let row = if let Some(ref rname) = req.resource_name {
        let (root_kind, leaf_ids) = resc::resolve_descendant_leaves(&state, rname).await?;
        let rows = sqlx::query(
            "SELECT r.replica_id, r.physical_path, r.size_bytes, r.checksum, res.mover_url \
             FROM replicas r \
             JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND r.status = 'good' AND res.status = 'up' \
               AND r.resource_id = ANY($2) \
             ORDER BY r.replica_num ASC",
        )
        .bind(object_id)
        .bind(&leaf_ids)
        .fetch_all(&state.pool)
        .await?;

        if root_kind == "random" {
            let mut rng = rand::thread_rng();
            let chosen_idx = (0..rows.len()).collect::<Vec<_>>().choose(&mut rng).copied();
            chosen_idx.map(|i| rows.into_iter().nth(i).unwrap())
        } else {
            rows.into_iter().next()
        }
    } else {
        sqlx::query(
            "SELECT r.replica_id, r.physical_path, r.size_bytes, r.checksum, res.mover_url \
             FROM replicas r \
             JOIN resources res ON r.resource_id = res.resource_id \
             WHERE r.object_id = $1 AND r.status = 'good' AND res.status = 'up' \
             ORDER BY r.replica_num ASC LIMIT 1",
        )
        .bind(object_id)
        .fetch_optional(&state.pool)
        .await?
    }
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("no good replica found for {}", req.logical_path),
        )
    })?;

    let replica_id: Uuid = row.get("replica_id");
    let physical_path: String = row.get("physical_path");
    let size_bytes: i64 = row.get("size_bytes");
    let sha256: Option<String> = row.get("checksum");
    let mover_url: String = row.get("mover_url");

    // Track replica access time; a failure must not block the download.
    best_effort::log_and_continue(
        sqlx::query("UPDATE replicas SET accessed_at = NOW() WHERE replica_id = $1")
            .bind(replica_id)
            .execute(&state.pool)
            .await,
        "replica access time update",
    );

    let ticket_payload = CapabilityTicket {
        replica_id,
        op: TicketOp::Download,
        physical_path,
        max_bytes: size_bytes as u64,
        mover_url: mover_url.clone(),
        exp: Utc::now().timestamp() + transfer_ticket_ttl_secs(size_bytes.max(0) as u64),
    };
    let ticket = sign_payload(&ticket_payload, &state.ctrl_sk)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(InitiateDownloadResponse {
        replica_id,
        size_bytes: size_bytes as u64,
        sha256,
        mover_url,
        ticket,
    }))
}

async fn resolve_avu_target(
    pool: &PgPool,
    target_kind: &str,
    logical_path: &str,
    default_zone: &str,
) -> Result<Uuid, ApiError> {
    match target_kind {
        "collection" => {
            let p = normalize_path(logical_path)?;
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(p)
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "collection not found".into()))
        }
        "object" => {
            let (coll, name) = split_logical_path(logical_path)?;
            sqlx::query_scalar(
                "SELECT o.object_id FROM data_objects o JOIN collections c ON o.collection_id = c.collection_id \
                 WHERE c.path = $1 AND o.name = $2",
            )
            .bind(coll)
            .bind(name)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "data object not found".into()))
        }
        "resource" => {
            sqlx::query_scalar("SELECT resource_id FROM resources WHERE name = $1")
                .bind(logical_path.trim())
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| {
                    ApiError(
                        StatusCode::NOT_FOUND,
                        format!("resource not found: {logical_path}"),
                    )
                })
        }
        "principal" => acl::resolve_principal(pool, logical_path, default_zone).await,
        _ => Err(ApiError(
            StatusCode::BAD_REQUEST,
            "target_kind must be object, collection, resource, or principal".into(),
        )),
    }
}

async fn check_avu_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: &str,
    target_id: Uuid,
    required: PermissionLevel,
    is_read: bool,
) -> Result<(), ApiError> {
    match target_kind {
        "object" | "collection" => {
            let kind = target_kind.parse().map_err(|e: rods_core::UnknownValue| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
            acl::require_permission(pool, claims, kind, target_id, required).await
        }
        "resource" | "principal" => {
            if is_read || claims.is_admin {
                Ok(())
            } else {
                Err(ApiError(
                    StatusCode::FORBIDDEN,
                    format!("admin required to modify AVUs on {target_kind}"),
                ))
            }
        }
        _ => Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("unsupported target_kind: {target_kind}"),
        )),
    }
}

async fn add_avu(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AvuMutationRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target_id = resolve_avu_target(
        &state.pool,
        &req.target_kind,
        &req.logical_path,
        &claims.zone_name,
    )
    .await?;
    check_avu_permission(
        &state.pool,
        &claims,
        &req.target_kind,
        target_id,
        PermissionLevel::CreateMetadata,
        false,
    )
    .await?;
    sqlx::query(
        "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(&req.target_kind)
    .bind(target_id)
    .bind(&req.avu.attribute)
    .bind(&req.avu.value)
    .bind(&req.avu.unit)
    .execute(&state.pool)
    .await?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct AvuListQuery {
    target_kind: String,
    path: String,
}

async fn list_avus(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AvuListQuery>,
) -> Result<Json<ListAvusResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target_id =
        resolve_avu_target(&state.pool, &q.target_kind, &q.path, &claims.zone_name).await?;
    check_avu_permission(
        &state.pool,
        &claims,
        &q.target_kind,
        target_id,
        PermissionLevel::ReadMetadata,
        true,
    )
    .await?;
    let rows = sqlx::query(
        "SELECT attribute, value, unit FROM avus \
         WHERE target_kind = $1 AND target_id = $2 ORDER BY attribute, value",
    )
    .bind(&q.target_kind)
    .bind(target_id)
    .fetch_all(&state.pool)
    .await?;

    let avus = rows
        .into_iter()
        .map(|r| AvuItem {
            attribute: r.get("attribute"),
            value: r.get("value"),
            unit: r.get("unit"),
        })
        .collect();

    Ok(Json(ListAvusResponse {
        logical_path: q.path,
        avus,
    }))
}

async fn delete_avu(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AvuMutationRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let target_id = resolve_avu_target(
        &state.pool,
        &req.target_kind,
        &req.logical_path,
        &claims.zone_name,
    )
    .await?;
    check_avu_permission(
        &state.pool,
        &claims,
        &req.target_kind,
        target_id,
        PermissionLevel::DeleteMetadata,
        false,
    )
    .await?;
    sqlx::query(
        "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 \
         AND attribute = $3 AND value = $4 AND unit = $5",
    )
    .bind(&req.target_kind)
    .bind(target_id)
    .bind(&req.avu.attribute)
    .bind(&req.avu.value)
    .bind(&req.avu.unit)
    .execute(&state.pool)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rods_ctrl=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Keygen { out_dir } => {
            let ctrl_sk = rods_core::ticket::generate_signing_key();
            let mover_sk = rods_core::ticket::generate_signing_key();
            if let Some(dir) = out_dir {
                write_keygen_files(&dir, &ctrl_sk, &mover_sk)?;
                return Ok(());
            }
            println!("RODS_CTRL_PRIVATE_KEY={}", encode_signing_key(&ctrl_sk));
            println!(
                "RODS_CTRL_PUBLIC_KEY={}",
                encode_verifying_key(&ctrl_sk.verifying_key())
            );
            println!("RODS_MOVER_PRIVATE_KEY={}", encode_signing_key(&mover_sk));
            println!(
                "RODS_MOVER_PUBLIC_KEY={}",
                encode_verifying_key(&mover_sk.verifying_key())
            );
        }
        Command::SetPassword {
            database_url_file,
            zone_name,
            user,
            password_file,
        } => {
            let database_url = rods_core::require_secret(rods_core::SecretSpec {
                cred_name: "database_url",
                file_path: database_url_file.as_deref(),
                legacy_env: "DATABASE_URL",
            })?;
            let password = match password_file.as_deref() {
                Some(p) => rods_core::load_secret_file(std::path::Path::new(p))?,
                None => {
                    let mut line = String::new();
                    std::io::stdin()
                        .read_line(&mut line)
                        .context("read new password from stdin")?;
                    let line = rods_core::Zeroizing::new(line);
                    rods_core::Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
                }
            };
            if password.is_empty() {
                anyhow::bail!("refusing to set an empty password");
            }
            let native_key = native_pw_key_for_cli()?;
            let pool = connect_db(&database_url, 2, false).await?;
            let pw_hash = hash_password(&password)?;
            let updated: Option<Uuid> = sqlx::query_scalar(
                "UPDATE principals p SET password_hash = $1 FROM zones z \
                 WHERE z.zone_id = p.zone_id AND p.name = $2 AND z.name = $3 RETURNING p.principal_id",
            )
            .bind(pw_hash)
            .bind(&user)
            .bind(&zone_name)
            .fetch_optional(&pool)
            .await?;
            let Some(pid) = updated else {
                anyhow::bail!("no such user {user}#{zone_name}");
            };
            native_pw::store(&pool, native_key.as_deref(), pid, &password).await?;
            info!(user = %user, zone = %zone_name, "password updated");
        }
        Command::Migrate {
            database_url_file,
            zone_name,
            admin_user,
            admin_password_file,
        } => {
            let database_url = rods_core::require_secret(rods_core::SecretSpec {
                cred_name: "database_url",
                file_path: database_url_file.as_deref(),
                legacy_env: "DATABASE_URL",
            })?;
            let admin_password = rods_core::resolve_secret(rods_core::SecretSpec {
                cred_name: "admin_password",
                file_path: admin_password_file.as_deref(),
                legacy_env: "RODS_ADMIN_PASSWORD",
            })?;
            let native_key = native_pw_key_for_cli()?;
            let pool = connect_db(&database_url, 5, false).await?;
            run_migrations_and_bootstrap(
                &pool,
                &zone_name,
                &admin_user,
                admin_password.as_deref().map(String::as_str),
                native_key.as_deref(),
            )
            .await?;
            info!("Migration and bootstrap complete.");
        }
        Command::Serve {
            bind,
            irods_bind,
            irods_tls_cert,
            irods_tls_key,
            rule_engine_url,
            internal_uds,
            internal_secret_file,
            database_url_file,
            db_max_conns,
            db_pgbouncer,
            ctrl_private_key_file,
            mover_public_key,
            mover_public_key_file,
            zone_name,
            admin_user,
            admin_password_file,
            auto_migrate,
            pam_password_ttl_secs,
            query_timeout_ms,
            query_default_limit,
            query_max_limit,
            audit_file,
            audit_max_bytes,
            audit_webhook_url,
            audit_amqp_url_file,
            audit_amqp_exchange,
            audit_reads,
            audit_peps,
        } => {
            let database_url = rods_core::require_secret(rods_core::SecretSpec {
                cred_name: "database_url",
                file_path: database_url_file.as_deref(),
                legacy_env: "DATABASE_URL",
            })?;
            let ctrl_private_key = rods_core::require_secret(rods_core::SecretSpec {
                cred_name: "ctrl_private_key",
                file_path: ctrl_private_key_file.as_deref(),
                legacy_env: "RODS_CTRL_PRIVATE_KEY",
            })?;
            let mover_public_key_str = if let Some(ref p) = mover_public_key_file {
                std::fs::read_to_string(p)
                    .with_context(|| format!("read mover public key file {p}"))?
                    .trim()
                    .to_string()
            } else if let Some(k) = mover_public_key {
                k
            } else {
                anyhow::bail!("missing mover public key: pass --mover-public-key or --mover-public-key-file");
            };
            let internal_secret = rods_core::resolve_secret(rods_core::SecretSpec {
                cred_name: "internal_secret",
                file_path: internal_secret_file.as_deref(),
                legacy_env: "RODS_INTERNAL_SECRET",
            })?
            .map(std::sync::Arc::new);
            let audit_amqp_url = rods_core::resolve_secret(rods_core::SecretSpec {
                cred_name: "audit_amqp_url",
                file_path: audit_amqp_url_file.as_deref(),
                legacy_env: "RODS_AUDIT_AMQP_URL",
            })?;

            let audit_emitter = audit::AuditEmitter::start(audit::AuditConfig {
                file_path: audit_file,
                max_file_bytes: audit_max_bytes,
                webhook_url: audit_webhook_url,
                amqp_url: audit_amqp_url,
                amqp_exchange: audit_amqp_exchange,
                audit_reads,
                audit_peps,
            })?;

            let pool = connect_db(&database_url, db_max_conns, db_pgbouncer).await?;

            if auto_migrate && db_pgbouncer {
                anyhow::bail!(
                    "RODS_AUTO_MIGRATE cannot be used with RODS_DB_PGBOUNCER: migrations take \
                     a session-level advisory lock that PgBouncer transaction pooling can \
                     leak; run `rods-ctrl migrate` directly against PostgreSQL instead"
                );
            }
            let ctrl_sk = signing_key_from_b64(&ctrl_private_key)?;
            let native_pw_key = native_pw::enabled_from_env().then(|| {
                std::sync::Arc::new(rods_core::Zeroizing::new(native_pw::key_from_signing_key(&ctrl_sk)))
            });
            if native_pw_key.is_some() {
                info!("RODS_NATIVE_PASSWORDS: native authentication with stored passwords is enabled");
            }
            if auto_migrate {
                let admin_password = rods_core::resolve_secret(rods_core::SecretSpec {
                    cred_name: "admin_password",
                    file_path: admin_password_file.as_deref(),
                    legacy_env: "RODS_ADMIN_PASSWORD",
                })?;
                run_migrations_and_bootstrap(
                    &pool,
                    &zone_name,
                    &admin_user,
                    admin_password.as_deref().map(String::as_str),
                    native_pw_key.as_deref().map(|k| &**k),
                )
                .await?;
            }
            let ctrl_vk = ctrl_sk.verifying_key();
            let mover_vk = verifying_key_from_b64(&mover_public_key_str)?;

            let peps_enabled = std::env::var("RODS_PEPS_ENABLED")
                .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                .unwrap_or(true);
            let pep = pep::PepDispatcher::new_with_audit(
                rule_engine_url.clone(),
                peps_enabled,
                audit_emitter.clone(),
            );
            if let Ok(locks_loaded) = pep.lock_cache.refresh_from_db(&pool).await {
                info!(locks_loaded, "Hydrated Yoda org_lock fast-path cache");
            }
            if rule_engine_url.is_some() && peps_enabled {
                match pep.reload_from_engine().await {
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "initial PEP manifest fetch failed; will retry in background");
                        let pep_bg = pep.clone();
                        tokio::spawn(async move {
                            for _ in 0..10 {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                if pep_bg.reload_from_engine().await.is_ok() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }

            let pam_temp_key = std::sync::Arc::new(rods_core::Zeroizing::new(
                pam_temp::key_from_signing_key(&ctrl_sk),
            ));
            let state = AppState {
                pool,
                ctrl_sk,
                ctrl_vk,
                mover_vk,
                http: reqwest::Client::new(),
                zone_name: zone_name.clone(),
                internal_secret,
                pam_temp_key,
                pam_password_ttl_secs,
                native_pw_key,
                query_timeout_ms,
                query_default_limit,
                query_max_limit,
                auth: std::sync::Arc::new(auth::DefaultAuthProvider),
                resc_cache: resc::RescCache::new(),
                pep,
                audit: audit_emitter,
            };

            if let Some(irods_addr) = irods_bind {
                let tls_acceptor = match (irods_tls_cert.as_deref(), irods_tls_key.as_deref()) {
                    (Some(cert), Some(key)) => Some(irods_wire::load_tls_acceptor(cert, key)?),
                    _ => None,
                };
                let proto_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        irods::serve_irods_protocol(irods_addr, proto_state, tls_acceptor)
                            .await
                    {
                        tracing::error!(error = %e, "native iRODS protocol listener failed");
                    }
                });
            }

            if let Some(uds_path) = internal_uds {
                let uds_path = uds_path.trim_start_matches("unix://").to_string();
                let _ = std::fs::remove_file(&uds_path);
                if let Some(parent) = std::path::Path::new(&uds_path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let uds_listener = tokio::net::UnixListener::bind(&uds_path)
                    .with_context(|| format!("bind internal UDS at {uds_path}"))?;
                #[cfg(unix)]
                let allowed_uid: u32 = {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let _ = std::fs::set_permissions(&uds_path, std::fs::Permissions::from_mode(0o600));
                    let self_uid = std::fs::metadata(&uds_path).map(|m| m.uid()).unwrap_or(0);
                    std::env::var("RODS_RULE_ENGINE_UID")
                        .ok()
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(self_uid)
                };
                let uds_app = Router::new()
                    .route("/healthz", get(healthz))
                    .route("/v1/query", post(query::execute_query))
                    .route("/v1/internal/genquery1", post(internal_api::internal_genquery1))
                    .route("/v1/internal/msi", post(internal_api::internal_msi))
                    // msiDataObjCopy/msiDataObjWrite carry whole objects (base64) in
                    // the body; axum's 2 MiB default would reject anything larger.
                    .layer(axum::extract::DefaultBodyLimit::max(1 << 30))
                    .layer(axum::Extension(internal_api::UdsPeerTrusted(true)))
                    .with_state(state.clone());
                info!(uds = %uds_path, allowed_uid, "starting rods-ctrl internal UDS listener (SO_PEERCRED auth)");
                tokio::spawn(async move {
                    loop {
                        let Ok((stream, _)) = uds_listener.accept().await else {
                            continue;
                        };
                        #[cfg(unix)]
                        match stream.peer_cred() {
                            Ok(cred) if cred.uid() == allowed_uid => {}
                            Ok(cred) => {
                                tracing::warn!(
                                    peer_uid = cred.uid(),
                                    allowed_uid,
                                    "rejected internal UDS connection from unauthorized UID"
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "failed to read SO_PEERCRED on internal UDS");
                                continue;
                            }
                        }
                        let svc = hyper_util::service::TowerToHyperService::new(uds_app.clone());
                        tokio::spawn(async move {
                            let io = hyper_util::rt::TokioIo::new(stream);
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                });
            }

            delay::spawn_delay_server(state.clone());

            let app = Router::new()
                .route("/healthz", get(healthz))
                .route("/readyz", get(readyz))
                .route("/v1/version", get(server_version))
                .route("/v1/audit/stats", get(audit::audit_stats_endpoint))
                .route("/v1/auth/login", post(login))
                .route("/v1/users", post(create_user).get(acl::list_users))
                .route(
                    "/v1/users/:name",
                    patch(acl::modify_user).delete(acl::delete_user),
                )
                .route("/v1/groups", post(acl::create_group).get(acl::list_groups))
                .route(
                    "/v1/groups/members",
                    post(acl::add_group_member).delete(acl::remove_group_member),
                )
                .route("/v1/groups/:name", delete(acl::delete_group))
                .route("/v1/resources", post(create_resource).get(list_resources))
                .route(
                    "/v1/resources/children",
                    post(resc::add_child_to_resource).delete(resc::remove_child_from_resource),
                )
                .route(
                    "/v1/resources/:name",
                    patch(resc::modify_resource).delete(resc::delete_resource),
                )
                .route(
                    "/v1/resources/:name/rebalance",
                    post(resc::rebalance_resource),
                )
                .route("/v1/collections", post(create_collection))
                .route("/v1/collections/list", get(list_collection))
                .route("/v1/objects", delete(delete_object))
                .route("/v1/objects/move", post(move_path))
                .route("/v1/objects/copy", post(copy_object_endpoint))
                .route("/v1/objects/register", post(register_object))
                .route(
                    "/v1/objects/sysmeta",
                    get(get_sysmeta).patch(modify_sysmeta),
                )
                .route("/v1/objects/replicate", post(repl::replicate_object))
                .route("/v1/objects/trim", post(repl::trim_object))
                .route(
                    "/v1/objects/restore",
                    post(restore_object_endpoint).get(restore_status_endpoint),
                )
                .route("/v1/transfers/upload/initiate", post(initiate_upload))
                .route("/v1/transfers/upload/complete", post(complete_upload))
                .route("/v1/transfers/download/initiate", post(initiate_download))
                .route("/v1/avus", post(add_avu).get(list_avus).delete(delete_avu))
                .route("/v1/acls", post(acl::set_acl).get(acl::list_acls))
                .route("/v1/query", post(query::execute_query))
                .route("/v1/rules/exec", post(delay::exec_rule))
                .route(
                    "/v1/rules/delay",
                    post(delay::schedule_delay_rule).get(delay::list_delay_rules),
                )
                .route(
                    "/v1/rules/delay/:id",
                    patch(delay::modify_delay_rule).delete(delay::delete_delay_rule),
                )
                .route(
                    "/v1/quotas",
                    post(quota::set_logical_quota)
                        .get(quota::list_logical_quotas)
                        .delete(quota::delete_logical_quota),
                )
                .route(
                    "/v1/tickets",
                    post(tickets::create_ticket).get(tickets::list_tickets),
                )
                .route(
                    "/v1/tickets/:ticket",
                    patch(tickets::modify_ticket).delete(tickets::delete_ticket),
                )
                .route("/v1/admin/reload_peps", post(reload_peps_endpoint))
                .route("/v1/internal/genquery1", post(internal_api::internal_genquery1))
                .route("/v1/internal/msi", post(internal_api::internal_msi))
                .layer(axum::extract::DefaultBodyLimit::max(1 << 30))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    audit_http_middleware,
                ))
                .layer(middleware::from_fn(version_header_middleware))
                .layer(TraceLayer::new_for_http())
                .with_state(state);

            info!(bind = %bind, db_max_conns, "starting rods-ctrl");
            let listener = tokio::net::TcpListener::bind(bind).await?;
            // TCP_NODELAY, like the iRODS listener: avoid Nagle + delayed-ACK stalls on
            // responses whose head and body hyper writes separately.
            axum::serve(listener, app).tcp_nodelay(true).await?;
        }
    }

    Ok(())
}

async fn audit_http_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if !state.audit.is_enabled() {
        return next.run(req).await;
    }

    let method = req.method().clone();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());

    let Some((category, action, is_read)) = audit::classify_http_route(&method, &matched_path)
    else {
        return next.run(req).await;
    };
    if is_read && !state.audit.audit_reads() {
        return next.run(req).await;
    }

    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let client_app = req
        .headers()
        .get("x-rods-client")
        .or_else(|| req.headers().get(header::USER_AGENT))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("http-client")
        .to_string();

    let source_ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string());

    let claims = authenticate(req.headers(), &state).ok();
    let uri_path = req.uri().path().to_string();
    let query_str = req.uri().query().map(String::from);

    let started = Instant::now();
    let resp = next.run(req).await;
    let dur_ms = started.elapsed().as_secs_f64() * 1000.0;

    let status_code = resp.status();
    let outcome_status = if status_code.is_success() {
        "ok"
    } else if status_code == StatusCode::UNAUTHORIZED || status_code == StatusCode::FORBIDDEN {
        "denied"
    } else {
        "error"
    };

    let mut target = AuditTarget::default();
    if uri_path != matched_path {
        target.id = Some(uri_path);
    }
    if let Some(q) = query_str {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "path" {
                    target.logical_path = Some(v.replace("%2F", "/").replace("%2f", "/"));
                } else {
                    target.details.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    let actor = match claims {
        Some(c) => AuditActor {
            principal_id: Some(c.principal_id),
            username: c.username,
            zone: c.zone_name,
            proxy_user: None,
            is_admin: c.is_admin,
            auth_scheme: Some("bearer_jwt".to_string()),
            source_ip,
        },
        None => AuditActor {
            principal_id: None,
            username: "anonymous".to_string(),
            zone: state.zone_name.clone(),
            proxy_user: None,
            is_admin: false,
            auth_scheme: None,
            source_ip,
        },
    };

    state.audit.emit(AuditEvent {
        schema_version: AUDIT_SCHEMA_VERSION.to_string(),
        event_id: Uuid::new_v4(),
        request_id: Some(request_id),
        timestamp: Utc::now(),
        duration_ms: dur_ms,
        outcome: AuditOutcome {
            status: outcome_status.to_string(),
            code: status_code.as_u16() as i32,
            error: None,
        },
        actor,
        access: AuditAccess {
            category: category.to_string(),
            action: action.to_string(),
            protocol: "http_rest".to_string(),
            api: format!("{method} {matched_path}"),
            client_app,
            is_read,
        },
        target,
        policy: AuditPolicyTrace::default(),
    });

    resp
}

async fn reload_peps_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let count = state
        .pep
        .reload_from_engine()
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "registered_peps": count,
        "version": state.pep.manifest_version(),
    })))
}

#[cfg(test)]
mod like_escape_tests {
    use super::like_escape;

    #[test]
    fn escapes_like_metacharacters() {
        assert_eq!(like_escape("/z/home/run_1"), "/z/home/run\\_1");
        assert_eq!(like_escape("50%/a\\b"), "50\\%/a\\\\b");
        assert_eq!(like_escape("/z/ü"), "/z/ü");
    }
}
