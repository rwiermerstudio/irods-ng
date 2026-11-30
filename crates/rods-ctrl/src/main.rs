mod acl;
mod best_effort;
mod audit;
mod auth;
mod catalog;
mod config;
mod ctx;
#[cfg(all(test, feature = "db-tests"))]
mod db_tests;
mod delay;
mod error;
mod genquery1;
mod http;
mod internal_api;
mod irods;
mod irods_native;
mod irods_wire;
mod mover;
mod native_pw;
mod ops;
mod pam_temp;
mod path;
mod pep;
mod query;
mod quota;
mod resc;
mod state;
mod tickets;
mod yoda;


use anyhow::{Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use clap::Parser;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rods_core::{
    encode_signing_key, encode_verifying_key, signing_key_from_b64, verifying_key_from_b64,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

use config::{Cli, Command};
// Paths the other modules use from the crate root.
pub(crate) use http::PathQuery;
pub(crate) use path::like_escape;
pub(crate) use state::{authenticate, normalize_path, split_logical_path, ApiError, AppState};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// For the CLI commands that set passwords: the native-password key, loaded from the ctrl
/// private key (`--ctrl-private-key-file` or the credentials directory) when
/// `--native-passwords` is on.
fn native_pw_key_for_cli(args: &config::NativePwArgs) -> Result<Option<rods_core::Zeroizing<[u8; 32]>>> {
    if !args.native_passwords {
        return Ok(None);
    }
    let key = rods_core::require_secret(rods_core::SecretSpec {
        cred_name: "ctrl_private_key",
        file_path: args.ctrl_private_key_file.as_deref(),
        legacy_env: "RODS_CTRL_PRIVATE_KEY",
    })
    .context("RODS_NATIVE_PASSWORDS needs the ctrl private key to store the password secret")?;
    let sk = signing_key_from_b64(&key)?;
    Ok(Some(rods_core::Zeroizing::new(native_pw::key_from_signing_key(&sk))))
}

pub(crate) fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))?
        .to_string();
    Ok(hash)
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
    let admin_home = path::LogicalPath::parse(&format!("/{zone_name}/home/{admin_user}"))?;
    catalog::collections::ensure_chain(&mut *pool.acquire().await?, &admin_home, admin_id).await?;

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
            native_pw,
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
            let native_key = native_pw_key_for_cli(&native_pw)?;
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
            native_pw,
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
            let native_key = native_pw_key_for_cli(&native_pw)?;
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
            tuning,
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
            let native_pw_key = tuning.native_passwords.then(|| {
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

            let peps_enabled = tuning.peps_enabled;
            let mut pep_ext = pep::PepExtensions::default();
            if tuning.yoda_fast_peps {
                yoda::install(&mut pep_ext, &pool).await;
            }
            let pep = pep::PepDispatcher::new_with_audit(
                rule_engine_url.clone(),
                peps_enabled,
                audit_emitter.clone(),
                pep_ext,
                tuning.pep_settings(),
            );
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
            let mover: std::sync::Arc<dyn mover::Mover> =
                std::sync::Arc::new(mover::HttpMover::new(reqwest::Client::new(), ctrl_sk.clone(), mover_vk));
            let state = AppState {
                pool,
                ctrl_sk,
                ctrl_vk,
                mover,
                mover_vk,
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
                irods::set_server_version(&tuning.irods_version);
                let listener_opts = irods::ListenerOpts {
                    max_conns: tuning.irods_max_conns,
                    idle_timeout: std::time::Duration::from_secs(tuning.irods_idle_timeout_secs),
                };
                tokio::spawn(async move {
                    if let Err(e) =
                        irods::serve_irods_protocol(irods_addr, proto_state, tls_acceptor, listener_opts)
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
                    tuning.rule_engine_uid.unwrap_or(self_uid)
                };
                let uds_app = http::uds_router(state.clone());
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
            spawn_outbox_pruner(state.clone(), tuning.outbox_retention_hours);

            let app = http::router(state);

            info!(bind = %bind, db_max_conns, "starting rods-ctrl");
            let listener = tokio::net::TcpListener::bind(bind).await?;
            // TCP_NODELAY, like the iRODS listener: avoid Nagle + delayed-ACK stalls on
            // responses whose head and body hyper writes separately.
            axum::serve(listener, app).tcp_nodelay(true).await?;
        }
    }

    Ok(())
}

/// Every ten minutes, drop `outbox_events` rows older than the retention (in batches, so a
/// large backlog does not hold one long transaction). Nothing consumes the outbox yet.
fn spawn_outbox_pruner(state: AppState, retention_hours: u64) {
    const BATCH: i64 = 10_000;
    if retention_hours == 0 {
        return;
    }
    let older_than = i64::try_from(retention_hours.saturating_mul(3600)).unwrap_or(i64::MAX);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tick.tick().await;
            loop {
                let pruned = match state.pool.acquire().await {
                    Ok(mut c) => catalog::prune_outbox(&mut c, older_than, BATCH).await.map_err(anyhow::Error::from),
                    Err(e) => Err(e.into()),
                };
                match pruned {
                    Ok(n) if n as i64 == BATCH => continue,
                    Ok(_) => break,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "outbox prune failed");
                        break;
                    }
                }
            }
        }
    });
}
