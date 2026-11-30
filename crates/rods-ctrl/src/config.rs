//! Command line and environment settings (clap).

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::pam_temp;

#[derive(Parser, Debug)]
#[command(name = "rods-ctrl", about = "Stateless async iRODS-ng Control Plane")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum Command {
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
