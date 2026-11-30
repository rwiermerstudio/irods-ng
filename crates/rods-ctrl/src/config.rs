//! Command line and environment settings (clap).

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::pam_temp;
use crate::pep::{PepPostMode, PepSettings};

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
        #[command(flatten)]
        native_pw: NativePwArgs,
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
        #[command(flatten)]
        native_pw: NativePwArgs,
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
        #[arg(
            long,
            env = "RODS_AUDIT_AMQP_EXCHANGE",
            default_value = "irods_ng.audit"
        )]
        audit_amqp_exchange: String,
        /// Opt-in: also audit read-only operations (list, download, stat, query)
        #[arg(long, env = "RODS_AUDIT_READS", default_value_t = false)]
        audit_reads: bool,
        /// Audit PEP hook evaluations (pre/post, engine, decision, duration)
        #[arg(long, env = "RODS_AUDIT_PEPS", default_value_t = true)]
        audit_peps: bool,
        #[command(flatten)]
        tuning: Tuning,
    },
}

// Settings that used to be read straight from the environment where they were used. They
// keep their variable names and their lenient reading: a value that does not parse means
// the default, as before, rather than a startup error.

/// For `set-password` and `migrate`, which store native-auth password secrets.
#[derive(clap::Args, Debug)]
pub(crate) struct NativePwArgs {
    /// Also store an encrypted secret for iRODS native authentication (`1`/`true`/`yes`/`on`)
    #[arg(long, env = "RODS_NATIVE_PASSWORDS", default_value = "false", action = clap::ArgAction::Set, value_parser = on_if_yes)]
    pub native_passwords: bool,
    /// The ctrl private key, from which the native-password key is derived
    #[arg(long, env = "RODS_CTRL_PRIVATE_KEY_FILE")]
    pub ctrl_private_key_file: Option<String>,
}

/// Runtime switches and limits of `serve`.
#[derive(clap::Args, Debug)]
pub(crate) struct Tuning {
    /// Fire policy enforcement points at all (`0`/`false` turns them off)
    #[arg(long, env = "RODS_PEPS_ENABLED", default_value = "true", action = clap::ArgAction::Set, value_parser = on_unless_off)]
    pub peps_enabled: bool,
    /// `sync` runs post-PEPs inline; anything else queues them
    #[arg(long, env = "RODS_PEP_POST_MODE", default_value = "async", value_parser = post_mode)]
    pub pep_post_mode: PepPostMode,
    /// Re-entrancy limit for nested PEPs
    #[arg(long, env = "RODS_PEP_MAX_DEPTH", default_value = "4", value_parser = lenient_untrimmed::<u8, 4>)]
    pub pep_max_depth: u8,
    /// Timeout of one PEP call in seconds (0: none)
    #[arg(long, env = "RODS_PEP_TIMEOUT_SECS", default_value = "15", value_parser = lenient_trimmed::<15>)]
    pub pep_timeout_secs: u64,
    /// Timeout of a rule execution in seconds (0: none)
    #[arg(long, env = "RODS_RULE_EXEC_TIMEOUT_SECS", default_value = "0", value_parser = lenient_trimmed::<0>)]
    pub rule_exec_timeout_secs: u64,
    /// Yoda's native policy: the fast PEP path and the `org_lock` cache (`0`/`false` turns it off)
    #[arg(long, env = "RODS_YODA_FAST_PEPS", default_value = "true", action = clap::ArgAction::Set, value_parser = on_unless_off)]
    pub yoda_fast_peps: bool,
    /// Native iRODS passwords (see `set-password`)
    #[arg(long, env = "RODS_NATIVE_PASSWORDS", default_value = "false", action = clap::ArgAction::Set, value_parser = on_if_yes)]
    pub native_passwords: bool,
    /// UID allowed on the internal UDS (default: the owner of the socket, i.e. this process)
    #[arg(long, env = "RODS_RULE_ENGINE_UID", default_value = "", value_parser = maybe_u32)]
    pub rule_engine_uid: ::std::option::Option<u32>,
    /// Most concurrent native iRODS connections
    #[arg(long, env = "RODS_IRODS_MAX_CONNS", default_value = "2048", value_parser = lenient_untrimmed::<usize, 2048>)]
    pub irods_max_conns: usize,
    /// Idle timeout of a native iRODS connection in seconds
    #[arg(long, env = "RODS_IRODS_IDLE_TIMEOUT_SECS", default_value = "300", value_parser = lenient_untrimmed::<u64, 300>)]
    pub irods_idle_timeout_secs: u64,
    /// How long `outbox_events` rows are kept, in hours (0: forever)
    #[arg(long, env = "RODS_OUTBOX_RETENTION_HOURS", default_value = "168", value_parser = lenient_trimmed::<168>)]
    pub outbox_retention_hours: u64,
    /// iRODS version the native port reports (without `rods`)
    #[arg(long, env = "RODS_IRODS_VERSION", default_value = "4.3.3", value_parser = irods_version)]
    pub irods_version: String,
}

impl Tuning {
    pub fn pep_settings(&self) -> PepSettings {
        PepSettings {
            post_mode: self.pep_post_mode,
            max_depth: self.pep_max_depth,
            pep_timeout_secs: self.pep_timeout_secs,
            rule_exec_timeout_secs: self.rule_exec_timeout_secs,
        }
    }
}

type Never = std::convert::Infallible;

/// On unless `0` or `false` (any case).
fn on_unless_off(v: &str) -> Result<bool, Never> {
    Ok(v != "0" && !v.eq_ignore_ascii_case("false"))
}

/// On for `1`, `true`, `yes` or `on` (any case, surrounding space ignored).
fn on_if_yes(v: &str) -> Result<bool, Never> {
    Ok(matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    ))
}

fn post_mode(v: &str) -> Result<PepPostMode, Never> {
    Ok(PepPostMode::parse_lenient(v))
}

/// A number, or `D` if `v` is not one.
fn lenient_untrimmed<T: std::str::FromStr + TryFrom<u64>, const D: u64>(
    v: &str,
) -> Result<T, Never> {
    Ok(v.parse()
        .unwrap_or_else(|_| T::try_from(D).unwrap_or_else(|_| unreachable!("default fits"))))
}

/// A number with surrounding space ignored, or `D` if it is not one.
fn lenient_trimmed<const D: u64>(v: &str) -> Result<u64, Never> {
    Ok(v.trim().parse().unwrap_or(D))
}

fn maybe_u32(v: &str) -> Result<Option<u32>, Never> {
    Ok(v.parse().ok())
}

fn irods_version(v: &str) -> Result<String, Never> {
    let v = v.trim();
    Ok(if v.is_empty() { "4.3.3" } else { v }.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn tuning(args: &[&str]) -> Tuning {
        let mut argv = vec!["rods-ctrl", "serve", "--mover-public-key", "k"];
        argv.extend_from_slice(args);
        match Cli::try_parse_from(argv).expect("parse").cmd {
            Command::Serve { tuning, .. } => tuning,
            _ => unreachable!(),
        }
    }

    #[test]
    fn tuning_defaults_and_lenient_values() {
        let d = PepSettings::default();
        let t = tuning(&[]);
        assert!(t.peps_enabled && t.yoda_fast_peps && !t.native_passwords);
        assert_eq!(t.pep_post_mode, d.post_mode);
        assert_eq!(
            (
                t.pep_max_depth,
                t.pep_timeout_secs,
                t.rule_exec_timeout_secs
            ),
            (d.max_depth, d.pep_timeout_secs, d.rule_exec_timeout_secs)
        );
        assert_eq!(
            (
                t.rule_engine_uid,
                t.irods_max_conns,
                t.irods_idle_timeout_secs
            ),
            (None, 2048, 300)
        );
        assert_eq!(t.irods_version, "4.3.3");

        let t = tuning(&[
            "--peps-enabled",
            "FALSE",
            "--yoda-fast-peps",
            "0",
            "--native-passwords",
            " Yes ",
            "--pep-post-mode",
            "SYNC",
            "--pep-max-depth",
            "x",
            "--pep-timeout-secs",
            " 7 ",
            "--rule-exec-timeout-secs=-1",
            "--rule-engine-uid",
            "1001",
            "--irods-max-conns",
            " 9",
            "--irods-idle-timeout-secs",
            "60",
            "--irods-version",
            " 5.0.1 ",
        ]);
        assert!(!t.peps_enabled && !t.yoda_fast_peps && t.native_passwords);
        assert_eq!(t.pep_post_mode, PepPostMode::Sync);
        assert_eq!(
            (
                t.pep_max_depth,
                t.pep_timeout_secs,
                t.rule_exec_timeout_secs
            ),
            (4, 7, 0)
        );
        assert_eq!(
            (
                t.rule_engine_uid,
                t.irods_max_conns,
                t.irods_idle_timeout_secs
            ),
            (Some(1001), 2048, 60)
        );
        assert_eq!(t.irods_version, "5.0.1");
        assert!(
            tuning(&["--peps-enabled", "no"]).peps_enabled,
            "only 0/false turn PEPs off"
        );
        assert_eq!(tuning(&["--rule-engine-uid", "root"]).rule_engine_uid, None);
    }
}
