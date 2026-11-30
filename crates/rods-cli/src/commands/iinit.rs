//! `iinit`: log in and save the session.

use std::fs;
use std::io;
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::Parser;
use rods_core::{LoginRequest, LoginResponse};

use crate::api::{http_client, send_json};
use crate::session::{env_file_path, save_session, RodsEnv, SessionFile};

/// Log in to rods-ctrl. Defaults come from RODS_ENDPOINT, RODS_ZONE_NAME and
/// RODS_USER_NAME, then from ~/.irods/irods_environment.json.
#[derive(Parser)]
pub struct Args {
    /// rods-ctrl HTTP endpoint
    #[arg(long)]
    endpoint: Option<String>,
    /// Zone name
    #[arg(long)]
    zone: Option<String>,
    /// User name
    #[arg(long)]
    user: Option<String>,
    /// Password (visible in `ps`; prefer --password-file)
    #[arg(long, allow_hyphen_values = true, conflicts_with = "password_file")]
    password: Option<String>,
    /// File holding the password (mode 0600)
    #[arg(long)]
    password_file: Option<PathBuf>,
}

pub async fn run(args: Args) -> Result<()> {
    let mut endpoint =
        std::env::var("RODS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let mut zone = std::env::var("RODS_ZONE_NAME").unwrap_or_else(|_| "tempZone".into());
    let mut user = std::env::var("RODS_USER_NAME").unwrap_or_else(|_| "rods".into());
    if std::env::var_os("RODS_PASSWORD").is_some() {
        bail!("RODS_PASSWORD is not supported (no secrets in environment variables); use --password-file <0600 file> or type the password at the prompt");
    }

    if let Ok(raw) = fs::read_to_string(env_file_path()) {
        if let Ok(env) = serde_json::from_str::<RodsEnv>(&raw) {
            endpoint = env.irods_endpoint;
            zone = env.irods_zone_name;
            user = env.irods_user_name;
        }
    }
    let endpoint = args.endpoint.unwrap_or(endpoint);
    let zone = args.zone.unwrap_or(zone);
    let user = args.user.unwrap_or(user);

    let password = match (args.password, args.password_file) {
        (Some(p), _) => p,
        (None, Some(file)) => rods_core::load_secret_file(&file)?.to_string(),
        (None, None) => {
            eprint!("Enter password for {user}#{zone} ({endpoint}): ");
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            line.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };

    let endpoint = endpoint.trim_end_matches('/').to_string();
    let login: LoginResponse = send_json(
        http_client()
            .post(format!("{endpoint}/v1/auth/login"))
            .json(&LoginRequest {
                username: user,
                zone_name: zone,
                password,
            }),
    )
    .await?;

    let sess = SessionFile {
        endpoint,
        zone_name: login.zone_name,
        username: login.username,
        token: login.token,
        expires_at: login.expires_at,
        cwd: None,
    };
    save_session(&sess)?;
    println!(
        "Authenticated as {}#{} at {}",
        sess.username, sess.zone_name, sess.endpoint
    );
    Ok(())
}
