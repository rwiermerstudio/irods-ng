//! CLI session, environment file, logical path resolution, and HTTP response helpers.

use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RodsEnv {
    pub irods_endpoint: String,
    pub irods_zone_name: String,
    pub irods_user_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFile {
    pub endpoint: String,
    pub zone_name: String,
    pub username: String,
    pub token: String,
    pub expires_at: i64,
}

pub fn irods_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".irods")
}

pub fn env_file_path() -> PathBuf {
    irods_dir().join("irods_environment.json")
}

pub fn session_file_path() -> PathBuf {
    irods_dir().join("rods_ng_session.json")
}

pub fn save_session(sess: &SessionFile) -> Result<()> {
    fs::create_dir_all(irods_dir())?;
    let path = session_file_path();
    fs::write(&path, serde_json::to_string_pretty(sess)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_session() -> Result<SessionFile> {
    let p = session_file_path();
    let raw = fs::read_to_string(&p)
        .with_context(|| format!("not logged in (missing {}); run iinit first", p.display()))?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn resolve_logical_path(input: &str, sess: &SessionFile) -> String {
    if input.starts_with('/') {
        input.trim_end_matches('/').to_string()
    } else {
        format!(
            "/{}/home/{}/{}",
            sess.zone_name,
            sess.username,
            input.trim_start_matches("./")
        )
    }
}

pub fn home_collection(sess: &SessionFile) -> String {
    format!("/{}/home/{}", sess.zone_name, sess.username)
}

pub async fn check_resp(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("server returned {status}: {text}")
    }
}
