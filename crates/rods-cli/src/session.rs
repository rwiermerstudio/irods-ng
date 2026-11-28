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
    #[serde(default)]
    pub cwd: Option<String>,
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

pub fn home_collection(sess: &SessionFile) -> String {
    format!("/{}/home/{}", sess.zone_name, sess.username)
}

pub fn current_collection(sess: &SessionFile) -> String {
    sess.cwd
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| home_collection(sess))
}

pub fn resolve_logical_path(input: &str, sess: &SessionFile) -> String {
    let raw = if input.starts_with('/') {
        input.to_string()
    } else if input.is_empty() || input == "." {
        current_collection(sess)
    } else {
        format!("{}/{}", current_collection(sess).trim_end_matches('/'), input)
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sess(cwd: Option<&str>) -> SessionFile {
        SessionFile {
            endpoint: "http://127.0.0.1:8080".into(),
            zone_name: "tempZone".into(),
            username: "rods".into(),
            token: "tok".into(),
            expires_at: 0,
            cwd: cwd.map(String::from),
        }
    }

    #[test]
    fn resolves_relative_and_parent_paths_against_cwd() {
        let s = sample_sess(Some("/tempZone/home/rods/project"));
        assert_eq!(current_collection(&s), "/tempZone/home/rods/project");
        assert_eq!(
            resolve_logical_path("data.csv", &s),
            "/tempZone/home/rods/project/data.csv"
        );
        assert_eq!(resolve_logical_path("..", &s), "/tempZone/home/rods");
        assert_eq!(
            resolve_logical_path("../other/./file.txt", &s),
            "/tempZone/home/rods/other/file.txt"
        );
        assert_eq!(
            resolve_logical_path("/tempZone/home/public", &s),
            "/tempZone/home/public"
        );
    }
}
