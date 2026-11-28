//! Strict file-first secret loader with Unix permission enforcement and memory zeroization.
//!
//! Resolution order for [`resolve_secret`]:
//! 1. Explicit file path (`--<name>-file` / `RODS_<NAME>_FILE`)
//! 2. `$CREDENTIALS_DIRECTORY/<cred_name>` (systemd `LoadCredential=`)
//! 3. `/run/secrets/<cred_name>` (Docker Secrets / Kubernetes tmpfs Secret volume)
//! 4. Legacy environment variable `env_name` — **rejected by default** unless
//!    `RODS_ALLOW_ENV_SECRETS=1` is explicitly set for local development.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
pub use zeroize::Zeroizing;

pub struct SecretSpec<'a> {
    pub cred_name: &'a str,
    pub file_path: Option<&'a str>,
    pub env_name: &'a str,
}

/// Returns true only when `RODS_ALLOW_ENV_SECRETS` is explicitly set to `1` or `true`.
pub fn env_secrets_allowed() -> bool {
    std::env::var("RODS_ALLOW_ENV_SECRETS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Read a secret from `path`, enforcing strict Unix permissions (`mode & 0o077 == 0`)
/// and wiping the buffer on drop via [`Zeroizing`].
pub fn load_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("stat secret file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "secret file {} has insecure permissions {:04o}; expected 0600 or 0400 (chmod 600)",
                path.display(),
                mode
            );
        }
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read secret file {}", path.display()))?;
    let trimmed = raw.trim_end_matches(|c| c == '\r' || c == '\n').to_string();
    drop(raw);
    Ok(Zeroizing::new(trimmed))
}

/// Resolve an optional secret using strict file-first precedence.
pub fn resolve_secret(spec: SecretSpec<'_>) -> Result<Option<Zeroizing<String>>> {
    // 1. Explicit file path
    if let Some(p) = spec.file_path.filter(|s| !s.is_empty()) {
        return Ok(Some(load_secret_file(Path::new(p))?));
    }

    // 2. systemd LoadCredential= ($CREDENTIALS_DIRECTORY/<cred_name>)
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let candidate = PathBuf::from(cred_dir).join(spec.cred_name);
        if candidate.is_file() {
            return Ok(Some(load_secret_file(&candidate)?));
        }
    }

    // 3. Docker Secrets / K8s Secret volume (/run/secrets/<cred_name>)
    let run_secret = Path::new("/run/secrets").join(spec.cred_name);
    if run_secret.is_file() {
        return Ok(Some(load_secret_file(&run_secret)?));
    }

    // 4. Legacy env var (strictly rejected unless RODS_ALLOW_ENV_SECRETS=1)
    if let Ok(val) = std::env::var(spec.env_name) {
        if !val.is_empty() {
            if !env_secrets_allowed() {
                bail!(
                    "refusing to load secret from env var {} in strict mode; provide a 0600 file via \
                     --{}-file, $CREDENTIALS_DIRECTORY/{}, /run/secrets/{}, or set RODS_ALLOW_ENV_SECRETS=1 for local dev",
                    spec.env_name,
                    spec.cred_name.replace('_', "-"),
                    spec.cred_name,
                    spec.cred_name,
                );
            }
            return Ok(Some(Zeroizing::new(val)));
        }
    }

    Ok(None)
}

/// Resolve a required secret, returning an actionable error if missing.
pub fn require_secret(spec: SecretSpec<'_>) -> Result<Zeroizing<String>> {
    match resolve_secret(SecretSpec {
        cred_name: spec.cred_name,
        file_path: spec.file_path,
        env_name: spec.env_name,
    })? {
        Some(v) if !v.is_empty() => Ok(v),
        _ => bail!(
            "missing required secret '{}': provide a 0600 file via --{}-file, \
             $CREDENTIALS_DIRECTORY/{}, /run/secrets/{} (or {} with RODS_ALLOW_ENV_SECRETS=1)",
            spec.cred_name,
            spec.cred_name.replace('_', "-"),
            spec.cred_name,
            spec.cred_name,
            spec.env_name,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn load_secret_file_enforces_0600_and_trims_newlines() {
        let dir = std::env::temp_dir().join(format!("rods_sec_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("test_key");
        std::fs::write(&f, "super-secret-value\n").unwrap();

        // 0644 must be rejected
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_secret_file(&f).unwrap_err();
        assert!(err.to_string().contains("insecure permissions"));

        // 0600 must succeed and trim trailing newline
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let val = load_secret_file(&f).unwrap();
        assert_eq!(val.as_str(), "super-secret-value");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_secret_strict_rejects_env_unless_opted_in() {
        let env_k = format!("RODS_TEST_SEC_{}", uuid::Uuid::new_v4().simple());
        std::env::set_var(&env_k, "from-env");
        std::env::remove_var("RODS_ALLOW_ENV_SECRETS");

        let err = resolve_secret(SecretSpec {
            cred_name: "test_sec",
            file_path: None,
            env_name: &env_k,
        })
        .unwrap_err();
        assert!(err.to_string().contains("strict mode"));

        std::env::set_var("RODS_ALLOW_ENV_SECRETS", "1");
        let val = resolve_secret(SecretSpec {
            cred_name: "test_sec",
            file_path: None,
            env_name: &env_k,
        })
        .unwrap()
        .unwrap();
        assert_eq!(val.as_str(), "from-env");

        std::env::remove_var(&env_k);
        std::env::remove_var("RODS_ALLOW_ENV_SECRETS");
    }
}
