//! Strict file-only secret loader with Unix permission enforcement and memory zeroization.
//!
//! Resolution order for [`resolve_secret`]:
//! 1. Explicit file path (`--<name>-file` / `RODS_<NAME>_FILE`)
//! 2. `$CREDENTIALS_DIRECTORY/<cred_name>` (systemd `LoadCredential=`)
//! 3. `/run/secrets/<cred_name>` (Docker Secrets / Kubernetes tmpfs Secret volume)
//!
//! Secrets are never read from environment variables. If the legacy variable named in
//! [`SecretSpec::legacy_env`] is still set, resolution fails with an error telling the
//! operator to move the value into a file, so a stale deployment cannot silently run
//! with a secret sitting in `/proc/<pid>/environ`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
pub use zeroize::Zeroizing;

pub struct SecretSpec<'a> {
    pub cred_name: &'a str,
    pub file_path: Option<&'a str>,
    /// Environment variable that older releases read this secret from. Only used to
    /// reject the value with an actionable error; it is never read as a secret.
    pub legacy_env: &'a str,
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
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
    drop(raw);
    Ok(Zeroizing::new(trimmed))
}

/// Resolve an optional secret using strict file-first precedence.
pub fn resolve_secret(spec: SecretSpec<'_>) -> Result<Option<Zeroizing<String>>> {
    reject_legacy_env(&spec)?;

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

    Ok(None)
}

/// Fail if the secret is still configured through its legacy environment variable.
fn reject_legacy_env(spec: &SecretSpec<'_>) -> Result<()> {
    if spec.legacy_env.is_empty() {
        return Ok(());
    }
    if std::env::var_os(spec.legacy_env).is_some_and(|v| !v.is_empty()) {
        bail!(
            "secret env var {} is not supported; unset it and provide a 0600 file via --{}-file, \
             $CREDENTIALS_DIRECTORY/{} or /run/secrets/{}",
            spec.legacy_env,
            spec.cred_name.replace('_', "-"),
            spec.cred_name,
            spec.cred_name,
        );
    }
    Ok(())
}

/// Resolve a required secret, returning an actionable error if missing.
pub fn require_secret(spec: SecretSpec<'_>) -> Result<Zeroizing<String>> {
    let cred_name = spec.cred_name;
    match resolve_secret(spec)? {
        Some(v) if !v.is_empty() => Ok(v),
        _ => bail!(
            "missing required secret '{}': provide a 0600 file via --{}-file, \
             $CREDENTIALS_DIRECTORY/{} or /run/secrets/{}",
            cred_name,
            cred_name.replace('_', "-"),
            cred_name,
            cred_name,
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
    fn resolve_secret_rejects_legacy_env_and_never_reads_it() {
        let env_k = format!("RODS_TEST_SEC_{}", uuid::Uuid::new_v4().simple());
        let cred = format!("test_sec_{}", uuid::Uuid::new_v4().simple());

        // Unset legacy var: nothing configured -> None.
        assert!(resolve_secret(SecretSpec {
            cred_name: &cred,
            file_path: None,
            legacy_env: &env_k,
        })
        .unwrap()
        .is_none());

        // Set legacy var: hard error, the value is never returned.
        std::env::set_var(&env_k, "from-env");
        let err = resolve_secret(SecretSpec {
            cred_name: &cred,
            file_path: None,
            legacy_env: &env_k,
        })
        .unwrap_err();
        assert!(err.to_string().contains("is not supported"));
        assert!(!err.to_string().contains("from-env"));
        std::env::remove_var(&env_k);
    }
}
