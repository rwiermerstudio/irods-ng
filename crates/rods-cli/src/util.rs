//! Checksums and temporary files shared by several commands.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Result;
use sha2::{Digest, Sha256};

/// Catalog checksums are hex SHA-256 or iRODS-style `sha2:<base64>` (what Yoda's
/// msiDataObjChksum stores); compare them as lowercase hex.
pub fn normalize_sha256(sum: &str) -> String {
    use base64::Engine as _;
    if let Some(b64) = sum.strip_prefix("sha2:") {
        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            return hex::encode(raw);
        }
    }
    sum.trim().to_ascii_lowercase()
}

/// A catalog checksum in iRODS `sha2:<base64>` form, as `ichksum` prints it.
pub fn irods_sha2(sum: &str) -> String {
    use base64::Engine as _;
    if sum.is_empty() || sum.starts_with("sha2:") {
        return sum.to_string();
    }
    match hex::decode(sum.trim()) {
        Ok(raw) => format!(
            "sha2:{}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        ),
        Err(_) => sum.to_string(),
    }
}

/// The checksums of all replicas of `obj`, as lowercase hex.
pub fn replica_sums(obj: &rods_core::DataObjectInfo) -> Vec<String> {
    obj.replicas
        .iter()
        .filter_map(|r| r.checksum.as_deref())
        .map(normalize_sha256)
        .collect()
}

/// Hex SHA-256 of a local file.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// A fresh path in the temporary directory: `rods_<what>_<pid>_<nanos>`.
pub fn temp_path(what: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "rods_{what}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_between_hex_and_irods_sha2() {
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let irods = "sha2:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(irods_sha2(hex), irods);
        assert_eq!(normalize_sha256(irods), hex);
        assert_eq!(normalize_sha256(&hex.to_ascii_uppercase()), hex);
        assert_eq!(irods_sha2(""), "");
        assert_eq!(irods_sha2(irods), irods);
    }
}
