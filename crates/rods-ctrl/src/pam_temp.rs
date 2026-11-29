//! Server-side PAM temporary passwords for the iRODS `native` authentication step.
//!
//! iRODS clients authenticate with PAM (`pam_password`) by sending the real password once
//! over TLS. The server answers with a temporary password, and the client then proves
//! knowledge of that temporary password with the `native` challenge/response
//! (`md5(challenge || password)`), often on a *new* connection (python-irodsclient's legacy
//! PAM flow reconnects; iCommands cache it in `~/.irods/.irodsA`).
//!
//! The catalog only stores Argon2id hashes, so native auth with a user's real password
//! cannot be verified. Instead, native auth accepts only temporary passwords issued here.
//! No secret is stored in the database: a row holds a random nonce and an expiry, and the
//! temporary password is `HMAC-SHA256(ctrl signing key, principal || nonce || password hash)`.
//! Every rods-ctrl instance sharing the same signing key can therefore verify it, and
//! changing a user's password invalidates all their outstanding temporary passwords.

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha2::Sha256;
use sqlx::{PgPool, Row};

use crate::auth::PrincipalRecord;

/// iRODS default PAM password lifetime (`password_max_time`): 14 days.
pub const DEFAULT_TTL_SECS: i64 = 1_209_600;
/// `CHALLENGE_LEN` in iRODS `authenticate.h`.
pub const CHALLENGE_LEN: usize = 64;
/// `MAX_PASSWORD_LEN` in iRODS `authenticate.h`.
const MAX_PASSWORD_LEN: usize = 50;
/// MAC bytes in a temporary password (hex-encoded, so twice as many characters).
const TEMP_PASSWORD_BYTES: usize = 20;
/// Longest password `obfSavePw` (iinit, .irodsA) accepts.
const OBF_SAVE_MAX_LEN: usize = MAX_PASSWORD_LEN - 8;
const _: () = assert!(TEMP_PASSWORD_BYTES * 2 <= OBF_SAVE_MAX_LEN);
/// `RESPONSE_LEN` in iRODS `authenticate.h` (one MD5 digest).
pub const RESPONSE_LEN: usize = 16;
/// Upper bound on live temporary passwords checked per native login.
const MAX_CANDIDATES: i64 = 64;

const DOMAIN: &[u8] = b"irods-ng/pam-temp-password/v1\0";

/// Derive the temporary password for one issued nonce: 40 hex chars (a 160-bit MAC).
/// The iCommands store the password with `obfSavePw`, which rejects anything longer than
/// `MAX_PASSWORD_LEN - 8` (42) characters (`lib/core/src/obf.cpp`).
pub fn derive(key: &[u8; 32], principal: &PrincipalRecord, nonce: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(DOMAIN);
    mac.update(principal.principal_id.as_bytes());
    mac.update(&(nonce.len() as u32).to_be_bytes());
    mac.update(nonce);
    mac.update(principal.password_hash.as_deref().unwrap_or("").as_bytes());
    hex::encode(&mac.finalize().into_bytes()[..TEMP_PASSWORD_BYTES])
}

/// Generate a native-auth challenge the way iRODS `get64RandomBytes` does: 64 lowercase
/// hex characters. Printable bytes keep python-irodsclient's `challenge.strip()` and the C
/// client's `strncpy` from altering it.
pub fn new_challenge() -> [u8; CHALLENGE_LEN] {
    let mut raw = [0u8; CHALLENGE_LEN / 2];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut out = [0u8; CHALLENGE_LEN];
    out.copy_from_slice(hex::encode(raw).as_bytes());
    out
}

/// The iRODS native response: `md5(challenge[64] || password zero-padded to 50)`, with every
/// zero byte replaced by 1 (the C client sends it as a string).
pub fn native_response(challenge: &[u8], password: &str) -> [u8; RESPONSE_LEN] {
    let mut buf = [0u8; CHALLENGE_LEN + MAX_PASSWORD_LEN];
    let c = challenge.len().min(CHALLENGE_LEN);
    buf[..c].copy_from_slice(&challenge[..c]);
    let pw = password.as_bytes();
    let p = pw.len().min(MAX_PASSWORD_LEN);
    buf[CHALLENGE_LEN..CHALLENGE_LEN + p].copy_from_slice(&pw[..p]);
    let mut out: [u8; RESPONSE_LEN] = Md5::digest(buf).into();
    for b in out.iter_mut() {
        if *b == 0 {
            *b = 1;
        }
    }
    out
}

/// Issue (or reuse) a temporary password after a successful PAM login. A still-fresh
/// password (more than half its lifetime left) is reused so pooled clients that re-run
/// PAM per connection do not pile up rows.
pub async fn issue(
    pool: &PgPool,
    key: &[u8; 32],
    principal: &PrincipalRecord,
    ttl_secs: i64,
) -> Result<String> {
    let ttl = ttl_secs.max(60) as f64;
    sqlx::query("DELETE FROM auth_temp_passwords WHERE principal_id = $1 AND expires_at <= now()")
        .bind(principal.principal_id)
        .execute(pool)
        .await
        .context("prune expired PAM temporary passwords")?;

    let existing: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT nonce FROM auth_temp_passwords \
         WHERE principal_id = $1 AND expires_at > now() + make_interval(secs => $2) \
         ORDER BY expires_at DESC LIMIT 1",
    )
    .bind(principal.principal_id)
    .bind(ttl / 2.0)
    .fetch_optional(pool)
    .await
    .context("look up PAM temporary password")?;

    let nonce = match existing {
        Some(n) => n,
        None => {
            let mut n = vec![0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut n);
            sqlx::query(
                "INSERT INTO auth_temp_passwords (nonce, principal_id, expires_at) \
                 VALUES ($1, $2, now() + make_interval(secs => $3))",
            )
            .bind(&n)
            .bind(principal.principal_id)
            .bind(ttl)
            .execute(pool)
            .await
            .context("store PAM temporary password")?;
            n
        }
    };
    Ok(derive(key, principal, &nonce))
}

/// Check a native-auth response against the principal's live temporary passwords.
pub async fn verify(
    pool: &PgPool,
    key: &[u8; 32],
    principal: &PrincipalRecord,
    challenge: &[u8],
    response: &[u8],
) -> Result<Option<String>> {
    if response.len() != RESPONSE_LEN || principal.password_hash.is_none() {
        return Ok(None);
    }
    let rows = sqlx::query(
        "SELECT nonce FROM auth_temp_passwords \
         WHERE principal_id = $1 AND expires_at > now() \
         ORDER BY expires_at DESC LIMIT $2",
    )
    .bind(principal.principal_id)
    .bind(MAX_CANDIDATES)
    .fetch_all(pool)
    .await
    .context("load PAM temporary passwords")?;
    // Returns the matching temporary password: it is the key the client uses to
    // obfuscate passwords it sends later in the session (iadmin moduser password).
    let mut matched = None;
    for row in rows {
        let nonce: Vec<u8> = row.get("nonce");
        let candidate = derive(key, principal, &nonce);
        let expected = native_response(challenge, &candidate);
        if rods_core::ct_eq(&expected, response) {
            matched = Some(candidate);
        }
    }
    Ok(matched)
}

/// HMAC key for temporary passwords, derived from the ctrl Ed25519 signing key so that it
/// needs no extra secret and is shared by every ctrl instance.
pub fn key_from_signing_key(sk: &ed25519_dalek::SigningKey) -> [u8; 32] {
    let mut h = <Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut h, b"irods-ng/pam-temp-password-key/v1\0");
    sha2::Digest::update(&mut h, sk.to_bytes());
    sha2::Digest::finalize(h).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn principal(hash: &str) -> PrincipalRecord {
        PrincipalRecord {
            principal_id: Uuid::nil(),
            username: "alice".into(),
            zone_name: "tempZone".into(),
            kind: "user".into(),
            password_hash: Some(hash.into()),
        }
    }

    #[test]
    fn challenge_is_64_hex_chars() {
        let c = new_challenge();
        assert!(c.iter().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(c, new_challenge());
    }

    #[test]
    fn native_response_matches_python_irodsclient() {
        // python-irodsclient: md5(challenge + struct.pack("50s", pw)), b"\0" -> b"\1"
        let challenge = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut buf = challenge.to_vec();
        let mut pw = b"secret".to_vec();
        pw.resize(MAX_PASSWORD_LEN, 0);
        buf.extend_from_slice(&pw);
        let mut want: [u8; 16] = Md5::digest(&buf).into();
        want.iter_mut().for_each(|b| {
            if *b == 0 {
                *b = 1
            }
        });
        assert_eq!(native_response(challenge, "secret"), want);
        assert!(!native_response(challenge, "secret").contains(&0));
    }

    #[test]
    fn derived_password_depends_on_key_nonce_and_password_hash() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let p = principal("$argon2id$a");
        let pw = derive(&k1, &p, b"n1");
        assert_eq!(pw.len(), 40);
        assert!(pw.len() <= OBF_SAVE_MAX_LEN);
        assert_eq!(pw, derive(&k1, &p, b"n1"));
        assert_ne!(pw, derive(&k2, &p, b"n1"));
        assert_ne!(pw, derive(&k1, &p, b"n2"));
        // A password change (new hash) revokes outstanding temporary passwords.
        assert_ne!(pw, derive(&k1, &principal("$argon2id$b"), b"n1"));
    }
}
