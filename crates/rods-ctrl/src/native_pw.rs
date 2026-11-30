//! Opt-in stored secret for iRODS `native` authentication with the real password.
//!
//! iRODS native auth sends `md5(challenge || password)`, so the server must know the
//! password itself; an Argon2id hash is not enough. With `RODS_NATIVE_PASSWORDS=1` every
//! password set from then on is also stored in `principals.native_secret`, encrypted with
//! AES-256-GCM under a key derived from the ctrl private key (bound to the principal id).
//! Without the setting no secret is written, a password change clears the old one, and
//! stored secrets are never used: only PAM temporary passwords pass native auth.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::Result;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const NONCE_LEN: usize = 12;

pub fn key_from_signing_key(sk: &ed25519_dalek::SigningKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"irods-ng/native-password-key/v1\0");
    h.update(sk.to_bytes());
    h.finalize().into()
}

/// `nonce || AES-256-GCM(password)`, with the principal id as associated data so a secret
/// copied to another row does not decrypt.
pub fn seal(key: &[u8; 32], principal_id: Uuid, password: &str) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: password.as_bytes(),
                aad: principal_id.as_bytes(),
            },
        )
        .expect("AES-GCM encryption does not fail for short inputs");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    out
}

pub fn open(
    key: &[u8; 32],
    principal_id: Uuid,
    blob: &[u8],
) -> Option<rods_core::Zeroizing<String>> {
    if blob.len() <= NONCE_LEN {
        return None;
    }
    let cipher = Aes256Gcm::new(key.into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&blob[..NONCE_LEN]),
            Payload {
                msg: &blob[NONCE_LEN..],
                aad: principal_id.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(pt).ok().map(rods_core::Zeroizing::new)
}

/// Record a newly set password: the encrypted secret when enabled (`key` is Some),
/// otherwise clear any old one.
pub(crate) async fn store(
    c: &mut sqlx::PgConnection,
    key: Option<&[u8; 32]>,
    principal_id: Uuid,
    password: &str,
) -> Result<(), crate::error::OpError> {
    let secret = key.map(|k| seal(k, principal_id, password));
    crate::catalog::principals::set_native_secret(c, principal_id, secret).await
}

/// The stored password of a principal, if native passwords are enabled and one was set.
pub async fn load(
    pool: &sqlx::PgPool,
    key: &[u8; 32],
    principal_id: Uuid,
) -> Result<Option<rods_core::Zeroizing<String>>> {
    let blob = crate::catalog::principals::native_secret(&mut *pool.acquire().await?, principal_id)
        .await?;
    Ok(blob.and_then(|b| open(key, principal_id, &b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_binding() {
        let key = [7u8; 32];
        let id = Uuid::new_v4();
        let blob = seal(&key, id, "s3cret");
        assert_eq!(
            open(&key, id, &blob).as_deref().map(String::as_str),
            Some("s3cret")
        );
        assert!(
            open(&key, Uuid::new_v4(), &blob).is_none(),
            "bound to the principal"
        );
        assert!(open(&[8u8; 32], id, &blob).is_none(), "needs the key");
        assert_ne!(seal(&key, id, "s3cret"), blob, "fresh nonce each time");
    }
}
