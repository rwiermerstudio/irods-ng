use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketOp {
    Upload,
    Download,
    Delete,
    Vault,
}

/// Short-lived Ed25519-signed capability ticket minted by `rods-ctrl`
/// and verified locally by `rods-mover` with zero DB/control-plane round trips.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityTicket {
    pub replica_id: Uuid,
    pub op: TicketOp,
    /// Relative path inside the mover's configured vault root.
    pub physical_path: String,
    pub max_bytes: u64,
    pub mover_url: String,
    /// Unix timestamp (seconds) when this ticket expires.
    pub exp: i64,
}

/// Signed receipt minted by `rods-mover` after streaming + hashing completes,
/// presented back to `rods-ctrl` to transition a replica from `intermediate` -> `good`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReceipt {
    pub replica_id: Uuid,
    pub physical_path: String,
    pub bytes_written: u64,
    pub sha256: String,
    pub exp: i64,
}

/// Short-lived Ed25519-signed bearer session token for CLI / API clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub principal_id: Uuid,
    pub username: String,
    pub zone_name: String,
    pub is_admin: bool,
    pub exp: i64,
}

pub fn sign_payload<T: Serialize>(payload: &T, key: &SigningKey) -> Result<String> {
    let json = serde_json::to_vec(payload)?;
    let b64_payload = URL_SAFE_NO_PAD.encode(&json);
    let sig: Signature = key.sign(b64_payload.as_bytes());
    let b64_sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{b64_payload}.{b64_sig}"))
}

pub fn verify_payload<T: DeserializeOwned>(token: &str, key: &VerifyingKey) -> Result<T> {
    let (b64_payload, b64_sig) = token
        .split_once('.')
        .ok_or_else(|| anyhow!("malformed signed token"))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(b64_sig)
        .context("invalid signature base64")?;
    let sig = Signature::from_slice(&sig_bytes).context("invalid ed25519 signature length")?;
    key.verify(b64_payload.as_bytes(), &sig)
        .map_err(|_| anyhow!("ed25519 signature verification failed"))?;

    let json = URL_SAFE_NO_PAD
        .decode(b64_payload)
        .context("invalid payload base64")?;
    let parsed: T = serde_json::from_slice(&json).context("invalid payload json")?;
    Ok(parsed)
}

pub fn verify_ticket(token: &str, key: &VerifyingKey) -> Result<CapabilityTicket> {
    let ticket: CapabilityTicket = verify_payload(token, key)?;
    if Utc::now().timestamp() > ticket.exp {
        bail!("capability ticket expired");
    }
    Ok(ticket)
}

pub fn verify_receipt(token: &str, key: &VerifyingKey) -> Result<CommitReceipt> {
    let receipt: CommitReceipt = verify_payload(token, key)?;
    if Utc::now().timestamp() > receipt.exp {
        bail!("commit receipt expired");
    }
    Ok(receipt)
}

pub fn verify_session(token: &str, key: &VerifyingKey) -> Result<SessionClaims> {
    let claims: SessionClaims = verify_payload(token, key)?;
    if Utc::now().timestamp() > claims.exp {
        bail!("session token expired");
    }
    Ok(claims)
}

pub fn signing_key_from_b64(b64: &str) -> Result<SigningKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .context("invalid base64 signing key")?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("signing key must be exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn verifying_key_from_b64(b64: &str) -> Result<VerifyingKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .context("invalid base64 verifying key")?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("verifying key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid ed25519 public key")
}

pub fn encode_signing_key(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

pub fn encode_verifying_key(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn roundtrip_ticket_sign_and_verify() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let ticket = CapabilityTicket {
            replica_id: Uuid::new_v4(),
            op: TicketOp::Upload,
            physical_path: "home/rods/test.bin".into(),
            max_bytes: 1024,
            mover_url: "http://127.0.0.1:8443".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let token = sign_payload(&ticket, &sk).unwrap();
        let decoded = verify_ticket(&token, &vk).unwrap();
        assert_eq!(decoded.replica_id, ticket.replica_id);
        assert_eq!(decoded.physical_path, "home/rods/test.bin");
    }
}
