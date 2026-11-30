//! iRODS password obfuscation, as used by `iadmin mkuser/moduser ... password` and
//! python-irodsclient (`irods/password_obfuscation.py`, port of iRODS `obf.cpp`).
//! Only the decoding side is needed: the client obfuscates a new password with the
//! session's authentication password and the session signature (obfEncodeByKeyV2).
use md5::{Digest, Md5};

const WHEEL: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!\"#$%&'()*+,-./";
/// iRODS pads short new passwords with a prefix of this string (db_plugin.cpp).
const PADDING: &str = "1gCBizHWbwIYyWLoysGzTe6SyzqFKMniZX05faZHWAwQKXf6Fs";
const MAX_PASSWORD_LEN: usize = 50;
/// Random character plus `.ObfV2` in front of a V2-obfuscated password.
const V2_PREFIX_LEN: usize = 7;

fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize().into()
}

fn encoder_ring(key: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 100];
    let n = key.len().min(100);
    k[..n].copy_from_slice(&key[..n]);
    let first = md5(&k);
    let second = md5(&first);
    let mut fs = first.to_vec();
    fs.extend_from_slice(&second);
    let third = md5(&fs);
    let mut ring = fs;
    ring.extend_from_slice(&third);
    ring.extend_from_slice(&third);
    ring
}

fn unscramble(s: &[u8], key: &[u8], block_chaining: bool) -> Vec<u8> {
    let ring = encoder_ring(key);
    let wl = WHEEL.len() as i64;
    let mut chain: i64 = 0;
    let mut out = Vec::with_capacity(s.len());
    for (i, &c) in s.iter().enumerate() {
        if let Some(pos) = WHEEL.iter().position(|&w| w == c) {
            let idx = (pos as i64 - ring[i % 61] as i64 - chain).rem_euclid(wl);
            out.push(WHEEL[idx as usize]);
            if block_chaining {
                chain = c as i64;
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn strip_padding(pw: String) -> String {
    let len = pw.len();
    for i in 0..len {
        let pad = len - i;
        if MAX_PASSWORD_LEN - 10 - i > 15
            && pad == MAX_PASSWORD_LEN - 10 - i
            && PADDING.starts_with(&pw[i..])
        {
            return pw[..i].to_string();
        }
    }
    pw
}

/// Decode a password obfuscated with the session's password and signature
/// (`obfEncodeByKeyV2`; iadmin moduser password, PRC `users.modify(.., 'password', ..)`).
pub fn decode_new_password_v2(obf: &str, auth_password: &str, signature: &str) -> Option<String> {
    let mut key: Vec<u8> = auth_password.as_bytes().iter().take(90).copied().collect();
    key.extend(signature.as_bytes().iter().take(100));
    key.resize(key.len().max(100), 0);
    let hashed = hex::encode(md5(&key));
    let plain = unscramble(obf.as_bytes(), hashed.as_bytes(), true);
    if plain.len() < V2_PREFIX_LEN || &plain[1..V2_PREFIX_LEN] != b".ObfV2" {
        return None;
    }
    let pw = String::from_utf8(plain[V2_PREFIX_LEN..].to_vec()).ok()?;
    Some(strip_padding(pw))
}

/// Decode `obfEncodeByKey` (V1: no signature, no block chaining), which the C `iadmin
/// moduser ... password` uses. V1 carries no marker, so any key "decodes"; callers try V2
/// first, like the iRODS server's `obfDecodeByKeyV2` fallback.
pub fn decode_new_password_v1(obf: &str, auth_password: &str) -> Option<String> {
    let key: Vec<u8> = auth_password.as_bytes().iter().take(100).copied().collect();
    let plain = unscramble(obf.as_bytes(), &key, false);
    String::from_utf8(plain)
        .ok()
        .map(strip_padding)
        .filter(|p| !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from python-irodsclient's password_obfuscation module.
    #[test]
    fn v2_matches_python_irodsclient() {
        assert_eq!(
            decode_new_password_v2(
                "_'ZXdEU5ck%GAl\"1(Xh2\"UtELD2\"94Vn4/Z+.y\"fQH7Sr'X",
                "7f3a9c0d2e1b4a5f",
                "0123456789abcdef0123456789abcdef"
            )
            .as_deref(),
            Some("s3cret-Pw")
        );
        assert_eq!(
            decode_new_password_v2(
                "DFbO/eBEilk/wJEeaFzI7BXbHPz/7rhM,5lfn",
                "tmpPw",
                "ffeeddccbbaa99887766554433221100"
            )
            .as_deref(),
            Some("a-much-longer-password-1234567")
        );
        assert_eq!(decode_new_password_v2("DFbO/eBEilk", "wrong", "sig"), None);
    }

    /// The V1 encoder from obf.cpp (`obfEncodeByKey`), to round-trip the decoder.
    fn encode_v1(pw: &str, key: &str) -> String {
        let ring = encoder_ring(key.as_bytes());
        let wl = WHEEL.len();
        pw.bytes()
            .enumerate()
            .map(|(i, c)| match WHEEL.iter().position(|&w| w == c) {
                Some(pos) => WHEEL[(pos + ring[i % 61] as usize) % wl] as char,
                None => c as char,
            })
            .collect()
    }

    #[test]
    fn v1_round_trips_with_iadmin_padding() {
        let pw = "alicepw";
        let padded = format!("{pw}{}", &PADDING[..MAX_PASSWORD_LEN - 10 - pw.len()]);
        let obf = encode_v1(&padded, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(
            decode_new_password_v1(&obf, "0123456789abcdef0123456789abcdef01234567").as_deref(),
            Some(pw)
        );
    }
}
