use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use md5::Md5;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize)]
pub struct GlacierStatus {
    pub storage_class: String,
    pub is_archived: bool,
    pub restore_ongoing: bool,
    pub restored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_expiry: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlacierRestoreResult {
    pub status: String,
    pub days: u32,
    pub tier: String,
}

#[derive(Clone)]
pub struct S3GlacierClient {
    http: reqwest::Client,
    endpoint: String,
    region: String,
    bucket: String,
    root: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    virtual_host_style: bool,
    pub default_restore_days: u32,
    pub default_restore_tier: String,
    pub auto_restore_on_read: bool,
}

impl S3GlacierClient {
    pub fn from_opts(opts: &HashMap<String, String>) -> Option<Self> {
        let bucket = opts.get("bucket")?.trim().to_string();
        if bucket.is_empty() {
            return None;
        }
        let region = opts
            .get("region")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "us-east-1".into());
        let custom_endpoint = opts.get("endpoint").cloned().filter(|s| !s.is_empty());
        let virtual_host_style = opts
            .get("enable_virtual_host_style")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(custom_endpoint.is_none());
        let endpoint = custom_endpoint
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"))
            .trim_end_matches('/')
            .to_string();
        let root = opts
            .get("root")
            .cloned()
            .unwrap_or_default()
            .trim_matches('/')
            .to_string();
        let access_key_id = opts
            .get("access_key_id")
            .cloned()
            .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
            .unwrap_or_default();
        let secret_access_key = opts
            .get("secret_access_key")
            .cloned()
            .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
            .unwrap_or_default();
        let session_token = opts
            .get("session_token")
            .cloned()
            .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok())
            .filter(|s| !s.is_empty());
        let default_restore_days = opts
            .get("glacier_restore_days")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&d| d > 0)
            .unwrap_or(7);
        let default_restore_tier = opts
            .get("glacier_restore_tier")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Standard".into());
        let auto_restore_on_read = opts
            .get("glacier_auto_restore")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        Some(Self {
            http: reqwest::Client::new(),
            endpoint,
            region,
            bucket,
            root,
            access_key_id,
            secret_access_key,
            session_token,
            virtual_host_style,
            default_restore_days,
            default_restore_tier,
            auto_restore_on_read,
        })
    }

    fn full_key(&self, rel_key: &str) -> String {
        let clean = rel_key.trim_start_matches('/');
        if self.root.is_empty() {
            clean.to_string()
        } else if clean.is_empty() {
            self.root.clone()
        } else {
            format!("{}/{}", self.root, clean)
        }
    }

    fn object_url_and_canonical(&self, rel_key: &str) -> Result<(String, String, String)> {
        let key = self.full_key(rel_key);
        let encoded_key = uri_encode_path(&key);
        let (scheme, rest) = self
            .endpoint
            .split_once("://")
            .ok_or_else(|| anyhow::anyhow!("invalid S3 endpoint: {}", self.endpoint))?;
        let base_host = rest.split('/').next().unwrap_or(rest);

        if self.virtual_host_style {
            let host = format!("{}.{}", self.bucket, base_host);
            let canonical_uri = format!("/{encoded_key}");
            let url = format!("{scheme}://{host}{canonical_uri}");
            Ok((url, host, canonical_uri))
        } else {
            let host = base_host.to_string();
            let canonical_uri = format!("/{}/{}", uri_encode_segment(&self.bucket), encoded_key);
            let url = format!("{scheme}://{host}{canonical_uri}");
            Ok((url, host, canonical_uri))
        }
    }

    fn sign_headers(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        canonical_query: &str,
        body: &[u8],
        content_md5: Option<&str>,
    ) -> Result<HeaderMap> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(body));

        let mut hdrs: Vec<(String, String)> = Vec::new();
        if let Some(md5) = content_md5 {
            hdrs.push(("content-md5".into(), md5.to_string()));
        }
        hdrs.push(("host".into(), host.to_string()));
        hdrs.push(("x-amz-content-sha256".into(), payload_hash.clone()));
        hdrs.push(("x-amz-date".into(), amz_date.clone()));
        if let Some(ref st) = self.session_token {
            hdrs.push(("x-amz-security-token".into(), st.clone()));
        }
        hdrs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut canonical_headers = String::new();
        let mut signed_header_names = Vec::with_capacity(hdrs.len());
        for (k, v) in &hdrs {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v.trim());
            canonical_headers.push('\n');
            signed_header_names.push(k.as_str());
        }
        let signed_headers = signed_header_names.join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, self.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        );

        let mut out = HeaderMap::new();
        for (k, v) in hdrs {
            if k == "host" {
                continue;
            }
            out.insert(
                HeaderName::from_bytes(k.as_bytes())?,
                HeaderValue::from_str(&v)?,
            );
        }
        if !self.access_key_id.is_empty() {
            out.insert(
                HeaderName::from_static("authorization"),
                HeaderValue::from_str(&auth_header)?,
            );
        }
        Ok(out)
    }

    /// Initiate S3 Glacier `RestoreObject` (`POST /{key}?restore`).
    pub async fn restore_object(
        &self,
        rel_key: &str,
        days: Option<u32>,
        tier: Option<&str>,
    ) -> Result<GlacierRestoreResult> {
        let days = days.unwrap_or(self.default_restore_days).max(1);
        let tier = normalize_tier(tier.unwrap_or(&self.default_restore_tier))?;
        let body = format!(
            "<RestoreRequest xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Days>{days}</Days><GlacierJobParameters><Tier>{tier}</Tier></GlacierJobParameters></RestoreRequest>"
        );
        let content_md5 = B64.encode(Md5::digest(body.as_bytes()));

        let (base_url, host, canonical_uri) = self.object_url_and_canonical(rel_key)?;
        let url = format!("{base_url}?restore");
        let headers = self.sign_headers(
            "POST",
            &host,
            &canonical_uri,
            "restore=",
            body.as_bytes(),
            Some(&content_md5),
        )?;

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .header("content-type", "application/xml")
            .body(body)
            .send()
            .await
            .with_context(|| format!("S3 RestoreObject POST {url}"))?;

        let status = resp.status();
        if status == reqwest::StatusCode::ACCEPTED {
            return Ok(GlacierRestoreResult {
                status: "restore_initiated".into(),
                days,
                tier: tier.into(),
            });
        }
        if status == reqwest::StatusCode::OK {
            return Ok(GlacierRestoreResult {
                status: "already_restored".into(),
                days,
                tier: tier.into(),
            });
        }
        let text = resp.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::CONFLICT && text.contains("RestoreAlreadyInProgress") {
            return Ok(GlacierRestoreResult {
                status: "restore_in_progress".into(),
                days,
                tier: tier.into(),
            });
        }
        bail!("S3 RestoreObject failed ({status}): {text}");
    }

    /// Inspect S3 Glacier storage class and `x-amz-restore` status via `HEAD`.
    pub async fn head_glacier_status(&self, rel_key: &str) -> Result<GlacierStatus> {
        let (url, host, canonical_uri) = self.object_url_and_canonical(rel_key)?;
        let headers = self.sign_headers("HEAD", &host, &canonical_uri, "", &[], None)?;

        let resp = self
            .http
            .head(&url)
            .headers(headers)
            .send()
            .await
            .with_context(|| format!("S3 HEAD {url}"))?;

        if !resp.status().is_success() {
            bail!("S3 HEAD failed ({})", resp.status());
        }

        let storage_class = resp
            .headers()
            .get("x-amz-storage-class")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("STANDARD")
            .to_string();
        let is_archived = matches!(
            storage_class.as_str(),
            "GLACIER" | "DEEP_ARCHIVE" | "INTELLIGENT_TIERING"
        );
        let restore_hdr = resp
            .headers()
            .get("x-amz-restore")
            .and_then(|v| v.to_str().ok());
        let (restore_ongoing, restored, restore_expiry) = parse_x_amz_restore(restore_hdr);

        Ok(GlacierStatus {
            storage_class,
            is_archived,
            restore_ongoing,
            restored,
            restore_expiry,
        })
    }
}

pub fn normalize_tier(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "expedited" => Ok("Expedited"),
        "standard" | "" => Ok("Standard"),
        "bulk" => Ok("Bulk"),
        other => bail!("invalid Glacier restore tier '{other}' (expected Expedited, Standard, or Bulk)"),
    }
}

/// Parse S3 `x-amz-restore` header value:
/// - `ongoing-request="true"` -> (true, false, None)
/// - `ongoing-request="false", expiry-date="Fri, 21 Dec 2012 00:00:00 GMT"` -> (false, true, Some(...))
pub fn parse_x_amz_restore(hdr: Option<&str>) -> (bool, bool, Option<String>) {
    let Some(h) = hdr else {
        return (false, false, None);
    };
    let ongoing = h.contains("ongoing-request=\"true\"");
    let finished = h.contains("ongoing-request=\"false\"");
    let expiry = h
        .split("expiry-date=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(|s| s.to_string());
    (ongoing, finished, expiry)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn uri_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

fn uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_x_amz_restore_headers() {
        assert_eq!(parse_x_amz_restore(None), (false, false, None));
        assert_eq!(
            parse_x_amz_restore(Some(r#"ongoing-request="true""#)),
            (true, false, None)
        );
        assert_eq!(
            parse_x_amz_restore(Some(
                r#"ongoing-request="false", expiry-date="Fri, 21 Dec 2012 00:00:00 GMT""#
            )),
            (
                false,
                true,
                Some("Fri, 21 Dec 2012 00:00:00 GMT".to_string())
            )
        );
    }

    #[test]
    fn normalizes_restore_tiers() {
        assert_eq!(normalize_tier("standard").unwrap(), "Standard");
        assert_eq!(normalize_tier("EXPEDITED").unwrap(), "Expedited");
        assert_eq!(normalize_tier("Bulk").unwrap(), "Bulk");
        assert!(normalize_tier("instant").is_err());
    }
}
