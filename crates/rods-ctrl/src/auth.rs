//! Extensible authentication provider abstraction shared by both the HTTP API
//! (`/v1/auth/login`) and the native iRODS wire protocol (`PAM`, `AUTHENTICATION_APN`,
//! `native`).

use std::future::Future;
use std::pin::Pin;

use anyhow::Result;
use argon2::password_hash::PasswordHash;
use argon2::{Argon2, PasswordVerifier};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct PrincipalRecord {
    pub principal_id: Uuid,
    pub username: String,
    pub zone_name: String,
    pub kind: String,
    pub password_hash: Option<String>,
}

impl PrincipalRecord {
    pub fn is_admin(&self) -> bool {
        self.kind == "admin"
    }
}

/// Pluggable authentication backend (Argon2 DB, PAM, OIDC/JWT, LDAP, etc.).
pub trait AuthProvider: Send + Sync {
    fn lookup_principal<'a>(
        &'a self,
        pool: &'a PgPool,
        username: &'a str,
        zone: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PrincipalRecord>>> + Send + 'a>>;

    fn verify_password(&self, principal: &PrincipalRecord, password: &str) -> bool;
}

/// Default provider: verifies Argon2id password hashes stored in PostgreSQL,
/// with optional constant-time dev/admin env fallbacks for local testing.
#[derive(Debug, Default, Clone)]
pub struct DefaultAuthProvider;

impl DefaultAuthProvider {
    pub fn verify_argon2(password: &str, hash: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }
}

impl AuthProvider for DefaultAuthProvider {
    fn lookup_principal<'a>(
        &'a self,
        pool: &'a PgPool,
        username: &'a str,
        zone: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PrincipalRecord>>> + Send + 'a>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT p.principal_id, p.name, z.name AS zone_name, p.kind, p.password_hash \
                 FROM principals p JOIN zones z ON z.zone_id = p.zone_id \
                 WHERE p.name = $1 AND z.name = $2",
            )
            .bind(username)
            .bind(zone)
            .fetch_optional(pool)
            .await?;

            Ok(row.map(|r| PrincipalRecord {
                principal_id: r.get("principal_id"),
                username: r.get("name"),
                zone_name: r.get("zone_name"),
                kind: r.get("kind"),
                password_hash: r.get("password_hash"),
            }))
        })
    }

    fn verify_password(&self, principal: &PrincipalRecord, password: &str) -> bool {
        if let Some(ref hash) = principal.password_hash {
            if Self::verify_argon2(password, hash) {
                return true;
            }
        }
        if let Ok(dev_pw) = std::env::var("RODS_PAM_DEV_PASSWORD") {
            if !dev_pw.is_empty() && rods_core::ct_eq(password.as_bytes(), dev_pw.as_bytes()) {
                return true;
            }
        }
        if principal.username == "rods" {
            if let Ok(admin_pw) = std::env::var("RODS_ADMIN_PASSWORD") {
                if !admin_pw.is_empty()
                    && rods_core::ct_eq(password.as_bytes(), admin_pw.as_bytes())
                {
                    return true;
                }
            }
        }
        false
    }
}
