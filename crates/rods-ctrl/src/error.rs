//! `OpError`: the error type of the service layer (`ops/`, `catalog/`), and the only
//! place where an HTTP status or an iRODS error code is chosen for it.

// Some of the API has its first callers in the `ops/` PRs that follow this one.
#![allow(dead_code)]

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::ApiError;

/// iRODS error codes (`rods_core::irods::err`, checked against `rodsErrorTable.h` 4.3).
pub(crate) use rods_core::irods::err as code;

#[derive(thiserror::Error, Debug)]
pub(crate) enum OpError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0} already exists")]
    AlreadyExists(String),
    #[error("permission denied: {0}")]
    Denied(String),
    #[error("not authenticated")]
    Unauthenticated,
    #[error("invalid argument: {0}")]
    Invalid(String),
    #[error("collection not empty")]
    NotEmpty,
    /// The target is in a state that forbids the change (a resource with children, a
    /// child that already has a parent).
    #[error("{0}")]
    Conflict(String),
    #[error("object is locked")]
    Locked,
    #[error("quota exceeded: {0}")]
    Quota(String),
    #[error("checksum mismatch")]
    ChecksumMismatch,
    /// A pre-PEP denied the operation; its code is passed through to iRODS clients.
    #[error("denied by policy: {reason}")]
    Policy { code: i32, reason: String },
    #[error("storage: {0:#}")]
    Mover(anyhow::Error),
    /// One specific iRODS code a client relies on in one documented situation (for
    /// example `CAT_NO_ROWS_FOUND` on unlink of a missing object).
    #[error("{code}: {msg}")]
    Irods { code: i32, msg: String },
    #[error("internal: {0:#}")]
    Internal(anyhow::Error),
}

impl OpError {
    pub(crate) fn irods(code: i32, msg: impl Into<String>) -> Self {
        OpError::Irods {
            code,
            msg: msg.into(),
        }
    }

    pub(crate) fn http_status(&self) -> StatusCode {
        match self {
            OpError::NotFound(_) => StatusCode::NOT_FOUND,
            OpError::AlreadyExists(_) | OpError::NotEmpty | OpError::Conflict(_) => {
                StatusCode::CONFLICT
            }
            OpError::Denied(_) | OpError::Policy { .. } => StatusCode::FORBIDDEN,
            OpError::Unauthenticated => StatusCode::UNAUTHORIZED,
            OpError::Invalid(_) => StatusCode::BAD_REQUEST,
            OpError::Locked => StatusCode::LOCKED,
            OpError::Quota(_) => StatusCode::PAYLOAD_TOO_LARGE,
            OpError::ChecksumMismatch => StatusCode::UNPROCESSABLE_ENTITY,
            OpError::Mover(_) => StatusCode::BAD_GATEWAY,
            OpError::Irods { code, .. } => status_for_irods_code(*code),
            OpError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub(crate) fn irods_code(&self) -> i32 {
        use code::*;
        match self {
            OpError::NotFound(_) => USER_FILE_DOES_NOT_EXIST,
            OpError::AlreadyExists(_) | OpError::Conflict(_) => {
                CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME
            }
            OpError::Denied(_) => CAT_NO_ACCESS_PERMISSION,
            OpError::Unauthenticated => CAT_INVALID_AUTHENTICATION,
            OpError::Invalid(_) => CAT_INVALID_ARGUMENT,
            OpError::NotEmpty => CAT_COLLECTION_NOT_EMPTY,
            OpError::Locked => LOCKED_DATA_OBJECT_ACCESS,
            OpError::Quota(_) => SYS_RESC_QUOTA_EXCEEDED,
            OpError::ChecksumMismatch => USER_CHKSUM_MISMATCH,
            OpError::Policy { code, .. } | OpError::Irods { code, .. } => *code,
            // A database failure keeps the code the wire front end has always sent for it.
            OpError::Internal(e) => match e.downcast_ref::<sqlx::Error>() {
                Some(sqlx::Error::RowNotFound) => CAT_NO_ROWS_FOUND,
                Some(_) => CAT_SQL_ERR,
                None => SYS_INTERNAL_ERR,
            },
            OpError::Mover(_) => SYS_INTERNAL_ERR,
        }
    }

    /// The message a client may see. `Internal` and `Mover` details stay in the log.
    pub(crate) fn public_message(&self) -> String {
        match self {
            OpError::Internal(_) => "internal error".into(),
            OpError::Mover(_) => "storage error".into(),
            other => other.to_string(),
        }
    }

    pub(crate) fn log_if_server_side(&self) {
        match self {
            OpError::Internal(e) => tracing::error!(error = %format!("{e:#}"), "internal error"),
            OpError::Mover(e) => tracing::warn!(error = %format!("{e:#}"), "mover error"),
            _ => {}
        }
    }
}

/// HTTP status for an explicit iRODS code; anything not listed is a 400.
fn status_for_irods_code(c: i32) -> StatusCode {
    use code::*;
    match c {
        USER_FILE_DOES_NOT_EXIST
        | CAT_NO_ROWS_FOUND
        | CAT_INVALID_USER
        | SYS_RESC_DOES_NOT_EXIST => StatusCode::NOT_FOUND,
        CAT_NO_ACCESS_PERMISSION => StatusCode::FORBIDDEN,
        CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME
        | OVERWRITE_WITHOUT_FORCE_FLAG
        | CAT_COLLECTION_NOT_EMPTY => StatusCode::CONFLICT,
        CAT_INVALID_AUTHENTICATION => StatusCode::UNAUTHORIZED,
        SYS_INTERNAL_ERR => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

impl From<sqlx::Error> for OpError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() {
                let what = db.constraint().unwrap_or("row").to_string();
                return OpError::AlreadyExists(what);
            }
        }
        OpError::Internal(e.into())
    }
}

impl From<anyhow::Error> for OpError {
    fn from(e: anyhow::Error) -> Self {
        OpError::Internal(e)
    }
}

impl IntoResponse for OpError {
    fn into_response(self) -> Response {
        self.log_if_server_side();
        let status = self.http_status();
        (
            status,
            Json(serde_json::json!({ "error": self.public_message() })),
        )
            .into_response()
    }
}

/// Bridge for helpers that still return `ApiError` (`acl.rs`) while they are migrated.
impl From<ApiError> for OpError {
    fn from(e: ApiError) -> Self {
        match e.0 {
            StatusCode::NOT_FOUND => OpError::NotFound(e.1),
            StatusCode::CONFLICT => OpError::AlreadyExists(e.1),
            StatusCode::FORBIDDEN => {
                OpError::Denied(e.1.trim_start_matches("permission denied: ").to_string())
            }
            StatusCode::UNAUTHORIZED => OpError::Unauthenticated,
            StatusCode::BAD_REQUEST => OpError::Invalid(e.1),
            StatusCode::PAYLOAD_TOO_LARGE => OpError::Quota(e.1),
            _ => OpError::Internal(anyhow::anyhow!(e.1)),
        }
    }
}

/// Bridge for HTTP handlers that still return `ApiError` while they are migrated.
impl From<OpError> for ApiError {
    fn from(e: OpError) -> Self {
        e.log_if_server_side();
        ApiError(e.http_status(), e.public_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_table() {
        let cases: Vec<(OpError, u16, i32)> = vec![
            (OpError::NotFound("x".into()), 404, -310_000),
            (OpError::AlreadyExists("x".into()), 409, -809_000),
            (OpError::Denied("x".into()), 403, -818_000),
            (OpError::Unauthenticated, 401, -826_000),
            (OpError::Invalid("x".into()), 400, -816_000),
            (OpError::NotEmpty, 409, -821_000),
            (OpError::Locked, 423, -406_000),
            (OpError::Quota("x".into()), 413, -110_000),
            (OpError::ChecksumMismatch, 422, -314_000),
            (
                OpError::Policy {
                    code: -1_234_000,
                    reason: "no".into(),
                },
                403,
                -1_234_000,
            ),
            (OpError::Mover(anyhow::anyhow!("down")), 502, -154_000),
            (
                OpError::irods(code::CAT_NO_ROWS_FOUND, "gone"),
                404,
                -808_000,
            ),
            (OpError::irods(code::CAT_INVALID_USER, "who"), 404, -827_000),
            (
                OpError::irods(code::OVERWRITE_WITHOUT_FORCE_FLAG, "exists"),
                409,
                -312_000,
            ),
            (OpError::irods(-999_000, "other"), 400, -999_000),
            (OpError::Internal(anyhow::anyhow!("boom")), 500, -154_000),
            (OpError::from(sqlx::Error::PoolTimedOut), 500, -806_000),
            (OpError::from(sqlx::Error::RowNotFound), 500, -808_000),
        ];
        for (e, http, irods) in cases {
            assert_eq!(e.http_status().as_u16(), http, "{e:?}");
            assert_eq!(e.irods_code(), irods, "{e:?}");
        }
    }

    #[test]
    fn internal_detail_is_not_public() {
        let e = OpError::Internal(anyhow::anyhow!("password=hunter2"));
        assert_eq!(e.public_message(), "internal error");
        let api: ApiError = OpError::NotFound("/z/x".into()).into();
        assert_eq!(api.0, StatusCode::NOT_FOUND);
        assert_eq!(api.1, "not found: /z/x");
    }
}
