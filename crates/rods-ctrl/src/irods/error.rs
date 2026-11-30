//! Errors of the wire front end and how they become `RODS_API_REPLY` frames.
//!
//! A handler either writes its reply and returns `Ok(())`, or returns an error and writes
//! nothing. The dispatch loop turns the error into exactly one error reply:
//!
//! - [`IrodsError`]: an iRODS error code and message chosen by the handler.
//! - `sqlx::Error`: mapped to the nearest iRODS code (a unique violation becomes
//!   `CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME`), logged at `warn`.
//! - `std::io::Error` as the outermost error: the client stream itself failed, so the
//!   connection is closed (there is nobody to reply to).
//! - anything else: `SYS_INTERNAL_ERR`, logged at `warn`.

use std::fmt;

use rods_core::irods::err::*;

/// An iRODS error code with a message for the client's `RError` stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IrodsError {
    pub code: i32,
    /// Empty: the reply carries no `RError` body (the status code alone).
    pub msg: String,
}

impl IrodsError {
    pub fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }

    /// An error reply with the status code only, as most stock-iRODS lookups answer.
    pub fn code(code: i32) -> Self {
        Self {
            code,
            msg: String::new(),
        }
    }
}

impl fmt::Display for IrodsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.msg.is_empty() {
            write!(f, "iRODS error {}", self.code)
        } else {
            write!(f, "iRODS error {}: {}", self.code, self.msg)
        }
    }
}

impl std::error::Error for IrodsError {}

/// Service-layer errors reach wire clients with the code chosen in `OpError::irods_code`.
/// For helpers that still return `ApiError` (`acl.rs`), through the same mapping as `OpError`.
impl From<crate::ApiError> for IrodsError {
    fn from(e: crate::ApiError) -> Self {
        crate::error::OpError::from(e).into()
    }
}

impl From<crate::error::OpError> for IrodsError {
    fn from(e: crate::error::OpError) -> Self {
        e.log_if_server_side();
        Self {
            code: e.irods_code(),
            msg: e.public_message(),
        }
    }
}

impl From<(i32, String)> for IrodsError {
    fn from((code, msg): (i32, String)) -> Self {
        Self { code, msg }
    }
}

impl From<(i32, &str)> for IrodsError {
    fn from((code, msg): (i32, &str)) -> Self {
        Self::new(code, msg)
    }
}

/// What the dispatch loop does with a handler's error.
#[derive(Debug)]
pub(crate) enum Disposition {
    /// Send this error reply and keep serving the connection. `cause` is the full error for
    /// the server log when it is not one the handler chose (database, mover, bug).
    Reply(IrodsError, Option<String>),
    /// The stream is broken: close the connection.
    Close(anyhow::Error),
}

/// Classify a handler error; see the module docs.
pub(crate) fn disposition(e: anyhow::Error) -> Disposition {
    if let Some(ie) = e.downcast_ref::<IrodsError>() {
        return Disposition::Reply(ie.clone(), None);
    }
    if let Some(db) = e.downcast_ref::<sqlx::Error>() {
        return Disposition::Reply(from_sqlx(db), Some(format!("{e:#}")));
    }
    if let Some(op) = e.downcast_ref::<crate::error::OpError>() {
        let cause = matches!(
            op,
            crate::error::OpError::Internal(_) | crate::error::OpError::Mover(_)
        )
        .then(|| format!("{e:#}"));
        return Disposition::Reply(
            IrodsError {
                code: op.irods_code(),
                msg: op.public_message(),
            },
            cause,
        );
    }
    if e.downcast_ref::<std::io::Error>().is_some() {
        return Disposition::Close(e);
    }
    Disposition::Reply(
        IrodsError::new(SYS_INTERNAL_ERR, "internal error"),
        Some(format!("{e:#}")),
    )
}

fn from_sqlx(e: &sqlx::Error) -> IrodsError {
    match e {
        sqlx::Error::RowNotFound => IrodsError::new(CAT_NO_ROWS_FOUND, "no rows found"),
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            IrodsError::new(CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, "already exists")
        }
        // Constraint and column names stay in the server log, not in the client's reply.
        _ => IrodsError::new(CAT_SQL_ERR, "catalog error"),
    }
}

/// Audit status for a reply code, matching the HTTP middleware's ok / denied / error.
pub(crate) fn audit_status(code: i32) -> &'static str {
    match code {
        c if c >= 0 => "ok",
        CAT_NO_ACCESS_PERMISSION
        | CAT_INSUFFICIENT_PRIVILEGE_LEVEL
        | CAT_INVALID_AUTHENTICATION => "denied",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irods_error_passes_through_anyhow() {
        let e: anyhow::Error = IrodsError::new(USER_FILE_DOES_NOT_EXIST, "nope").into();
        match disposition(e) {
            Disposition::Reply(ie, _) => {
                assert_eq!(ie, IrodsError::new(USER_FILE_DOES_NOT_EXIST, "nope"))
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn database_errors_get_a_reply() {
        match disposition(sqlx::Error::RowNotFound.into()) {
            Disposition::Reply(ie, _) => assert_eq!(ie.code, CAT_NO_ROWS_FOUND),
            other => panic!("unexpected {other:?}"),
        }
        match disposition(sqlx::Error::PoolTimedOut.into()) {
            Disposition::Reply(ie, _) => assert_eq!(ie.code, CAT_SQL_ERR),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn service_errors_keep_their_codes() {
        use crate::error::OpError;
        let cases: [(OpError, i32); 3] = [
            (OpError::NotFound("/z/x".into()), USER_FILE_DOES_NOT_EXIST),
            (OpError::from(sqlx::Error::PoolTimedOut), CAT_SQL_ERR),
            (
                OpError::Policy {
                    code: -1_100_000,
                    reason: "locked".into(),
                },
                -1_100_000,
            ),
        ];
        for (op, code) in cases {
            match disposition(op.into()) {
                Disposition::Reply(ie, _) => assert_eq!(ie.code, code),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn stream_errors_close_the_connection() {
        let io = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "gone");
        assert!(matches!(disposition(io.into()), Disposition::Close(_)));
    }

    #[test]
    fn other_errors_are_internal() {
        match disposition(anyhow::anyhow!("mover said no")) {
            Disposition::Reply(ie, _) => assert_eq!(ie.code, SYS_INTERNAL_ERR),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn audit_status_classes() {
        assert_eq!(audit_status(0), "ok");
        assert_eq!(audit_status(2), "ok");
        assert_eq!(audit_status(CAT_NO_ACCESS_PERMISSION), "denied");
        assert_eq!(audit_status(USER_FILE_DOES_NOT_EXIST), "error");
    }
}
