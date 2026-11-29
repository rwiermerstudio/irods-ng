//! Steps whose failure must not fail the request, but must not go unnoticed either.

use std::fmt::Display;

/// Log a failed best-effort step at `warn` and carry on.
///
/// Use it only where the caller has decided that failing is acceptable: cleanup after an
/// error that is already being returned, a counter that can be recomputed, an access time.
/// Anything that leaves the catalog wrong should be returned with `?` instead.
pub(crate) fn log_and_continue<T, E: Display>(res: Result<T, E>, what: &str) -> Option<T> {
    match res {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(error = %e, "{what} failed; continuing");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_ok_through() {
        assert_eq!(log_and_continue(Ok::<_, String>(3), "x"), Some(3));
        assert_eq!(log_and_continue(Err::<i32, _>("boom"), "x"), None);
    }
}
