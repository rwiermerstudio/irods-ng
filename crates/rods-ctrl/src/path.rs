//! `LogicalPath`: a validated, normalised iRODS logical path.
//!
//! Always absolute, without a trailing slash and without empty segments; `/` itself is
//! allowed. Replaces the hand-written `rsplit_once('/')` plus `if coll.is_empty() { "/" }`
//! blocks and the hand-built `LIKE` patterns.

// Some of the API has its first callers in the `ops/` PRs that follow this one.
#![allow(dead_code)]

use std::fmt;

use crate::error::OpError;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct LogicalPath(String);

impl LogicalPath {
    /// Parse a client-supplied path. Rejects relative and empty paths, NUL bytes, and
    /// `.` / `..` *segments* (a name such as `a..b` is fine). Repeated slashes collapse
    /// and a trailing slash is dropped, as the wire handlers do today.
    pub(crate) fn parse(raw: &str) -> Result<Self, OpError> {
        if !raw.starts_with('/') {
            return Err(OpError::Invalid(format!(
                "logical path must be absolute: {raw:?}"
            )));
        }
        if raw.contains('\0') {
            return Err(OpError::Invalid("logical path contains a NUL byte".into()));
        }
        let mut out = String::with_capacity(raw.len());
        for seg in raw.split('/').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." {
                return Err(OpError::Invalid(format!(
                    "logical path contains {seg:?}: {raw:?}"
                )));
            }
            out.push('/');
            out.push_str(seg);
        }
        if out.is_empty() {
            out.push('/');
        }
        Ok(LogicalPath(out))
    }

    /// The root collection `/`.
    pub(crate) fn root() -> Self {
        LogicalPath("/".into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }

    pub(crate) fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// The parent collection; `None` for `/`.
    pub(crate) fn parent(&self) -> Option<LogicalPath> {
        self.split().map(|(p, _)| p)
    }

    /// The last segment; empty for `/`.
    pub(crate) fn name(&self) -> &str {
        self.split().map(|(_, n)| n).unwrap_or("")
    }

    /// `(collection, name)`; `None` for `/`. `/a` splits into `("/", "a")`.
    pub(crate) fn split(&self) -> Option<(LogicalPath, &str)> {
        if self.is_root() {
            return None;
        }
        let (coll, name) = self.0.rsplit_once('/')?;
        let coll = if coll.is_empty() { "/" } else { coll };
        Some((LogicalPath(coll.to_string()), name))
    }

    /// Append one segment. `name` must be a single, non-empty segment without `/`;
    /// callers pass names that came out of the catalog or out of `split`, so a bad one
    /// is a programming error.
    pub(crate) fn join(&self, name: &str) -> LogicalPath {
        debug_assert!(
            !name.is_empty() && !name.contains('/') && name != "." && name != "..",
            "bad path segment {name:?}"
        );
        if self.is_root() {
            LogicalPath(format!("/{name}"))
        } else {
            LogicalPath(format!("{}/{name}", self.0))
        }
    }

    /// Whether `self` is `other` or lies below it, compared segment-wise
    /// (`/z/home2` is not under `/z/home`).
    pub(crate) fn is_under(&self, other: &LogicalPath) -> bool {
        if other.is_root() || self == other {
            return true;
        }
        self.0
            .strip_prefix(other.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// `LIKE` pattern matching everything strictly below this path, for
    /// `... LIKE $1` with the default backslash escape: `"<escaped>/%"`.
    pub(crate) fn like_prefix(&self) -> String {
        if self.is_root() {
            "/%".to_string()
        } else {
            format!("{}/%", like_escape(&self.0))
        }
    }

    /// Path segments, outermost first; empty for `/`.
    pub(crate) fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// The collection chain from the first segment down to `self`, e.g. `/a`, `/a/b`,
    /// `/a/b/c` for `/a/b/c` (the root is not included).
    pub(crate) fn ancestors_and_self(&self) -> Vec<LogicalPath> {
        let mut out = Vec::new();
        let mut cur = LogicalPath::root();
        for seg in self.segments() {
            cur = cur.join(seg);
            out.push(cur.clone());
        }
        out
    }
}

impl fmt::Display for LogicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for LogicalPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// For `#[sqlx(try_from = "String")]`: catalog paths go through the same validation.
impl TryFrom<String> for LogicalPath {
    type Error = OpError;
    fn try_from(s: String) -> Result<Self, OpError> {
        LogicalPath::parse(&s)
    }
}

impl std::str::FromStr for LogicalPath {
    type Err = OpError;
    fn from_str(s: &str) -> Result<Self, OpError> {
        LogicalPath::parse(s)
    }
}

/// Escape `\`, `%` and `_` so `s` matches only itself in a SQL `LIKE` pattern (the
/// default escape character is the backslash). Collection names may contain `_` and `%`.
pub(crate) fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> LogicalPath {
        LogicalPath::parse(s).unwrap()
    }

    #[test]
    fn parse_normalises() {
        assert_eq!(p("/z/home/").as_str(), "/z/home");
        assert_eq!(p("//z//home").as_str(), "/z/home");
        assert_eq!(p("/").as_str(), "/");
        assert_eq!(p("///").as_str(), "/");
        assert_eq!(p("/z/a..b").as_str(), "/z/a..b");
        assert_eq!(p("/z/ü b").as_str(), "/z/ü b");
    }

    #[test]
    fn parse_rejects() {
        for bad in ["", "z/home", " /z", "/z/../x", "/z/..", "/z/./x", "/z/\0"] {
            assert!(
                matches!(LogicalPath::parse(bad), Err(OpError::Invalid(_))),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn split_parent_name() {
        let full = p("/z/home/a.txt");
        let (c, n) = full.split().unwrap();
        assert_eq!((c.as_str(), n), ("/z/home", "a.txt"));
        let top = p("/z");
        let (c, n) = top.split().unwrap();
        assert_eq!((c.as_str(), n), ("/", "z"));
        assert!(p("/").split().is_none());
        assert!(p("/").parent().is_none());
        assert_eq!(p("/z").parent().unwrap(), LogicalPath::root());
        assert_eq!(p("/z/home").name(), "home");
        assert_eq!(p("/").name(), "");
    }

    #[test]
    fn join_and_segments() {
        assert_eq!(LogicalPath::root().join("z").as_str(), "/z");
        assert_eq!(p("/z").join("home").as_str(), "/z/home");
        assert_eq!(
            p("/z/home/x").segments().collect::<Vec<_>>(),
            ["z", "home", "x"]
        );
        assert_eq!(LogicalPath::root().segments().count(), 0);
        let chain: Vec<String> = p("/a/b/c")
            .ancestors_and_self()
            .into_iter()
            .map(|p| p.into_string())
            .collect();
        assert_eq!(chain, ["/a", "/a/b", "/a/b/c"]);
    }

    #[test]
    fn is_under_is_segment_wise() {
        assert!(p("/z/home/a").is_under(&p("/z/home")));
        assert!(p("/z/home").is_under(&p("/z/home")));
        assert!(p("/z/home").is_under(&LogicalPath::root()));
        assert!(!p("/z/home2").is_under(&p("/z/home")));
        assert!(!p("/z").is_under(&p("/z/home")));
    }

    #[test]
    fn like_prefix_escapes() {
        assert_eq!(p("/z/home/run_1").like_prefix(), "/z/home/run\\_1/%");
        assert_eq!(p("/z/50%/a\\b").like_prefix(), "/z/50\\%/a\\\\b/%");
        assert_eq!(LogicalPath::root().like_prefix(), "/%");
    }

    #[test]
    fn like_escape_metacharacters() {
        assert_eq!(like_escape("/z/home/run_1"), "/z/home/run\\_1");
        assert_eq!(like_escape("50%/a\\b"), "50\\%/a\\\\b");
        assert_eq!(like_escape("/z/ü"), "/z/ü");
    }
}
