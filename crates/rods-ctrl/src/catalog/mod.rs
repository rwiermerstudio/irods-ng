//! The catalog layer: the only place with SQL (design section 4).
//!
//! Plain async functions over `&mut PgConnection`, so the caller owns the transaction,
//! returning typed rows. No permission checks and no policy: storage only.
//!
//! This first step holds the read side of collections and data objects; writes and
//! the other tables move here with the `ops/` PRs that follow.

// Part of the read side (typed rows, `require`, `resolve::require`) has its first callers
// in the `ops/` PRs that follow; drop this once they are in.
#![allow(dead_code)]

pub(crate) mod collections;
pub(crate) mod objects;
pub(crate) mod resolve;

pub(crate) use resolve::resolve;

#[cfg(all(test, feature = "db-tests"))]
mod tests;
