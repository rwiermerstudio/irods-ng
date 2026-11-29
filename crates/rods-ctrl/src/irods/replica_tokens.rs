//! Replica access tokens (`GET_FILE_DESCRIPTOR_INFO` → `replica_token`).
//!
//! python-irodsclient's multi-threaded put/get opens the object once, asks for the replica
//! token of that descriptor, and opens the same replica on further connections with
//! `replicaToken=<token>`. Those connections write or read their byte ranges and close with
//! `REPLICA_CLOSE`; the first descriptor finalizes. The registry maps a token to its replica
//! while the owning descriptor is open. It is per rods-ctrl process, so all connections of
//! one transfer have to reach the same instance (as they do with one ctrl, or a load
//! balancer with source-IP affinity).
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use uuid::Uuid;

fn registry() -> &'static Mutex<HashMap<String, Uuid>> {
    static REG: OnceLock<Mutex<HashMap<String, Uuid>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A new token for `replica_id`, valid until [`release`].
pub(super) fn issue(replica_id: Uuid) -> String {
    let token = Uuid::new_v4().to_string();
    registry()
        .lock()
        .expect("replica token registry poisoned")
        .insert(token.clone(), replica_id);
    token
}

/// The replica a live token was issued for.
pub(super) fn lookup(token: &str) -> Option<Uuid> {
    registry()
        .lock()
        .expect("replica token registry poisoned")
        .get(token)
        .copied()
}

pub(super) fn release(token: &str) {
    registry()
        .lock()
        .expect("replica token registry poisoned")
        .remove(token);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_lookup_release() {
        let rid = Uuid::new_v4();
        let t = issue(rid);
        assert_eq!(lookup(&t), Some(rid));
        assert_ne!(issue(rid), t, "each descriptor gets its own token");
        release(&t);
        assert_eq!(lookup(&t), None);
    }
}
