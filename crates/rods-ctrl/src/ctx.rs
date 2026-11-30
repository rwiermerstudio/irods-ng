//! `OpCtx`: who an operation runs as, through which front end, and under which
//! `Profile` of behaviour switches.
//!
//! Every adapter (HTTP, iRODS wire, internal rule-engine RPC) builds one `OpCtx` per
//! request and passes it to the service layer. The `Profile` makes today's per-front-end
//! differences explicit so that extracting shared code does not change behaviour; the
//! convergence PRs then flip one switch at a time (design section 5).

// The service layer is introduced in steps: the first consumers of `OpCtx` and
// `Profile` arrive with the `ops/` PRs that follow this one.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

use rods_core::{ReplicaStatus, SessionClaims};

use crate::error::OpError;
use crate::pep::{PepContext, PepDecision, PepId};
use crate::AppState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frontend {
    Http,
    IrodsWire { native: bool },
    Internal { privileged: bool },
}

/// How an existing object's data is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overwrite {
    /// Write a new replica; the old ones are `write_locked` meanwhile and `stale` after.
    NewReplica,
    /// Truncate and rewrite the existing replica.
    InPlace,
}

/// Layout of the vault-relative physical path of a new replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PhysPath {
    /// `<zone>/home/alice/x` (the logical path without its leading slash).
    WithZone,
    /// `home/alice/x` (the `/<zone>/` prefix stripped).
    WithoutZone,
}

/// ACL inheritance for new data objects (collections are `ByFlag` everywhere).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InheritAcl {
    /// Copy the collection's ACLs only if it has `coll_inheritance = '1'` (as iRODS).
    ByFlag,
    /// Always copy the collection's ACLs.
    Always,
}

/// Where `irm` without `-f` puts a data object in the caller's trash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrashLayout {
    /// Keep the path below the home collection, as iRODS does
    /// (`/z/home/u/a/b` -> `/z/trash/home/u/a/b`).
    Mirror,
    /// Directly in `/z/trash/home/<user>`, which `rods-cli irmtrash` lists.
    Flat,
}

/// The resource name a finished write reports to its post-PEPs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PepRescName {
    /// The resource the client asked for (`destRescName`/`rescName`), else `irodsResc`.
    Requested,
    /// The resource the replica is on.
    Actual,
}

/// Which resource a new replica goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafPick {
    /// Resolve the requested resource through the composable hierarchy (`resc`).
    Hierarchy,
    /// The requested resource if it has a mover, else the first `up` one by name.
    FirstUp,
}

/// How a replica checksum is written to the catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChecksumForm {
    /// Lowercase hex sha256.
    Hex,
    /// iRODS `sha2:<base64>`.
    Irods,
}

/// Which replica a reader (and the source of a copy) gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadPick {
    /// The first replica, a good one if there is one, whatever its resource's status.
    FirstPreferGood,
    /// The first good replica on an `up` resource (a random one under a `random`
    /// resource), and the access time is recorded.
    GoodOnUp,
}

/// The post-PEP a finished copy fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopyPostPep {
    /// `acPostProcForCopy` (destination path and size only).
    AcPostProcForCopy,
    /// `pep_resource_modified_post`, as for any write.
    ResourceModified,
}

/// Behaviour switches that differ between the front ends today (design section 5).
/// Each "today" value was checked against the code when this was written; the
/// convergence PRs change one field at a time, and the struct goes once all three agree.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    pub name: &'static str,
    /// Check ACLs at all.
    pub acl: bool,
    /// Logical quota check before a write and counter update after it.
    pub quota: bool,
    /// Refuse writes to objects with an `intermediate` or `write_locked` replica.
    pub locks: bool,
    /// Fire pre-PEPs.
    pub pre_peps: bool,
    /// Fire post-PEPs.
    pub post_peps: bool,
    /// Replicate to the siblings under a `replication` resource after a write.
    pub fanout: bool,
    /// Insert an `outbox_events` row on put.
    pub outbox: bool,
    pub overwrite: Overwrite,
    /// Status of a new replica while its data is in flight (write/open).
    pub new_replica: ReplicaStatus,
    /// Status of a new replica while a copy into it is in flight.
    pub copy_replica: ReplicaStatus,
    pub physical_path: PhysPath,
    pub inherit_acl: InheritAcl,
    /// Rename refuses an existing destination before touching the catalog.
    pub rename_checks_dst: bool,
    /// Creating an existing collection without `parents` is `AlreadyExists` (iRODS:
    /// `CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME`); otherwise it succeeds.
    pub mkdir_existing_is_error: bool,
    pub trash_layout: TrashLayout,
    /// Moving a data object onto an existing collection moves it into that collection
    /// (what `imv obj coll` does on the client side); otherwise the collection's path is
    /// the destination name.
    pub rename_into_existing_coll: bool,
    /// A finished write fires `acPostProcForPut` before `pep_resource_modified_post`.
    pub put_post_pep: bool,
    pub pep_resc_name: PepRescName,
    pub leaf: LeafPick,
    pub checksum_form: ChecksumForm,
    pub read_pick: ReadPick,
    /// A copy needs `CreateObject` on the destination collection even when the destination
    /// object exists.
    pub copy_checks_dst_coll: bool,
    pub copy_post_pep: CopyPostPep,
    /// A stat needs `ReadMetadata` on its target (msiObjStat runs without the check).
    pub stat_checks_acl: bool,
    /// How an ACL change finds its principal.
    pub principal_zone: PrincipalZone,
    /// A recursive `inherit`/`noinherit` needs `own` on every collection below too.
    pub inherit_checks_subtree: bool,
    /// `metadata::apply` fires `acPostProcForModifyAVUMetadata` (only `imeta` does today).
    pub avu_post_pep: bool,
}

impl Profile {
    /// HTTP API (`rods-cli`, Yoda portal via HTTP).
    pub(crate) const HTTP: Profile = Profile {
        name: "http",
        acl: true,
        quota: true,
        locks: true,
        pre_peps: true,
        post_peps: true,
        fanout: true,
        outbox: true,
        overwrite: Overwrite::NewReplica,
        new_replica: ReplicaStatus::Intermediate,
        copy_replica: ReplicaStatus::Intermediate,
        physical_path: PhysPath::WithoutZone,
        inherit_acl: InheritAcl::ByFlag,
        rename_checks_dst: true,
        mkdir_existing_is_error: true,
        trash_layout: TrashLayout::Flat,
        rename_into_existing_coll: true,
        put_post_pep: false,
        pep_resc_name: PepRescName::Actual,
        leaf: LeafPick::Hierarchy,
        checksum_form: ChecksumForm::Hex,
        read_pick: ReadPick::GoodOnUp,
        copy_checks_dst_coll: false,
        copy_post_pep: CopyPostPep::ResourceModified,
        stat_checks_acl: true,
        principal_zone: PrincipalZone::Given,
        inherit_checks_subtree: false,
        avu_post_pep: false,
    };

    /// iRODS wire protocol (iCommands, python-irodsclient, Yoda).
    pub(crate) const IRODS_WIRE: Profile = Profile {
        name: "irods_wire",
        acl: true,
        quota: true,
        locks: true,
        pre_peps: true,
        post_peps: true,
        fanout: true,
        outbox: true,
        overwrite: Overwrite::InPlace,
        new_replica: ReplicaStatus::Intermediate,
        copy_replica: ReplicaStatus::Intermediate,
        physical_path: PhysPath::WithoutZone,
        inherit_acl: InheritAcl::ByFlag,
        rename_checks_dst: true,
        mkdir_existing_is_error: false,
        trash_layout: TrashLayout::Mirror,
        rename_into_existing_coll: false,
        put_post_pep: true,
        pep_resc_name: PepRescName::Requested,
        leaf: LeafPick::FirstUp,
        checksum_form: ChecksumForm::Irods,
        read_pick: ReadPick::FirstPreferGood,
        copy_checks_dst_coll: true,
        copy_post_pep: CopyPostPep::AcPostProcForCopy,
        stat_checks_acl: true,
        principal_zone: PrincipalZone::Given,
        inherit_checks_subtree: false,
        avu_post_pep: true,
    };

    /// Internal rule-engine RPC (microservices called from Python rules).
    pub(crate) const INTERNAL: Profile = Profile {
        name: "internal",
        acl: true,
        quota: true,
        locks: true,
        pre_peps: true,
        post_peps: true,
        fanout: true,
        outbox: true,
        overwrite: Overwrite::InPlace,
        new_replica: ReplicaStatus::Intermediate,
        copy_replica: ReplicaStatus::Intermediate,
        physical_path: PhysPath::WithoutZone,
        inherit_acl: InheritAcl::ByFlag,
        rename_checks_dst: true,
        mkdir_existing_is_error: false,
        trash_layout: TrashLayout::Mirror,
        rename_into_existing_coll: false,
        put_post_pep: false,
        pep_resc_name: PepRescName::Actual,
        leaf: LeafPick::FirstUp,
        checksum_form: ChecksumForm::Irods,
        read_pick: ReadPick::FirstPreferGood,
        copy_checks_dst_coll: false,
        copy_post_pep: CopyPostPep::ResourceModified,
        stat_checks_acl: false,
        principal_zone: PrincipalZone::Any,
        inherit_checks_subtree: true,
        avu_post_pep: false,
    };
}

/// How `acl::set` resolves its principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrincipalZone {
    /// `name#zone`, or `name` in the caller's zone.
    Given,
    /// The first principal called `name`, whatever the zone (and any `#zone` ignored).
    Any,
}

/// What a `PepContext` needs beyond the session claims.
#[derive(Clone, Debug, Default)]
pub(crate) struct PepScope {
    pub client_user: String,
    pub client_zone: String,
    pub proxy_user: String,
    pub proxy_zone: String,
    /// 0 for requests from clients, 1 for requests made by rules.
    pub depth: u8,
    /// Wire `KeyValPair` of the request; empty for the other front ends.
    pub cond_input: HashMap<String, String>,
}

impl PepScope {
    /// The scope of a client acting as itself.
    pub(crate) fn for_claims(claims: &SessionClaims, depth: u8) -> Self {
        PepScope {
            client_user: claims.username.clone(),
            client_zone: claims.zone_name.clone(),
            proxy_user: claims.username.clone(),
            proxy_zone: claims.zone_name.clone(),
            depth,
            cond_input: HashMap::new(),
        }
    }
}

pub(crate) struct OpCtx<'a> {
    pub state: &'a AppState,
    /// Who the operation runs as.
    pub claims: &'a SessionClaims,
    pub frontend: Frontend,
    pub profile: &'static Profile,
    pub pep: PepScope,
    /// Session ticket (`iget -t`); wire only today.
    pub ticket: Option<&'a str>,
    /// Session token for PEP contexts, signed at most once per `OpCtx`.
    session_token: OnceLock<String>,
}

impl<'a> OpCtx<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        claims: &'a SessionClaims,
        frontend: Frontend,
        profile: &'static Profile,
        pep: PepScope,
        ticket: Option<&'a str>,
    ) -> Self {
        OpCtx { state, claims, frontend, profile, pep, ticket, session_token: OnceLock::new() }
    }

    pub(crate) fn from_http(state: &'a AppState, claims: &'a SessionClaims) -> Self {
        Self::new(state, claims, Frontend::Http, &Profile::HTTP, PepScope::for_claims(claims, 0), None)
    }

    /// For the internal RPC: rules call back in at the PEP depth the rule engine reports
    /// (at least 1), so a policy that calls back into its own PEP stops at `max_depth`.
    /// `privileged` is true when the rule asked to run as admin.
    pub(crate) fn from_internal(state: &'a AppState, claims: &'a SessionClaims, privileged: bool, depth: u8) -> Self {
        Self::new(
            state,
            claims,
            Frontend::Internal { privileged },
            &Profile::INTERNAL,
            PepScope::for_claims(claims, depth.max(1)),
            None,
        )
    }

    /// For the iRODS wire protocol; built by `ConnState::op_ctx`.
    pub(crate) fn from_wire(
        state: &'a AppState,
        claims: &'a SessionClaims,
        native: bool,
        pep: PepScope,
        ticket: Option<&'a str>,
    ) -> Self {
        Self::new(state, claims, Frontend::IrodsWire { native }, &Profile::IRODS_WIRE, pep, ticket)
    }

    fn session_token(&self) -> String {
        self.session_token
            .get_or_init(|| rods_core::sign_payload(self.claims, &self.state.ctrl_sk).unwrap_or_default())
            .clone()
    }

    /// A `PepContext` with the caller's identity filled in. Replaces
    /// `ConnState::base_pep_ctx` and the hand-built contexts in `internal_api`.
    pub(crate) fn pep_ctx(&self) -> PepContext {
        let zone = &self.state.zone_name;
        let or = |s: &str, d: &str| if s.is_empty() { d.to_string() } else { s.to_string() };
        PepContext {
            client_user: self.pep.client_user.clone(),
            client_zone: or(&self.pep.client_zone, zone),
            proxy_user: or(&self.pep.proxy_user, &self.pep.client_user),
            proxy_zone: or(&self.pep.proxy_zone, zone),
            is_admin: self.claims.is_admin,
            session_token: self.session_token(),
            cond_input: self.pep.cond_input.clone(),
            ..Default::default()
        }
    }

    /// Run a pre-PEP. A no-op when the profile has pre-PEPs off, so ops call it
    /// unconditionally. A deny becomes `OpError::Policy` with the PEP's own code.
    pub(crate) async fn pre(&self, id: PepId, fill: impl FnOnce(&mut PepContext)) -> Result<(), OpError> {
        if !self.profile.pre_peps {
            return Ok(());
        }
        let decision = self
            .state
            .pep
            .check_pre(id, self.pep.depth, || {
                let mut c = self.pep_ctx();
                fill(&mut c);
                c
            })
            .await;
        match decision {
            PepDecision::Allow => Ok(()),
            PepDecision::Deny { code, reason } => Err(OpError::Policy { code, reason }),
        }
    }

    /// Fire a post-PEP. A no-op when the profile has post-PEPs off.
    pub(crate) async fn post(&self, id: PepId, fill: impl FnOnce(&mut PepContext)) {
        if !self.profile.post_peps {
            return;
        }
        self.state
            .pep
            .fire_post(id, self.pep.depth, || {
                let mut c = self.pep_ctx();
                fill(&mut c);
                c
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_record_todays_differences() {
        // A convergence PR changes one of these lines and nothing else.
        let (h, w, i) = (&Profile::HTTP, &Profile::IRODS_WIRE, &Profile::INTERNAL);
        assert!(h.acl && w.acl && i.acl);
        assert!(h.quota && w.quota && i.quota);
        assert!(h.locks && w.locks && i.locks);
        assert!(h.pre_peps && w.pre_peps && i.pre_peps);
        assert!(h.post_peps && w.post_peps && i.post_peps);
        assert!(h.fanout && w.fanout && i.fanout);
        assert!(h.outbox && w.outbox && i.outbox);
        assert_eq!((h.overwrite, w.overwrite, i.overwrite), (Overwrite::NewReplica, Overwrite::InPlace, Overwrite::InPlace));
        assert!([h, w, i].iter().all(|p| p.new_replica == ReplicaStatus::Intermediate));
        assert_eq!(w.copy_replica, ReplicaStatus::Intermediate);
        assert_eq!((h.physical_path, w.physical_path, i.physical_path), (PhysPath::WithoutZone, PhysPath::WithoutZone, PhysPath::WithoutZone));
        assert_eq!(w.inherit_acl, InheritAcl::ByFlag);
        assert!(h.rename_checks_dst && w.rename_checks_dst && i.rename_checks_dst);
        assert!(!h.put_post_pep && w.put_post_pep && !i.put_post_pep);
        assert_eq!(
            (h.pep_resc_name, w.pep_resc_name, i.pep_resc_name),
            (PepRescName::Actual, PepRescName::Requested, PepRescName::Actual)
        );
        assert_eq!((h.leaf, w.leaf, i.leaf), (LeafPick::Hierarchy, LeafPick::FirstUp, LeafPick::FirstUp));
        assert_eq!(
            (h.checksum_form, w.checksum_form, i.checksum_form),
            (ChecksumForm::Hex, ChecksumForm::Irods, ChecksumForm::Irods)
        );
        assert_eq!(
            (h.read_pick, w.read_pick, i.read_pick),
            (ReadPick::GoodOnUp, ReadPick::FirstPreferGood, ReadPick::FirstPreferGood)
        );
        assert!(!h.copy_checks_dst_coll && w.copy_checks_dst_coll && !i.copy_checks_dst_coll);
        assert_eq!(w.copy_post_pep, CopyPostPep::AcPostProcForCopy);
        assert_eq!(i.copy_post_pep, CopyPostPep::ResourceModified);
        assert!(h.stat_checks_acl && w.stat_checks_acl && !i.stat_checks_acl);
        assert_eq!((h.principal_zone, w.principal_zone, i.principal_zone), (PrincipalZone::Given, PrincipalZone::Given, PrincipalZone::Any));
        assert!(!h.inherit_checks_subtree && !w.inherit_checks_subtree && i.inherit_checks_subtree);
        assert!(!h.avu_post_pep && w.avu_post_pep && !i.avu_post_pep);
        assert!(h.mkdir_existing_is_error && !w.mkdir_existing_is_error && !i.mkdir_existing_is_error);
        assert_eq!((h.trash_layout, w.trash_layout), (TrashLayout::Flat, TrashLayout::Mirror));
        assert!(h.rename_into_existing_coll && !w.rename_into_existing_coll && !i.rename_into_existing_coll);
        assert_ne!(h, w);
        assert_ne!(w, i);
    }
}
