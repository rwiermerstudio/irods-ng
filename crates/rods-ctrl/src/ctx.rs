//! `OpCtx`: who an operation runs as and through which front end.
//!
//! Every adapter (HTTP, iRODS wire, internal rule-engine RPC) builds one `OpCtx` per
//! request and passes it to the service layer. The ops behave the same for all three, as
//! the same operation does in iRODS: the per-front-end `Profile` switches that made the
//! old differences explicit have all converged on the iRODS behaviour (design section 5).

use std::collections::HashMap;
use std::sync::OnceLock;

use rods_core::SessionClaims;

use crate::error::OpError;
use crate::pep::{PepContext, PepDecision, PepId};
use crate::AppState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frontend {
    Http,
    IrodsWire { native: bool },
    Internal { privileged: bool },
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
    /// Which front end called. No op reads it: they behave the same for all three.
    #[allow(dead_code)]
    pub frontend: Frontend,
    pub pep: PepScope,
    /// Session ticket (`iget -t`); wire only today. No op reads it yet: the wire grants
    /// ticket access itself after an op says `Denied` (see docs/core-gaps.md).
    #[allow(dead_code)]
    pub ticket: Option<&'a str>,
    /// Session token for PEP contexts, signed at most once per `OpCtx`.
    session_token: OnceLock<String>,
}

impl<'a> OpCtx<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        claims: &'a SessionClaims,
        frontend: Frontend,
        pep: PepScope,
        ticket: Option<&'a str>,
    ) -> Self {
        OpCtx {
            state,
            claims,
            frontend,
            pep,
            ticket,
            session_token: OnceLock::new(),
        }
    }

    pub(crate) fn from_http(state: &'a AppState, claims: &'a SessionClaims) -> Self {
        Self::new(
            state,
            claims,
            Frontend::Http,
            PepScope::for_claims(claims, 0),
            None,
        )
    }

    /// For the internal RPC: rules call back in at the PEP depth the rule engine reports
    /// (at least 1), so a policy that calls back into its own PEP stops at `max_depth`.
    /// `privileged` is true when the rule asked to run as admin.
    pub(crate) fn from_internal(
        state: &'a AppState,
        claims: &'a SessionClaims,
        privileged: bool,
        depth: u8,
    ) -> Self {
        Self::new(
            state,
            claims,
            Frontend::Internal { privileged },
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
        Self::new(state, claims, Frontend::IrodsWire { native }, pep, ticket)
    }

    fn session_token(&self) -> String {
        self.session_token
            .get_or_init(|| {
                rods_core::sign_payload(self.claims, &self.state.ctrl_sk).unwrap_or_default()
            })
            .clone()
    }

    /// A `PepContext` with the caller's identity filled in. Replaces
    /// `ConnState::base_pep_ctx` and the hand-built contexts in `internal_api`.
    pub(crate) fn pep_ctx(&self) -> PepContext {
        let zone = &self.state.zone_name;
        let or = |s: &str, d: &str| {
            if s.is_empty() {
                d.to_string()
            } else {
                s.to_string()
            }
        };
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

    /// Run a pre-PEP. A deny becomes `OpError::Policy` with the PEP's own code.
    pub(crate) async fn pre(
        &self,
        id: PepId,
        fill: impl FnOnce(&mut PepContext),
    ) -> Result<(), OpError> {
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

    /// Fire a post-PEP.
    pub(crate) async fn post(&self, id: PepId, fill: impl FnOnce(&mut PepContext)) {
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
