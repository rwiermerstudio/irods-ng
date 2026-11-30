//! The state of one wire connection: session, open files, collections and query cursors.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WireFormat {
    Xml,
    Native,
}

pub(super) struct OpenFile {
    pub object_id: Uuid,
    pub replica_id: Uuid,
    pub logical_path: String,
    pub resc_name: String,
    pub physical_path: String,
    pub mover_url: String,
    pub offset: u64,
    pub size: u64,
    pub writable: bool,
    pub dirty: bool,
    /// Set by GET_FILE_DESCRIPTOR_INFO: other connections open the same replica with it
    /// (python-irodsclient multi-threaded transfers).
    pub replica_token: Option<String>,
    /// Opened with a replica token from another descriptor: closing it never finalizes.
    pub secondary: bool,
    /// `iput -K`: the client's checksum, compared with the replica's on close.
    pub verify_chksum: Option<String>,
    /// Writes queued for the mover (see `fd_io`).
    pub write_behind: Option<fd_io::WriteBehind>,
    /// First failed queued write; every later call on the descriptor fails with it.
    pub write_error: Option<String>,
    /// Background fetch of the range a sequential reader asks for next.
    pub read_ahead: Option<fd_io::ReadAhead>,
    /// The write this descriptor makes (`ops::write::begin`); `None` for reads and for the
    /// extra streams of a multi-threaded transfer, which never finalize.
    pub write: Option<crate::ops::write::WriteHandle>,
}

impl OpenFile {
    /// The replica as the mover client sees it.
    pub(super) fn loc(&self) -> crate::mover::ReplicaLoc {
        crate::mover::ReplicaLoc {
            replica_id: self.replica_id,
            physical_path: self.physical_path.clone(),
            mover_url: self.mover_url.clone(),
        }
    }
}

impl Drop for OpenFile {
    /// A connection that goes away with the descriptor still open must not leave its replica
    /// token usable.
    fn drop(&mut self) {
        if let Some(t) = self.replica_token.take() {
            replica_tokens::release(&t);
        }
    }
}

pub(super) struct QueryCursor {
    pub req: GenQuery1Req,
    pub next_offset: i32,
}

pub(super) struct OpenCollection {
    pub entries: std::collections::VecDeque<packed::CollEnt>,
}

pub(super) struct ConnState {
    pub native_prot: bool,
    pub proxy_user: String,
    pub proxy_zone: String,
    pub client_user: String,
    pub client_zone: String,
    pub client_app: String,
    pub peer_ip: Option<String>,
    pub claims: Option<SessionClaims>,
    pub challenge: Option<[u8; 64]>,
    /// Passwords this connection authenticated with (the PAM password and/or the native
    /// temporary password). Clients obfuscate new passwords with one of them
    /// (`iadmin moduser .. password`); kept only for the life of the connection.
    pub auth_passwords: Vec<String>,
    /// Hex of the first 16 bytes of the native auth challenge.
    pub client_signature: String,
    pub pam_authenticated: bool,
    pub next_fd: i32,
    pub open_files: HashMap<i32, OpenFile>,
    pub next_cursor: i32,
    pub cursors: HashMap<i32, QueryCursor>,
    pub next_coll_handle: i32,
    pub open_colls: HashMap<i32, OpenCollection>,
    /// Ticket presented with `TICKET_ADMIN session` (`iget -t`).
    pub ticket: Option<String>,
}

impl ConnState {
    #[allow(dead_code)]
    pub(super) fn wire_format(&self) -> WireFormat {
        if self.native_prot {
            WireFormat::Native
        } else {
            WireFormat::Xml
        }
    }

    /// The service-layer context for a request on this connection.
    pub(super) fn op_ctx<'a>(
        &'a self,
        state: &'a AppState,
    ) -> Result<crate::ctx::OpCtx<'a>, IrodsError> {
        let claims = require_auth(self)?;
        Ok(crate::ctx::OpCtx::from_wire(
            state,
            claims,
            self.native_prot,
            self.pep_scope(),
            self.ticket.as_deref(),
        ))
    }

    /// The connection's identity for PEP contexts. For an `OpCtx` that must not borrow the
    /// connection (one built while it is changed), with cloned claims and ticket.
    pub(super) fn pep_scope(&self) -> crate::ctx::PepScope {
        crate::ctx::PepScope {
            client_user: self.client_user.clone(),
            client_zone: self.client_zone.clone(),
            proxy_user: self.proxy_user.clone(),
            proxy_zone: self.proxy_zone.clone(),
            depth: 0,
            cond_input: Default::default(),
        }
    }

    /// Build a base `PepContext` with a freshly signed short-lived session token.
    /// Only called inside `PepDispatcher::check_pre` / `fire_post` closures, so
    /// unregistered PEPs never pay the cost of signing a token or allocating strings.
    pub(super) fn base_pep_ctx(&self, state: &AppState) -> crate::pep::PepContext {
        let is_admin = self.claims.as_ref().map(|c| c.is_admin).unwrap_or(false);
        let session_token = self
            .claims
            .as_ref()
            .and_then(|c| rods_core::sign_payload(c, &state.ctrl_sk).ok())
            .unwrap_or_default();
        crate::pep::PepContext {
            client_user: self.client_user.clone(),
            client_zone: if self.client_zone.is_empty() {
                state.zone_name.clone()
            } else {
                self.client_zone.clone()
            },
            proxy_user: if self.proxy_user.is_empty() {
                self.client_user.clone()
            } else {
                self.proxy_user.clone()
            },
            proxy_zone: if self.proxy_zone.is_empty() {
                state.zone_name.clone()
            } else {
                self.proxy_zone.clone()
            },
            is_admin,
            session_token,
            ..Default::default()
        }
    }
}

impl ConnState {
    pub(super) fn new(zone: &str, peer_ip: Option<String>) -> Self {
        Self {
            native_prot: false,
            proxy_user: String::new(),
            proxy_zone: zone.to_string(),
            client_user: String::new(),
            client_zone: zone.to_string(),
            client_app: "irods-client".to_string(),
            peer_ip,
            claims: None,
            challenge: None,
            auth_passwords: Vec::new(),
            client_signature: String::new(),
            pam_authenticated: false,
            next_fd: 3,
            open_files: HashMap::new(),
            next_cursor: 1,
            cursors: HashMap::new(),
            next_coll_handle: 1,
            open_colls: HashMap::new(),
            ticket: None,
        }
    }
}
