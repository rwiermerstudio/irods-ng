//! Native iRODS TCP/TLS wire protocol server (port 1247) for rods-ng.
//! Allows unmodified python-irodsclient (PRC), Yoda Portal, and DavRODS to connect
//! directly to rods-ctrl as a drop-in iRODS catalog provider.

mod auth;
mod coll;
mod data_obj;
mod error;
mod fd_info;
mod fd_io;
mod misc;
mod obf;
mod packed;
mod query;
mod replica;
mod specific_query;
mod ticket;
mod replica_tokens;
mod transfer;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rods_core::{
    AuditAccess, AuditActor, AuditEvent, AuditOutcome, AuditPolicyTrace, AuditTarget,
    SessionClaims, AUDIT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::genquery1::GenQuery1Req;
use crate::irods_native::NativeBuf;
use crate::irods_wire::{
    build_rerror_xml, read_msg, write_msg, write_msg_bytes, xml_escape, xml_tag, IrodsStream,
};
use crate::AppState;
pub(crate) use error::IrodsError;

// iRODS API numbers and error codes, shared with the internal RPC and the PEP dispatcher.
#[allow(unused_imports)]
pub(super) use rods_core::irods::{api::*, err::*, obj_type::*, open_flags::*};

pub(super) const MAX_OPEN_FILES: usize = 256;
pub(super) const MAX_OPEN_COLLS: usize = 64;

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

pub(super) struct CollEntry {
    pub obj_type: i32, // DATA_OBJ_T or COLL_OBJ_T
    pub coll_name: String,
    pub data_name: String,
    pub data_id: String,
    pub data_size: i64,
    pub create_time: i64,
    pub modify_time: i64,
    pub chksum: String,
    pub resource: String,
    pub phy_path: String,
    pub owner_name: String,
}

pub(super) struct OpenCollection {
    pub entries: std::collections::VecDeque<CollEntry>,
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
    pub(super) fn op_ctx<'a>(&'a self, state: &'a AppState) -> Result<crate::ctx::OpCtx<'a>, IrodsError> {
        let claims = require_auth(self)?;
        Ok(crate::ctx::OpCtx::from_wire(state, claims, self.native_prot, self.pep_scope(), self.ticket.as_deref()))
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
    fn new(zone: &str, peer_ip: Option<String>) -> Self {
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

#[derive(Serialize)]
struct RuleEngineExecReq {
    rule_text: String,
    client_user: String,
    client_zone: String,
    proxy_user: String,
    proxy_zone: String,
    principal_id: String,
    is_admin: bool,
    session_token: String,
    /// INPUT parameters of the rule (`*name` -> value), from ExecMyRuleInp's MsParamArray.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    params: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct RuleEngineExecResp {
    status: i32,
    stdout: String,
    stderr: String,
}

/// Limits of the native listener (`--irods-max-conns`, `--irods-idle-timeout-secs`).
pub struct ListenerOpts {
    pub max_conns: usize,
    pub idle_timeout: std::time::Duration,
}

pub async fn serve_irods_protocol(
    bind: SocketAddr,
    state: AppState,
    tls_acceptor: Option<TlsAcceptor>,
    opts: ListenerOpts,
) -> Result<()> {
    let ListenerOpts { max_conns, idle_timeout } = opts;
    let sem = Arc::new(tokio::sync::Semaphore::new(max_conns));
    let listener = TcpListener::bind(bind).await?;
    info!(
        bind = %bind,
        tls = tls_acceptor.is_some(),
        max_conns,
        idle_timeout_secs = idle_timeout.as_secs(),
        version = server_version().0,
        "starting native iRODS wire protocol listener"
    );
    let acceptor = Arc::new(tls_acceptor);
    loop {
        let (tcp, peer) = listener.accept().await?;
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(peer = %peer, max_conns, "rejecting iRODS connection: max_conns reached");
                drop(tcp);
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let st = state.clone();
        let acc = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(tcp, peer, st, acc, idle_timeout).await {
                debug!(peer = %peer, error = %e, "iRODS connection closed");
            }
        });
    }
}

pub(crate) async fn handle_connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    state: AppState,
    tls_acceptor: Arc<Option<TlsAcceptor>>,
    idle_timeout: std::time::Duration,
) -> Result<()> {
    let mut stream = IrodsStream::plain(tcp);
    let mut conn = ConnState::new(&state.zone_name, Some(peer.ip().to_string()));

    // 1. Expect RODS_CONNECT StartupPack_PI (with idle timeout)
    let Some(msg) = tokio::time::timeout(idle_timeout, read_msg(&mut stream))
        .await
        .map_err(|_| anyhow!("iRODS handshake timed out"))??
    else {
        return Ok(());
    };
    if msg.msg_type != "RODS_CONNECT" {
        return Err(anyhow!("expected RODS_CONNECT, got {}", msg.msg_type));
    }

    conn.native_prot = xml_tag(&msg.main_msg, "irodsProt")
        .map(|s| s.trim() == "0")
        .unwrap_or(false);
    conn.proxy_user = xml_tag(&msg.main_msg, "proxyUser").unwrap_or_default();
    conn.proxy_zone = xml_tag(&msg.main_msg, "proxyRcatZone")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.zone_name.clone());
    conn.client_user = xml_tag(&msg.main_msg, "clientUser")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conn.proxy_user.clone());
    conn.client_zone = xml_tag(&msg.main_msg, "clientRcatZone")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conn.proxy_zone.clone());
    let option = xml_tag(&msg.main_msg, "option").unwrap_or_default();
    let app_hint = option
        .replace("request_server_negotiation", "")
        .trim()
        .to_string();
    if !app_hint.is_empty() {
        conn.client_app = app_hint;
    }
    debug!(
        user = %conn.client_user,
        native_prot = conn.native_prot,
        client_app = %conn.client_app,
        "iRODS client connected"
    );

    // 2. Client-server negotiation if requested
    let mut use_ssl = false;
    if option.contains("request_server_negotiation") {
        let server_policy = if tls_acceptor.is_some() {
            "CS_NEG_DONT_CARE"
        } else {
            "CS_NEG_REFUSE"
        };
        let neg_xml = format!(
            "<CS_NEG_PI>\n<status>1</status>\n<result>{server_policy}</result>\n</CS_NEG_PI>\n"
        );
        write_msg(&mut stream, "RODS_CS_NEG_T", 0, &neg_xml, "", &[]).await?;

        let Some(client_neg) = read_msg(&mut stream).await? else {
            return Ok(());
        };
        if client_neg.msg_type != "RODS_CS_NEG_T" {
            return Err(anyhow!("expected RODS_CS_NEG_T"));
        }
        if client_neg.main_msg.contains("CS_NEG_USE_SSL") {
            use_ssl = true;
        }
    }

    // 3. Send Version_PI
    let version_xml = format!(
        "<Version_PI>\n<status>0</status>\n<relVersion>{}</relVersion>\n<apiVersion>d</apiVersion>\n<reconnPort>0</reconnPort>\n<reconnAddr></reconnAddr>\n<cookie>0</cookie>\n</Version_PI>\n",
        server_version().0
    );
    write_msg(&mut stream, "RODS_VERSION", 0, &version_xml, "", &[]).await?;

    // 3b. If CS_NEG_USE_SSL negotiated, immediately perform TLS handshake + consume
    // encryption-algorithm header and SHARED_SECRET frame sent by client.
    if use_ssl {
        if let Some(acc) = tls_acceptor.as_ref() {
            stream = stream.upgrade_tls(acc).await?;
            crate::irods_wire::read_tls_preamble(&mut stream).await?;
        }
    }

    // 4. Main request loop (with per-message idle timeout)
    while let Some(mut req) = tokio::time::timeout(idle_timeout, read_msg(&mut stream))
        .await
        .map_err(|_| anyhow!("iRODS connection idle timeout"))??
    {
        if req.msg_type == "RODS_DISCONNECT" {
            use tokio::io::AsyncWriteExt;
            let _ = stream.shutdown().await;
            break;
        }
        if req.msg_type != "RODS_API_REQ" {
            debug!(msg_type = %req.msg_type, "ignoring non-API message");
            continue;
        }

        if conn.native_prot {
            debug!(api_num = req.int_info, len = req.main_bytes.len(), "NATIVE_PROT API req");
        }
        let api_started = Instant::now();
        let api_num = req.int_info;
        let xml_hint = if !conn.native_prot && state.audit.is_enabled() {
            extract_irods_target_hint(api_num, &req.main_msg)
        } else {
            AuditTarget::default()
        };

        // TLS start/stop replace the stream, so they run outside the handler block below.
        match api_num {
            SSL_START_AN => {
                if let Some(acc) = tls_acceptor.as_ref() {
                    write_msg(&mut stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
                    stream = stream.upgrade_tls(acc).await?;
                } else {
                    write_api_err(&mut stream, &conn, SYS_INTERNAL_ERR, "TLS not configured").await?;
                }
                continue;
            }
            SSL_END_AN => {
                write_msg(&mut stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
                stream = stream.downgrade_tls().await?;
                continue;
            }
            _ => {}
        }

        // A handler either writes its reply and returns Ok, or returns an error and writes
        // nothing; the error becomes the reply below (see `error.rs`).
        stream.take_last_reply();
        let handled: Result<()> = async {
        match api_num {
            AUTH_PLUG_REQ_AN | PAM_AUTH_REQUEST_AN => {
                auth::handle_pam_auth(&mut stream, &state, &mut conn, req.int_info, &req.main_msg, &req.main_bytes).await?;
            }
            AUTHENTICATION_APN => {
                auth::handle_auth_plugin_json(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            AUTH_REQUEST_AN => {
                let challenge = crate::pam_temp::new_challenge();
                conn.challenge = Some(challenge);
                if conn.native_prot {
                    write_msg_bytes(&mut stream, "RODS_API_REPLY", 0, &challenge, &[], &[]).await?;
                } else {
                    let b64 = B64.encode(challenge);
                    let xml = format!("<authRequestOut_PI>\n<challenge>{b64}</challenge>\n</authRequestOut_PI>\n");
                    write_msg(&mut stream, "RODS_API_REPLY", 0, &xml, "", &[]).await?;
                }
            }
            AUTH_RESPONSE_AN => {
                auth::handle_auth_response(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            GET_MISC_SVR_INFO_AN => {
                let (version, boot) = server_version();
                let now = *boot;
                if conn.native_prot {
                    let mut b = NativeBuf::new();
                    b.put_i32(1);
                    b.put_u32(now as u32);
                    b.put_cstr(version);
                    b.put_cstr("d");
                    b.put_cstr(&state.zone_name);
                    b.put_i32(0); // BinBytesBuf_PI.buflen
                    b.put_null_ptr(); // BinBytesBuf_PI.buf NULL
                    write_msg_bytes(&mut stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
                } else {
                    let xml = format!(
                        "<MiscSvrInfo_PI>\n<serverType>1</serverType>\n<serverBootTime>{now}</serverBootTime>\n<relVersion>{}</relVersion>\n<apiVersion>d</apiVersion>\n<rodsZone>{}</rodsZone>\n</MiscSvrInfo_PI>\n",
                        version,
                        xml_escape(&state.zone_name)
                    );
                    write_msg(&mut stream, "RODS_API_REPLY", 0, &xml, "", &[]).await?;
                }
            }
            GEN_QUERY_AN => {
                query::handle_gen_query(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            EXEC_MY_RULE_AN => {
                query::handle_exec_rule(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            OBJ_STAT_AN => {
                data_obj::handle_obj_stat(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            COLL_CREATE_AN => {
                coll::handle_coll_create(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            RM_COLL_AN => {
                coll::handle_rm_coll(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            REPLICA_OPEN_APN => {
                fd_info::handle_replica_open(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            TOUCH_APN => {
                misc::handle_touch(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJECT_MODIFY_INFO_APN => {
                misc::handle_data_object_modify_info(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            PROC_STAT_AN => {
                misc::handle_proc_stat(&mut stream, &conn).await?;
            }
            ZONE_REPORT_AN => {
                misc::handle_zone_report(&mut stream, &state, &conn).await?;
            }
            GENQUERY2_AN => {
                misc::handle_genquery2(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            GET_FILE_DESCRIPTOR_INFO_APN => {
                fd_info::handle_get_file_descriptor_info(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            REPLICA_CLOSE_APN => {
                fd_info::handle_replica_close(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CREATE_AN | DATA_OBJ_OPEN_AN => {
                data_obj::handle_data_obj_open(
                    &mut stream,
                    &state,
                    &mut conn,
                    req.int_info == DATA_OBJ_CREATE_AN,
                    &req.main_msg,
                    &req.main_bytes,
                )
                .await?;
            }
            DATA_OBJ_PUT_AN => {
                transfer::handle_data_obj_put(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes, &req.bs).await?;
            }
            DATA_OBJ_GET_AN => {
                transfer::handle_data_obj_get(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            SPECIFIC_QUERY_AN => {
                specific_query::handle_specific_query(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            TICKET_ADMIN_AN => {
                ticket::handle_ticket_admin(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_REPL_AN => {
                replica::handle_data_obj_repl(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_TRIM_AN => {
                replica::handle_data_obj_trim(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_PHYMV_AN => {
                replica::handle_data_obj_phymv(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            OPR_COMPLETE_AN => {
                transfer::handle_opr_complete(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_READ_AN => {
                data_obj::handle_data_obj_read(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_WRITE_AN => {
                data_obj::handle_data_obj_write(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes, std::mem::take(&mut req.bs)).await?;
            }
            DATA_OBJ_LSEEK_AN => {
                data_obj::handle_data_obj_lseek(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CLOSE_AN => {
                data_obj::handle_data_obj_close(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_UNLINK_AN => {
                data_obj::handle_data_obj_unlink(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_RENAME_AN => {
                data_obj::handle_data_obj_rename(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_TRUNCATE_AN => {
                data_obj::handle_data_obj_truncate(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CHKSUM_AN => {
                data_obj::handle_data_obj_chksum(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_COPY_AN | DATA_OBJ_COPY_OLD_AN => {
                data_obj::handle_data_obj_copy(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            OPEN_COLLECTION_AN => {
                coll::handle_open_collection(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            READ_COLLECTION_AN => {
                coll::handle_read_collection(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            CLOSE_COLLECTION_AN => {
                coll::handle_close_collection(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            MOD_AVU_METADATA_AN => {
                query::handle_mod_avu(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            MOD_ACCESS_CONTROL_AN => {
                query::handle_mod_acl(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            GENERAL_ADMIN_AN => {
                query::handle_general_admin(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            other => {
                warn!(api_num = other, native = conn.native_prot, "unsupported iRODS API number");
                return Err(IrodsError::new(SYS_INTERNAL_ERR, format!("unsupported API {other}")).into());
            }
        }
        Ok(())
        }
        .await;

        let (reply_code, reply_error) = match handled {
            Ok(()) => (stream.take_last_reply().unwrap_or(0), None),
            Err(e) => match error::disposition(e) {
                error::Disposition::Close(e) => return Err(e),
                error::Disposition::Reply(ie, None) => {
                    // The handler's own error reply (possibly after intermediate frames of a
                    // multi-frame exchange, as before).
                    debug!(api_num, code = ie.code, msg = %ie.msg, "iRODS API error reply");
                    write_api_err(&mut stream, &conn, ie.code, &ie.msg).await?;
                    (ie.code, Some(ie.msg))
                }
                error::Disposition::Reply(ie, Some(cause)) => {
                    warn!(api_num, user = %conn.client_user, code = ie.code, error = %cause, "iRODS API request failed");
                    if stream.take_last_reply().is_some() {
                        // Failed after part of the exchange was written: the client's view of
                        // the protocol is unknown, so close as before.
                        return Err(anyhow!("API {api_num} failed mid-exchange: {cause}"));
                    }
                    write_api_err(&mut stream, &conn, ie.code, &ie.msg).await?;
                    (ie.code, Some(ie.msg))
                }
            },
        };

        if state.audit.is_enabled() {
            if let Some((category, action, api_name, is_read)) = classify_irods_api(api_num) {
                let dur_ms = api_started.elapsed().as_secs_f64() * 1000.0;
                let (principal_id, is_admin) = conn
                    .claims
                    .as_ref()
                    .map(|c| (Some(c.principal_id), c.is_admin))
                    .unwrap_or((None, false));
                let protocol = if conn.native_prot {
                    "irods_native"
                } else {
                    "irods_xml"
                };
                let auth_scheme = if conn.pam_authenticated {
                    Some("pam".to_string())
                } else if conn.claims.is_some() {
                    Some("native".to_string())
                } else {
                    None
                };
                state.audit.emit(AuditEvent {
                    schema_version: AUDIT_SCHEMA_VERSION.to_string(),
                    event_id: Uuid::new_v4(),
                    request_id: None,
                    timestamp: Utc::now(),
                    duration_ms: dur_ms,
                    outcome: AuditOutcome {
                        status: error::audit_status(reply_code).to_string(),
                        code: reply_code,
                        error: reply_error.filter(|m| !m.is_empty()),
                    },
                    actor: AuditActor {
                        principal_id,
                        username: conn.client_user.clone(),
                        zone: conn.client_zone.clone(),
                        proxy_user: if conn.proxy_user.is_empty()
                            || conn.proxy_user == conn.client_user
                        {
                            None
                        } else {
                            Some(conn.proxy_user.clone())
                        },
                        is_admin,
                        auth_scheme,
                        source_ip: conn.peer_ip.clone(),
                    },
                    access: AuditAccess {
                        category: category.to_string(),
                        action: action.to_string(),
                        protocol: protocol.to_string(),
                        api: format!("{api_name} ({api_num})"),
                        client_app: conn.client_app.clone(),
                        is_read,
                    },
                    target: xml_hint,
                    policy: AuditPolicyTrace::default(),
                });
            }
        }
    }

    Ok(())
}

/// The release version reported to clients (`rods<RODS_IRODS_VERSION>`, default 4.3.3)
/// and the server boot time (first use, i.e. the first connection after start).
/// iCommands 5.x warn about a major version mismatch with 4.x; python-irodsclient picks
/// its protocol features from this version, so change it only after testing your clients.
fn server_version() -> (&'static str, &'static i64) {
    static V: std::sync::OnceLock<(String, i64)> = std::sync::OnceLock::new();
    let v = V.get_or_init(|| {
        let ver = CONFIGURED_VERSION.get().map(String::as_str).unwrap_or("4.3.3");
        (format!("rods{ver}"), Utc::now().timestamp())
    });
    (v.0.as_str(), &v.1)
}

static CONFIGURED_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The version the native port reports (`--irods-version`, without `rods`). Call before the
/// listener starts; later calls are ignored.
pub fn set_server_version(version: &str) {
    let _ = CONFIGURED_VERSION.set(version.to_string());
}

/// Map an iRODS API number to `(category, action, api_name, is_read)`.
/// Returns `None` for low-level transport/chunk/handshake frames that should not flood audit logs.
fn classify_irods_api(api_num: i32) -> Option<(&'static str, &'static str, &'static str, bool)> {
    match api_num {
        AUTH_PLUG_REQ_AN | PAM_AUTH_REQUEST_AN => {
            Some(("auth", "auth.pam", "PAM_AUTH_REQUEST_AN", false))
        }
        AUTHENTICATION_APN => Some(("auth", "auth.pam_interactive", "AUTHENTICATION_APN", false)),
        AUTH_RESPONSE_AN => Some(("auth", "auth.native", "AUTH_RESPONSE_AN", false)),
        DATA_OBJ_CREATE_AN => Some(("data", "data.create", "DATA_OBJ_CREATE_AN", false)),
        DATA_OBJ_OPEN_AN => Some(("data", "data.open", "DATA_OBJ_OPEN_AN", true)),
        DATA_OBJ_PUT_AN => Some(("data", "data.put", "DATA_OBJ_PUT_AN", false)),
        DATA_OBJ_GET_AN => Some(("data", "data.get", "DATA_OBJ_GET_AN", true)),
        DATA_OBJ_CLOSE_AN => Some(("data", "data.close", "DATA_OBJ_CLOSE_AN", false)),
        REPLICA_OPEN_APN => Some(("data", "data.open", "REPLICA_OPEN_APN", true)),
        TOUCH_APN => Some(("data", "data.touch", "TOUCH_APN", false)),
        DATA_OBJECT_MODIFY_INFO_APN => Some(("data", "data.modify_info", "DATA_OBJECT_MODIFY_INFO_APN", false)),
        GENQUERY2_AN => Some(("query", "query.genquery2", "GENQUERY2_AN", true)),
        SPECIFIC_QUERY_AN => Some(("query", "query.specific", "SPECIFIC_QUERY_AN", true)),
        TICKET_ADMIN_AN => Some(("ticket", "ticket.admin", "TICKET_ADMIN_AN", false)),
        DATA_OBJ_REPL_AN => Some(("data", "data.replicate", "DATA_OBJ_REPL_AN", false)),
        DATA_OBJ_TRIM_AN => Some(("data", "data.trim", "DATA_OBJ_TRIM_AN", false)),
        DATA_OBJ_PHYMV_AN => Some(("data", "data.phymv", "DATA_OBJ_PHYMV_AN", false)),
        REPLICA_CLOSE_APN => Some(("data", "data.close", "REPLICA_CLOSE_APN", false)),
        DATA_OBJ_UNLINK_AN => Some(("data", "data.delete", "DATA_OBJ_UNLINK_AN", false)),
        DATA_OBJ_RENAME_AN => Some(("data", "data.move", "DATA_OBJ_RENAME_AN", false)),
        DATA_OBJ_TRUNCATE_AN => Some(("data", "data.truncate", "DATA_OBJ_TRUNCATE_AN", false)),
        DATA_OBJ_CHKSUM_AN => Some(("data", "data.checksum", "DATA_OBJ_CHKSUM_AN", false)),
        DATA_OBJ_COPY_AN | DATA_OBJ_COPY_OLD_AN => {
            Some(("data", "data.copy", "DATA_OBJ_COPY_AN", false))
        }
        OBJ_STAT_AN => Some(("data", "data.stat", "OBJ_STAT_AN", true)),
        COLL_CREATE_AN => Some(("collection", "collection.create", "COLL_CREATE_AN", false)),
        RM_COLL_AN => Some(("collection", "collection.delete", "RM_COLL_AN", false)),
        OPEN_COLLECTION_AN => Some(("collection", "collection.list", "OPEN_COLLECTION_AN", true)),
        MOD_AVU_METADATA_AN => Some(("metadata", "metadata.modify", "MOD_AVU_METADATA_AN", false)),
        MOD_ACCESS_CONTROL_AN => Some(("acl", "acl.modify", "MOD_ACCESS_CONTROL_AN", false)),
        GENERAL_ADMIN_AN => Some(("admin", "admin.general", "GENERAL_ADMIN_AN", false)),
        EXEC_MY_RULE_AN => Some(("policy", "rule.exec", "EXEC_MY_RULE_AN", false)),
        GEN_QUERY_AN => Some(("query", "query.genquery1", "GEN_QUERY_AN", true)),
        _ => None,
    }
}

fn extract_irods_target_hint(api_num: i32, xml: &str) -> AuditTarget {
    let mut target = AuditTarget::default();
    if let Some(p) = xml_tag(xml, "objPath").filter(|s| !s.is_empty()) {
        target.logical_path = Some(p);
    } else if let Some(c) = xml_tag(xml, "collName").filter(|s| !s.is_empty()) {
        target.logical_path = Some(c);
    }
    if api_num == GENERAL_ADMIN_AN {
        if let Some(a0) = xml_tag(xml, "arg0").filter(|s| !s.is_empty()) {
            target.details.insert("op".into(), a0);
        }
        if let Some(a1) = xml_tag(xml, "arg1").filter(|s| !s.is_empty()) {
            target.details.insert("target_kind".into(), a1);
        }
        if let Some(a2) = xml_tag(xml, "arg2").filter(|s| !s.is_empty()) {
            target.details.insert("target_name".into(), a2);
        }
    } else if api_num == MOD_AVU_METADATA_AN {
        if let Some(a0) = xml_tag(xml, "arg0").filter(|s| !s.is_empty()) {
            target.details.insert("op".into(), a0);
        }
        if let Some(a2) = xml_tag(xml, "arg2").filter(|s| !s.is_empty()) {
            target.logical_path = Some(a2);
        }
        if let Some(a3) = xml_tag(xml, "arg3").filter(|s| !s.is_empty()) {
            target.details.insert("attr".into(), a3);
        }
    }
    target
}


async fn write_api_err(
    stream: &mut IrodsStream,
    conn: &ConnState,
    code: i32,
    msg: &str,
) -> Result<()> {
    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", code, &[], &[], &[]).await
    } else if msg.is_empty() {
        write_msg(stream, "RODS_API_REPLY", code, "", "", &[]).await
    } else {
        let err = build_rerror_xml(code, msg);
        write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await
    }
}

/// An API reply with status 0 and no body, in the session's protocol.
async fn write_api_ok(stream: &mut IrodsStream, conn: &ConnState) -> Result<()> {
    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &[], &[], &[]).await
    } else {
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await
    }
}

fn require_auth(conn: &ConnState) -> Result<&SessionClaims, IrodsError> {
    conn.claims
        .as_ref()
        .ok_or_else(|| IrodsError::new(CAT_INVALID_AUTHENTICATION, "not authenticated"))
}

