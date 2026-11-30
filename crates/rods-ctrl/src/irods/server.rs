//! The listener and the per-connection loop: startup and negotiation, then one API
//! request after another, each dispatched to its handler and audited.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};
use chrono::Utc;
use rods_core::{
    AuditAccess, AuditActor, AuditEvent, AuditOutcome, AuditPolicyTrace, AuditTarget,
    AUDIT_SCHEMA_VERSION,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::irods_wire::{read_msg, write_msg, IrodsStream, XmlDoc};
use crate::AppState;

use super::audit::{classify_irods_api, extract_irods_target_hint};
use super::*;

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
    let ListenerOpts {
        max_conns,
        idle_timeout,
    } = opts;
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

    let startup = XmlDoc::parse(&msg.main_msg);
    let field = |tag: &str| {
        startup
            .tag(tag)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    conn.native_prot = startup.tag("irodsProt").is_some_and(|s| s.trim() == "0");
    conn.proxy_user = field("proxyUser").unwrap_or_default();
    conn.proxy_zone = field("proxyRcatZone").unwrap_or_else(|| state.zone_name.clone());
    conn.client_user = field("clientUser").unwrap_or_else(|| conn.proxy_user.clone());
    conn.client_zone = field("clientRcatZone").unwrap_or_else(|| conn.proxy_zone.clone());
    let option = field("option").unwrap_or_default();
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
            debug!(
                api_num = req.int_info,
                len = req.main_bytes.len(),
                "NATIVE_PROT API req"
            );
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
                    write_api_err(&mut stream, &conn, SYS_INTERNAL_ERR, "TLS not configured")
                        .await?;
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
                    auth::handle_pam_auth(
                        &mut stream,
                        &state,
                        &mut conn,
                        req.int_info,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                AUTHENTICATION_APN => {
                    auth::handle_auth_plugin_json(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                AUTH_REQUEST_AN => {
                    let challenge = crate::pam_temp::new_challenge();
                    conn.challenge = Some(challenge);
                    packed::write_reply(&mut stream, &conn, 0, &packed::AuthRequestOut(&challenge))
                        .await?;
                }
                AUTH_RESPONSE_AN => {
                    auth::handle_auth_response(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                GET_MISC_SVR_INFO_AN => {
                    let (version, boot) = server_version();
                    let now = *boot;
                    let info = packed::MiscSvrInfo {
                        boot_time: now,
                        rel_version: version,
                        zone: &state.zone_name,
                    };
                    packed::write_reply(&mut stream, &conn, 0, &info).await?;
                }
                GEN_QUERY_AN => {
                    genquery::handle_gen_query(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                EXEC_MY_RULE_AN => {
                    rule::handle_exec_rule(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                OBJ_STAT_AN => {
                    data_obj::handle_obj_stat(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                COLL_CREATE_AN => {
                    coll::handle_coll_create(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                RM_COLL_AN => {
                    coll::handle_rm_coll(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                REPLICA_OPEN_APN => {
                    fd_info::handle_replica_open(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                TOUCH_APN => {
                    misc::handle_touch(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJECT_MODIFY_INFO_APN => {
                    misc::handle_data_object_modify_info(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                PROC_STAT_AN => {
                    misc::handle_proc_stat(&mut stream, &conn).await?;
                }
                ZONE_REPORT_AN => {
                    misc::handle_zone_report(&mut stream, &state, &conn).await?;
                }
                GENQUERY2_AN => {
                    misc::handle_genquery2(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                GET_FILE_DESCRIPTOR_INFO_APN => {
                    fd_info::handle_get_file_descriptor_info(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                REPLICA_CLOSE_APN => {
                    fd_info::handle_replica_close(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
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
                    transfer::handle_data_obj_put(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                        &req.bs,
                    )
                    .await?;
                }
                DATA_OBJ_GET_AN => {
                    transfer::handle_data_obj_get(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                SPECIFIC_QUERY_AN => {
                    specific_query::handle_specific_query(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                TICKET_ADMIN_AN => {
                    ticket::handle_ticket_admin(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_REPL_AN => {
                    replica::handle_data_obj_repl(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_TRIM_AN => {
                    replica::handle_data_obj_trim(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_PHYMV_AN => {
                    replica::handle_data_obj_phymv(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                OPR_COMPLETE_AN => {
                    transfer::handle_opr_complete(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_READ_AN => {
                    data_obj::handle_data_obj_read(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_WRITE_AN => {
                    data_obj::handle_data_obj_write(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                        std::mem::take(&mut req.bs),
                    )
                    .await?;
                }
                DATA_OBJ_LSEEK_AN => {
                    data_obj::handle_data_obj_lseek(
                        &mut stream,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_CLOSE_AN => {
                    data_obj::handle_data_obj_close(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_UNLINK_AN => {
                    data_obj::handle_data_obj_unlink(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_RENAME_AN => {
                    data_obj::handle_data_obj_rename(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_TRUNCATE_AN => {
                    data_obj::handle_data_obj_truncate(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_CHKSUM_AN => {
                    data_obj::handle_data_obj_chksum(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                DATA_OBJ_COPY_AN | DATA_OBJ_COPY_OLD_AN => {
                    data_obj::handle_data_obj_copy(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                OPEN_COLLECTION_AN => {
                    coll::handle_open_collection(
                        &mut stream,
                        &state,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                READ_COLLECTION_AN => {
                    coll::handle_read_collection(
                        &mut stream,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                CLOSE_COLLECTION_AN => {
                    coll::handle_close_collection(
                        &mut stream,
                        &mut conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                MOD_AVU_METADATA_AN => {
                    avu::handle_mod_avu(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes)
                        .await?;
                }
                MOD_ACCESS_CONTROL_AN => {
                    access::handle_mod_acl(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                GENERAL_ADMIN_AN => {
                    admin::handle_general_admin(
                        &mut stream,
                        &state,
                        &conn,
                        &req.main_msg,
                        &req.main_bytes,
                    )
                    .await?;
                }
                other => {
                    warn!(
                        api_num = other,
                        native = conn.native_prot,
                        "unsupported iRODS API number"
                    );
                    return Err(IrodsError::new(
                        SYS_INTERNAL_ERR,
                        format!("unsupported API {other}"),
                    )
                    .into());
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
        let ver = CONFIGURED_VERSION
            .get()
            .map(String::as_str)
            .unwrap_or("4.3.3");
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
