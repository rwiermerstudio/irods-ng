//! Native iRODS TCP/TLS wire protocol server (port 1247) for rods-ng.
//! Allows unmodified python-irodsclient (PRC), Yoda Portal, and DavRODS to connect
//! directly to rods-ctrl as a drop-in iRODS catalog provider.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rods_core::{
    sign_payload, CapabilityTicket, PermissionLevel, SessionClaims, TicketOp,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::acl;
use crate::genquery1::{self, GenQuery1Req};
use crate::irods_native::{
    parse_data_obj_inp_native, parse_opened_data_obj_inp_native, NativeBuf, NativeReader,
};
use crate::irods_wire::{
    build_rerror_xml, read_msg, write_msg, write_msg_bytes, xml_escape, xml_inx_ival_pair,
    xml_inx_val_pair, xml_kvp, xml_tag, IrodsStream,
};
use crate::AppState;

// Standard iRODS API numbers
const DATA_OBJ_CREATE_AN: i32 = 601;
const DATA_OBJ_OPEN_AN: i32 = 602;
const DATA_OBJ_COPY_OLD_AN: i32 = 613;
const DATA_OBJ_UNLINK_AN: i32 = 615;
const EXEC_MY_RULE_AN: i32 = 625;
const DATA_OBJ_RENAME_AN: i32 = 627;
const DATA_OBJ_CHKSUM_AN: i32 = 629;
const OBJ_STAT_AN: i32 = 633;
const DATA_OBJ_TRUNCATE_AN: i32 = 652;
const DATA_OBJ_CLOSE_AN: i32 = 673;
const DATA_OBJ_LSEEK_AN: i32 = 674;
const DATA_OBJ_READ_AN: i32 = 675;
const DATA_OBJ_WRITE_AN: i32 = 676;
const RM_COLL_AN: i32 = 679;
const COLL_CREATE_AN: i32 = 681;
const DATA_OBJ_COPY_AN: i32 = 696;
const GET_MISC_SVR_INFO_AN: i32 = 700;
const GENERAL_ADMIN_AN: i32 = 701;
const GEN_QUERY_AN: i32 = 702;
const AUTH_REQUEST_AN: i32 = 703;
const AUTH_RESPONSE_AN: i32 = 704;
const MOD_AVU_METADATA_AN: i32 = 706;
const MOD_ACCESS_CONTROL_AN: i32 = 707;
const PAM_AUTH_REQUEST_AN: i32 = 725;
const OPEN_COLLECTION_AN: i32 = 780;
const READ_COLLECTION_AN: i32 = 781;
const CLOSE_COLLECTION_AN: i32 = 782;
const SSL_START_AN: i32 = 1100;
const SSL_END_AN: i32 = 1101;
const AUTH_PLUG_REQ_AN: i32 = 1201;
const AUTHENTICATION_APN: i32 = 110000;

// Standard iRODS error codes
const CAT_NO_ROWS_FOUND: i32 = -808000;
const CAT_INVALID_AUTHENTICATION: i32 = -826000;
const CAT_INVALID_USER: i32 = -827000;
const CAT_NO_ACCESS_PERMISSION: i32 = -818000;
const OBJ_PATH_DOES_NOT_EXIST: i32 = -310000;
const SYS_INTERNAL_ERR: i32 = -154000;
const FAIL_ACTION_ENCOUNTERED_ERR: i32 = -1097000;

struct OpenFile {
    object_id: Uuid,
    replica_id: Uuid,
    physical_path: String,
    mover_url: String,
    offset: u64,
    size: u64,
    writable: bool,
    dirty: bool,
    buf: Vec<u8>,
}

struct QueryCursor {
    req: GenQuery1Req,
    next_offset: i32,
}

struct CollEntry {
    obj_type: i32, // 1 = data object, 2 = collection
    coll_name: String,
    data_name: String,
    data_id: String,
    data_size: i64,
    create_time: i64,
    modify_time: i64,
    chksum: String,
    resource: String,
    phy_path: String,
    owner_name: String,
}

struct OpenCollection {
    entries: std::collections::VecDeque<CollEntry>,
}

struct ConnState {
    native_prot: bool,
    proxy_user: String,
    proxy_zone: String,
    client_user: String,
    client_zone: String,
    claims: Option<SessionClaims>,
    challenge: Option<[u8; 64]>,
    pam_authenticated: bool,
    next_fd: i32,
    open_files: HashMap<i32, OpenFile>,
    next_cursor: i32,
    cursors: HashMap<i32, QueryCursor>,
    next_coll_handle: i32,
    open_colls: HashMap<i32, OpenCollection>,
}

impl ConnState {
    fn new(zone: &str) -> Self {
        Self {
            native_prot: false,
            proxy_user: String::new(),
            proxy_zone: zone.to_string(),
            client_user: String::new(),
            client_zone: zone.to_string(),
            claims: None,
            challenge: None,
            pam_authenticated: false,
            next_fd: 3,
            open_files: HashMap::new(),
            next_cursor: 1,
            cursors: HashMap::new(),
            next_coll_handle: 1,
            open_colls: HashMap::new(),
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
}

#[derive(Deserialize)]
struct RuleEngineExecResp {
    status: i32,
    stdout: String,
    stderr: String,
}

pub async fn serve_irods_protocol(
    bind: SocketAddr,
    state: AppState,
    tls_acceptor: Option<TlsAcceptor>,
) -> Result<()> {
    if std::env::var("RODS_ALLOW_NATIVE_DEV").as_deref() == Ok("1") {
        warn!("SECURITY WARNING: RODS_ALLOW_NATIVE_DEV=1 is enabled; native iRODS auth bypasses password verification!");
    }
    if std::env::var("RODS_PAM_DEV_PASSWORD")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        warn!("SECURITY WARNING: RODS_PAM_DEV_PASSWORD is set; all users accept the dev password!");
    }

    let max_conns: usize = std::env::var("RODS_IRODS_MAX_CONNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2048);
    let idle_timeout = std::time::Duration::from_secs(
        std::env::var("RODS_IRODS_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300),
    );
    let sem = Arc::new(tokio::sync::Semaphore::new(max_conns));
    let listener = TcpListener::bind(bind).await?;
    info!(
        bind = %bind,
        tls = tls_acceptor.is_some(),
        max_conns,
        idle_timeout_secs = idle_timeout.as_secs(),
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
            if let Err(e) = handle_connection(tcp, st, acc, idle_timeout).await {
                debug!(peer = %peer, error = %e, "iRODS connection closed");
            }
        });
    }
}

async fn handle_connection(
    tcp: tokio::net::TcpStream,
    state: AppState,
    tls_acceptor: Arc<Option<TlsAcceptor>>,
    idle_timeout: std::time::Duration,
) -> Result<()> {
    let mut stream = IrodsStream::Plain(tcp);
    let mut conn = ConnState::new(&state.zone_name);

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
    debug!(
        user = %conn.client_user,
        native_prot = conn.native_prot,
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
    let version_xml = "<Version_PI>\n<status>0</status>\n<relVersion>rods4.3.3</relVersion>\n<apiVersion>d</apiVersion>\n<reconnPort>0</reconnPort>\n<reconnAddr></reconnAddr>\n<cookie>0</cookie>\n</Version_PI>\n";
    write_msg(&mut stream, "RODS_VERSION", 0, version_xml, "", &[]).await?;

    // 3b. If CS_NEG_USE_SSL negotiated, immediately perform TLS handshake + consume
    // encryption-algorithm header and SHARED_SECRET frame sent by client.
    if use_ssl {
        if let Some(acc) = tls_acceptor.as_ref() {
            stream = stream.upgrade_tls(acc).await?;
            use tokio::io::AsyncReadExt;
            let mut lbuf = [0u8; 4];
            stream.read_exact(&mut lbuf).await?;
            let hlen = u32::from_be_bytes(lbuf) as usize;
            let mut h1 = vec![0u8; hlen];
            stream.read_exact(&mut h1).await?;
            stream.read_exact(&mut lbuf).await?;
            let h2len = u32::from_be_bytes(lbuf) as usize;
            let mut h2 = vec![0u8; h2len];
            stream.read_exact(&mut h2).await?;
            let h2_xml = String::from_utf8_lossy(&h2);
            let key_len: usize = xml_tag(&h2_xml, "msgLen")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if key_len > 0 {
                let mut key_buf = vec![0u8; key_len];
                stream.read_exact(&mut key_buf).await?;
            }
        }
    }

    // 4. Main request loop (with per-message idle timeout)
    while let Some(req) = tokio::time::timeout(idle_timeout, read_msg(&mut stream))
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
        match req.int_info {
            SSL_START_AN => {
                if let Some(acc) = tls_acceptor.as_ref() {
                    write_msg(&mut stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
                    stream = stream.upgrade_tls(acc).await?;
                } else {
                    write_api_err(&mut stream, &conn, SYS_INTERNAL_ERR, "TLS not configured").await?;
                }
            }
            SSL_END_AN => {
                write_msg(&mut stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
                stream = stream.downgrade_tls().await?;
            }
            AUTH_PLUG_REQ_AN | PAM_AUTH_REQUEST_AN => {
                handle_pam_auth(&mut stream, &state, &mut conn, req.int_info, &req.main_msg, &req.main_bytes).await?;
            }
            AUTHENTICATION_APN => {
                handle_auth_plugin_json(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            AUTH_REQUEST_AN => {
                let mut challenge = [0u8; 64];
                rand::rngs::OsRng.fill_bytes(&mut challenge);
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
                handle_auth_response(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            GET_MISC_SVR_INFO_AN => {
                let now = Utc::now().timestamp();
                if conn.native_prot {
                    let mut b = NativeBuf::new();
                    b.put_i32(1);
                    b.put_u32(now as u32);
                    b.put_cstr("rods4.3.3");
                    b.put_cstr("d");
                    b.put_cstr(&state.zone_name);
                    b.put_i32(0); // BinBytesBuf_PI.buflen
                    b.put_null_ptr(); // BinBytesBuf_PI.buf NULL
                    write_msg_bytes(&mut stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
                } else {
                    let xml = format!(
                        "<MiscSvrInfo_PI>\n<serverType>1</serverType>\n<serverBootTime>{now}</serverBootTime>\n<relVersion>rods4.3.3</relVersion>\n<apiVersion>d</apiVersion>\n<rodsZone>{}</rodsZone>\n</MiscSvrInfo_PI>\n",
                        xml_escape(&state.zone_name)
                    );
                    write_msg(&mut stream, "RODS_API_REPLY", 0, &xml, "", &[]).await?;
                }
            }
            GEN_QUERY_AN => {
                handle_gen_query(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            EXEC_MY_RULE_AN => {
                handle_exec_rule(&mut stream, &state, &conn, &req.main_msg).await?;
            }
            OBJ_STAT_AN => {
                handle_obj_stat(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            COLL_CREATE_AN => {
                handle_coll_create(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            RM_COLL_AN => {
                handle_rm_coll(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CREATE_AN | DATA_OBJ_OPEN_AN => {
                handle_data_obj_open(
                    &mut stream,
                    &state,
                    &mut conn,
                    req.int_info == DATA_OBJ_CREATE_AN,
                    &req.main_msg,
                    &req.main_bytes,
                )
                .await?;
            }
            DATA_OBJ_READ_AN => {
                handle_data_obj_read(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_WRITE_AN => {
                handle_data_obj_write(&mut stream, &mut conn, &req.main_msg, &req.main_bytes, &req.bs).await?;
            }
            DATA_OBJ_LSEEK_AN => {
                handle_data_obj_lseek(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CLOSE_AN => {
                handle_data_obj_close(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_UNLINK_AN => {
                handle_data_obj_unlink(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_RENAME_AN => {
                handle_data_obj_rename(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_TRUNCATE_AN => {
                handle_data_obj_truncate(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            DATA_OBJ_CHKSUM_AN => {
                handle_data_obj_chksum(&mut stream, &state, &conn, &req.main_msg).await?;
            }
            DATA_OBJ_COPY_AN | DATA_OBJ_COPY_OLD_AN => {
                handle_data_obj_copy(&mut stream, &state, &conn, &req.main_msg, &req.main_bytes).await?;
            }
            OPEN_COLLECTION_AN => {
                handle_open_collection(&mut stream, &state, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            READ_COLLECTION_AN => {
                handle_read_collection(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            CLOSE_COLLECTION_AN => {
                handle_close_collection(&mut stream, &mut conn, &req.main_msg, &req.main_bytes).await?;
            }
            MOD_AVU_METADATA_AN => {
                handle_mod_avu(&mut stream, &state, &conn, &req.main_msg).await?;
            }
            MOD_ACCESS_CONTROL_AN => {
                handle_mod_acl(&mut stream, &state, &conn, &req.main_msg).await?;
            }
            GENERAL_ADMIN_AN => {
                handle_general_admin(&mut stream, &state, &conn, &req.main_msg).await?;
            }
            other => {
                warn!(api_num = other, native = conn.native_prot, "unsupported iRODS API number");
                write_api_err(&mut stream, &conn, SYS_INTERNAL_ERR, &format!("unsupported API {other}")).await?;
            }
        }
    }

    Ok(())
}

async fn lookup_principal(
    state: &AppState,
    username: &str,
    zone: &str,
) -> Result<Option<(Uuid, String, Option<String>)>> {
    let row = sqlx::query(
        "SELECT p.principal_id, p.kind, p.password_hash \
         FROM principals p JOIN zones z ON z.zone_id = p.zone_id \
         WHERE p.name = $1 AND z.name = $2",
    )
    .bind(username)
    .bind(zone)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|r| (r.get(0), r.get(1), r.get(2))))
}

async fn write_api_err(
    stream: &mut IrodsStream,
    conn: &ConnState,
    code: i32,
    msg: &str,
) -> Result<()> {
    if conn.native_prot {
        write_msg_bytes(stream, "RODS_API_REPLY", code, &[], &[], &[]).await
    } else {
        let err = build_rerror_xml(code, msg);
        write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await
    }
}

/// Constant-time password check against Argon2 hash, optional dev password, or rods admin password.
fn verify_user_password(user: &str, password: &str, pw_hash: Option<&str>) -> bool {
    if let Some(hash) = pw_hash {
        if crate::verify_password(password, hash) {
            return true;
        }
    }
    if let Ok(dev_pw) = std::env::var("RODS_PAM_DEV_PASSWORD") {
        if !dev_pw.is_empty() && rods_core::ct_eq(password.as_bytes(), dev_pw.as_bytes()) {
            return true;
        }
    }
    if user == "rods" {
        if let Ok(admin_pw) = std::env::var("RODS_ADMIN_PASSWORD") {
            if !admin_pw.is_empty() && rods_core::ct_eq(password.as_bytes(), admin_pw.as_bytes()) {
                return true;
            }
        }
    }
    false
}

/// Fail-closed check for native auth: requires prior PAM authentication unless
/// RODS_ALLOW_NATIVE_DEV=1 is explicitly opted into for local development.
fn allow_native_auth(conn: &ConnState) -> bool {
    conn.pam_authenticated || std::env::var("RODS_ALLOW_NATIVE_DEV").as_deref() == Ok("1")
}

async fn handle_pam_auth(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    api_num: i32,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (user, password) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        if api_num == PAM_AUTH_REQUEST_AN {
            let u = r.get_cstr().unwrap_or_else(|| conn.client_user.clone());
            let p = r.get_cstr().unwrap_or_default();
            (u, p)
        } else {
            let _scheme = r.get_cstr().unwrap_or_default();
            let ctx = r.get_cstr().unwrap_or_default();
            let mut u = conn.client_user.clone();
            let mut p = String::new();
            for part in ctx.split(';') {
                if let Some(v) = part.strip_prefix("a_user=") {
                    u = v.to_string();
                } else if let Some(v) = part.strip_prefix("a_pw=") {
                    p = v.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\");
                }
            }
            (u, p)
        }
    } else if api_num == PAM_AUTH_REQUEST_AN {
        (
            xml_tag(xml, "pamUser").unwrap_or_else(|| conn.client_user.clone()),
            xml_tag(xml, "pamPassword").unwrap_or_default(),
        )
    } else {
        let ctx = xml_tag(xml, "context_").unwrap_or_default();
        let mut u = conn.client_user.clone();
        let mut p = String::new();
        for part in ctx.split(';') {
            if let Some(v) = part.strip_prefix("a_user=") {
                u = v.to_string();
            } else if let Some(v) = part.strip_prefix("a_pw=") {
                p = v.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\");
            }
        }
        (u, p)
    };

    let Some((_pid, _kind, pw_hash)) = lookup_principal(state, &user, &conn.client_zone).await? else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    if !verify_user_password(&user, &password, pw_hash.as_deref()) {
        write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "authentication failed").await?;
        return Ok(());
    }

    conn.pam_authenticated = true;
    let mut tok = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut tok);
    let temp_pw = hex::encode(tok);

    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_cstr(&temp_pw);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let reply_xml = if api_num == PAM_AUTH_REQUEST_AN {
            format!("<pamAuthRequestOut_PI>\n<irodsPamPassword>{temp_pw}</irodsPamPassword>\n</pamAuthRequestOut_PI>\n")
        } else {
            format!("<authPlugReqOut_PI>\n<result_>{temp_pw}</result_>\n</authPlugReqOut_PI>\n")
        };
        write_msg(stream, "RODS_API_REPLY", 0, &reply_xml, "", &[]).await?;
    }
    Ok(())
}

async fn handle_auth_plugin_json(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let raw = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let len = r.get_i32().unwrap_or(0).max(0) as usize;
        r.get_bytes(len).unwrap_or(&[]).to_vec()
    } else {
        let b64 = xml_tag(xml, "buf").unwrap_or_default();
        B64.decode(b64.trim()).unwrap_or_default()
    };
    let req_json: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|_| serde_json::json!({}));
    let scheme = req_json
        .get("scheme")
        .and_then(|v| v.as_str())
        .unwrap_or("pam_password");
    let next_op = req_json
        .get("next_operation")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let user = req_json
        .get("user_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&conn.client_user)
        .to_string();
    let zone = req_json
        .get("zone_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&conn.client_zone)
        .to_string();

    let Some((pid, kind, pw_hash)) = lookup_principal(state, &user, &zone).await? else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    let resp_json = if next_op == "auth_agent_auth_response" || req_json.get("digest").is_some() {
        if !allow_native_auth(conn) {
            write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "native auth failed").await?;
            return Ok(());
        }
        conn.client_user = user.clone();
        conn.client_zone = zone.clone();
        conn.claims = Some(SessionClaims {
            principal_id: pid,
            username: user.clone(),
            zone_name: zone.clone(),
            is_admin: kind == "admin",
            exp: Utc::now().timestamp() + 86400,
        });
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "next_operation": "auth_flow_complete",
        })
        .to_string()
    } else if scheme == "native" && next_op == "auth_agent_auth_request" {
        let mut ch = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut ch);
        let challenge_hex = hex::encode(ch);
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "request_result": challenge_hex,
        })
        .to_string()
    } else {
        let password = req_json
            .get("a_pw")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !verify_user_password(&user, &password, pw_hash.as_deref()) {
            write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "authentication failed").await?;
            return Ok(());
        }
        conn.pam_authenticated = true;
        let mut tok = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut tok);
        let temp_pw = hex::encode(tok);
        serde_json::json!({
            "user_name": user,
            "zone_name": zone,
            "request_result": temp_pw,
            "next_operation": "auth_flow_complete",
        })
        .to_string()
    };

    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i32(resp_json.len() as i32);
        b.put_bytes(resp_json.as_bytes());
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let resp_b64 = B64.encode(resp_json.as_bytes());
        let out = format!(
            "<BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{resp_b64}</buf>\n</BinBytesBuf_PI>\n",
            resp_json.len()
        );
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

async fn handle_auth_response(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let raw_user = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let _resp = r.get_cstr();
        r.get_cstr()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| conn.client_user.clone())
    } else {
        xml_tag(xml, "username").unwrap_or_else(|| conn.client_user.clone())
    };
    let (user, zone) = match raw_user.split_once('#') {
        Some((u, z)) => (u.to_string(), z.to_string()),
        None => (raw_user, conn.client_zone.clone()),
    };

    let Some((pid, kind, _pw_hash)) = lookup_principal(state, &user, &zone).await? else {
        write_api_err(stream, conn, CAT_INVALID_USER, "invalid user").await?;
        return Ok(());
    };

    if !allow_native_auth(conn) {
        write_api_err(stream, conn, CAT_INVALID_AUTHENTICATION, "native auth failed").await?;
        return Ok(());
    }

    conn.client_user = user.clone();
    conn.client_zone = zone.clone();
    conn.claims = Some(SessionClaims {
        principal_id: pid,
        username: user,
        zone_name: zone,
        is_admin: kind == "admin",
        exp: Utc::now().timestamp() + 86400,
    });
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

fn require_auth(conn: &ConnState) -> Result<&SessionClaims, (i32, &'static str)> {
    conn.claims
        .as_ref()
        .ok_or((CAT_INVALID_AUTHENTICATION, "not authenticated"))
}

async fn handle_gen_query(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };

    let (max_rows, continue_inx, row_offset, options, parsed_selects, parsed_conds) =
        if conn.native_prot {
            let mut r = NativeReader::new(raw_bytes);
            let mr = r.get_i32().unwrap_or(256);
            let ci = r.get_i32().unwrap_or(0);
            let ro = r.get_i32().unwrap_or(0);
            let op = r.get_i32().unwrap_or(0);
            let _kvp = r.get_kvp();
            let sels = r.get_inx_ival_pair();
            let conds = r.get_inx_val_pair();
            (mr, ci, ro, op, sels, conds)
        } else {
            let mr: i32 = xml_tag(xml, "maxRows")
                .and_then(|s| s.parse().ok())
                .unwrap_or(256);
            let ci: i32 = xml_tag(xml, "continueInx")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let ro: i32 = xml_tag(xml, "rowOffset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let op: i32 = xml_tag(xml, "options")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (mr, ci, ro, op, xml_inx_ival_pair(xml), xml_inx_val_pair(xml))
        };

    if continue_inx > 0 && max_rows == 0 {
        conn.cursors.remove(&continue_inx);
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
        return Ok(());
    }

    let (gq_req, active_cursor) = if continue_inx > 0 {
        if let Some(cur) = conn.cursors.get(&continue_inx) {
            let mut r = cur.req.clone();
            r.max_rows = max_rows;
            r.row_offset = cur.next_offset;
            (r, Some(continue_inx))
        } else {
            write_api_err(stream, conn, CAT_NO_ROWS_FOUND, "no more rows").await?;
            return Ok(());
        }
    } else {
        (
            GenQuery1Req {
                selects: parsed_selects,
                conditions: parsed_conds,
                max_rows,
                row_offset,
                options,
            },
            None,
        )
    };

    match genquery1::execute_genquery1(&state.pool, claims.principal_id, claims.is_admin, &gq_req)
        .await
    {
        Ok(resp) => {
            if resp.rows.is_empty() {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
                return Ok(());
            }

            let out_continue = if resp.has_more {
                let cid = active_cursor.unwrap_or_else(|| {
                    let c = conn.next_cursor;
                    conn.next_cursor += 1;
                    c
                });
                conn.cursors.insert(
                    cid,
                    QueryCursor {
                        req: gq_req.clone(),
                        next_offset: gq_req.row_offset + resp.rows.len() as i32,
                    },
                );
                cid
            } else {
                if let Some(cid) = active_cursor {
                    conn.cursors.remove(&cid);
                }
                0
            };

            if conn.native_prot {
                let mut b = NativeBuf::new();
                b.put_i32(resp.rows.len() as i32);
                b.put_i32(resp.col_ids.len() as i32);
                b.put_i32(out_continue);
                b.put_i32(resp.total_row_count as i32);
                // MAX_SQL_ATTR = 50 in iRODS GenQueryOut_PI (fixed array in NATIVE_PROT)
                for (col_idx, col_id) in resp.col_ids.iter().enumerate() {
                    let max_len = resp
                        .rows
                        .iter()
                        .map(|r| r[col_idx].len())
                        .max()
                        .unwrap_or(0)
                        + 1;
                    b.put_i32(*col_id);
                    b.put_i32(max_len as i32);
                    for r in &resp.rows {
                        b.put_cstr(&r[col_idx]);
                    }
                }
                for _ in resp.col_ids.len()..50 {
                    b.put_i32(0);
                    b.put_i32(0);
                    b.put_null_ptr();
                }
                write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
            } else {
                let mut out = format!(
                    "<GenQueryOut_PI>\n<rowCnt>{}</rowCnt>\n<attriCnt>{}</attriCnt>\n<continueInx>{out_continue}</continueInx>\n<totalRowCount>{}</totalRowCount>\n",
                    resp.rows.len(),
                    resp.col_ids.len(),
                    resp.total_row_count
                );
                for (col_idx, col_id) in resp.col_ids.iter().enumerate() {
                    let max_len = resp
                        .rows
                        .iter()
                        .map(|r| r[col_idx].len())
                        .max()
                        .unwrap_or(0)
                        + 1;
                    out.push_str(&format!(
                        "<SqlResult_PI>\n<attriInx>{col_id}</attriInx>\n<reslen>{max_len}</reslen>\n"
                    ));
                    for r in &resp.rows {
                        out.push_str("<value>");
                        out.push_str(&xml_escape(&r[col_idx]));
                        out.push_str("</value>\n");
                    }
                    out.push_str("</SqlResult_PI>\n");
                }
                out.push_str("</GenQueryOut_PI>\n");
                write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
            }
        }
        Err(e) => {
            warn!(error = %e, "GenQuery1 failed");
            write_api_err(stream, conn, SYS_INTERNAL_ERR, &e.to_string()).await?;
        }
    }
    Ok(())
}

async fn handle_exec_rule(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };

    let rule_text = xml_tag(xml, "myRule").unwrap_or_default();
    let session_token = sign_payload(&claims, &state.ctrl_sk).unwrap_or_default();

    let Some(ref engine_url) = state.rule_engine_url else {
        let err = build_rerror_xml(SYS_INTERNAL_ERR, "rule engine not configured");
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", &err, &[]).await?;
        return Ok(());
    };

    let payload = RuleEngineExecReq {
        rule_text,
        client_user: claims.username.clone(),
        client_zone: claims.zone_name.clone(),
        proxy_user: conn.proxy_user.clone(),
        proxy_zone: conn.proxy_zone.clone(),
        principal_id: claims.principal_id.to_string(),
        is_admin: claims.is_admin,
        session_token,
    };

    let resp = state
        .http
        .post(format!("{}/v1/exec_rule", engine_url.trim_end_matches('/')))
        .json(&payload)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let er: RuleEngineExecResp = r.json().await?;
            let stdout_b64 = if er.stdout.is_empty() {
                "AA==".to_string()
            } else {
                B64.encode(er.stdout.as_bytes())
            };
            let stderr_b64 = if er.stderr.is_empty() {
                "AA==".to_string()
            } else {
                B64.encode(er.stderr.as_bytes())
            };
            let out_xml = format!(
                "<MsParamArray_PI>\n<paramLen>1</paramLen>\n<oprType>0</oprType>\n\
                 <MsParam_PI>\n<label>ruleExecOut</label>\n<type>ExecCmdOut_PI</type>\n\
                 <ExecCmdOut_PI>\n\
                 <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{stdout_b64}</buf>\n</BinBytesBuf_PI>\n\
                 <BinBytesBuf_PI>\n<buflen>{}</buflen>\n<buf>{stderr_b64}</buf>\n</BinBytesBuf_PI>\n\
                 <status>{}</status>\n\
                 </ExecCmdOut_PI>\n</MsParam_PI>\n</MsParamArray_PI>\n",
                er.stdout.len(),
                er.stderr.len(),
                er.status
            );
            let reply_status = if er.status == 0 {
                0
            } else {
                FAIL_ACTION_ENCOUNTERED_ERR
            };
            write_msg(stream, "RODS_API_REPLY", reply_status, &out_xml, "", &[]).await?;
        }
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            let err = build_rerror_xml(FAIL_ACTION_ENCOUNTERED_ERR, &txt);
            write_msg(
                stream,
                "RODS_API_REPLY",
                FAIL_ACTION_ENCOUNTERED_ERR,
                "",
                &err,
                &[],
            )
            .await?;
        }
        Err(e) => {
            let err = build_rerror_xml(SYS_INTERNAL_ERR, &format!("rule engine unreachable: {e}"));
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", &err, &[]).await?;
        }
    }
    Ok(())
}

async fn write_obj_stat_reply(
    stream: &mut IrodsStream,
    conn: &ConnState,
    size: i64,
    obj_type: i32,
    id_str: &str,
    chksum: &str,
    owner: &str,
    zone: &str,
    ctime: i64,
    mtime: i64,
) -> Result<()> {
    let ct = format!("{ctime:011}");
    let mt = format!("{mtime:011}");
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i64(size);
        b.put_i32(obj_type);
        b.put_i32(0); // dataMode
        b.put_cstr(id_str);
        b.put_cstr(chksum);
        b.put_cstr(owner);
        b.put_cstr(zone);
        b.put_cstr(&ct);
        b.put_cstr(&mt);
        b.put_null_ptr(); // specColl NULL
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await
    } else {
        let out = format!(
            "<RodsObjStat_PI>\n<objSize>{size}</objSize>\n<objType>{obj_type}</objType>\n<dataMode>0</dataMode>\n\
             <dataId>{}</dataId>\n<chksum>{}</chksum>\n<ownerName>{}</ownerName>\n<ownerZone>{}</ownerZone>\n\
             <createTime>{ct}</createTime>\n<modifyTime>{mt}</modifyTime>\n</RodsObjStat_PI>\n",
            xml_escape(id_str),
            xml_escape(chksum),
            xml_escape(owner),
            xml_escape(zone)
        );
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await
    }
}

async fn handle_obj_stat(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        parse_data_obj_inp_native(&mut r).obj_path
    } else {
        xml_tag(xml, "objPath").unwrap_or_default()
    };
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    if let Some(row) = sqlx::query(
        "SELECT c.collection_id, COALESCE(c.legacy_id::text, c.collection_id::text), \
                u.name, z.name, \
                EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
         FROM collections c \
         JOIN principals u ON u.principal_id = c.owner_id \
         JOIN zones z ON z.zone_id = u.zone_id \
         WHERE c.path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    {
        let cid: Uuid = row.get(0);
        if !claims.is_admin
            && acl::effective_permission(&state.pool, claims, "collection", cid)
                .await
                .unwrap_or(PermissionLevel::Null)
                < PermissionLevel::ReadMetadata
        {
            write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
            return Ok(());
        }
        let id_str: String = row.get(1);
        let owner: String = row.get(2);
        let zone: String = row.get(3);
        let ctime: i64 = row.get(4);
        let mtime: i64 = row.get(5);
        write_obj_stat_reply(stream, conn, 0, 2, &id_str, "", &owner, &zone, ctime, mtime).await?;
        return Ok(());
    }

    if let Some((coll_path, obj_name)) = path.rsplit_once('/') {
        let coll_path = if coll_path.is_empty() { "/" } else { coll_path };
        if let Some(row) = sqlx::query(
            "SELECT d.object_id, COALESCE(d.legacy_id::text, d.object_id::text), \
                    u.name, z.name, \
                    COALESCE((SELECT r.size_bytes FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1), 0), \
                    COALESCE((SELECT r.checksum FROM replicas r WHERE r.object_id = d.object_id AND r.status = 'good' ORDER BY r.replica_num LIMIT 1), ''), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN collections c ON c.collection_id = d.collection_id \
             JOIN principals u ON u.principal_id = d.owner_id \
             JOIN zones z ON z.zone_id = u.zone_id \
             WHERE c.path = $1 AND d.name = $2",
        )
        .bind(coll_path)
        .bind(obj_name)
        .fetch_optional(&state.pool)
        .await?
        {
            let oid: Uuid = row.get(0);
            if !claims.is_admin
                && acl::effective_permission(&state.pool, claims, "object", oid)
                    .await
                    .unwrap_or(PermissionLevel::Null)
                    < PermissionLevel::ReadMetadata
            {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            }
            let id_str: String = row.get(1);
            let owner: String = row.get(2);
            let zone: String = row.get(3);
            let size: i64 = row.get(4);
            let chksum: String = row.get(5);
            let ctime: i64 = row.get(6);
            let mtime: i64 = row.get(7);
            write_obj_stat_reply(stream, conn, size, 1, &id_str, &chksum, &owner, &zone, ctime, mtime).await?;
            return Ok(());
        }
    }

    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

async fn handle_coll_create(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (raw_path, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let p = r.get_cstr().unwrap_or_default();
        let _flags = r.get_i32();
        let _opr = r.get_i32();
        (p, r.get_kvp())
    } else {
        (xml_tag(xml, "collName").unwrap_or_default(), xml_kvp(xml))
    };
    let path = raw_path.trim_end_matches('/').to_string();
    let recursive = kvp.contains_key("recursiveOpr");

    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = String::new();
    let mut parent_id: Option<Uuid> = None;
    for (idx, part) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(part);
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(&cur)
                .fetch_optional(&state.pool)
                .await?;
        if let Some(cid) = existing {
            parent_id = Some(cid);
        } else {
            if idx < parts.len() - 1 && !recursive {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            }
            if let Some(pid) = parent_id {
                if !claims.is_admin
                    && acl::effective_permission(&state.pool, claims, "collection", pid)
                        .await
                        .unwrap_or(PermissionLevel::Null)
                        < PermissionLevel::CreateObject
                {
                    write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
                    return Ok(());
                }
            }
            let new_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO collections (collection_id, parent_id, path, owner_id, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
            )
            .bind(new_id)
            .bind(parent_id)
            .bind(&cur)
            .bind(claims.principal_id)
            .execute(&state.pool)
            .await?;
            if let Some(pid) = parent_id {
                let inh: Option<String> =
                    sqlx::query_scalar("SELECT coll_inheritance FROM collections WHERE collection_id = $1")
                        .bind(pid)
                        .fetch_optional(&state.pool)
                        .await?;
                if inh.as_deref() == Some("1") {
                    let _ = sqlx::query(
                        "UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1",
                    )
                    .bind(new_id)
                    .execute(&state.pool)
                    .await;
                    let _ = sqlx::query(
                        "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
                         SELECT 'collection', $1, principal_id, permission_level FROM acls \
                         WHERE target_kind = 'collection' AND target_id = $2 \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(new_id)
                    .bind(pid)
                    .execute(&state.pool)
                    .await;
                }
            }
            parent_id = Some(new_id);
        }
    }
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_rm_coll(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let raw_path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        r.get_cstr().unwrap_or_default()
    } else {
        xml_tag(xml, "collName").unwrap_or_default()
    };
    let path = raw_path.trim_end_matches('/');
    let Some(cid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "collection", cid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::DeleteObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    sqlx::query("DELETE FROM collections WHERE collection_id = $1")
        .bind(cid)
        .execute(&state.pool)
        .await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn pick_default_leaf(state: &AppState, resc_hint: Option<&str>) -> Result<(Uuid, String, String)> {
    if let Some(name) = resc_hint.filter(|s| !s.is_empty()) {
        if let Some(row) = sqlx::query(
            "SELECT resource_id, mover_url, vault_path FROM resources WHERE name = $1 AND mover_url <> ''",
        )
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        {
            return Ok((row.get(0), row.get(1), row.get(2)));
        }
    }
    let row = sqlx::query(
        "SELECT resource_id, mover_url, vault_path FROM resources WHERE mover_url <> '' AND status = 'up' ORDER BY name LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

async fn handle_data_obj_open(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    is_create: bool,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (path, open_flags, kvp) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.open_flags, inp.kvp)
    } else {
        let p = xml_tag(xml, "objPath").unwrap_or_default();
        let f: i32 = xml_tag(xml, "openFlags")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (p, f, xml_kvp(xml))
    };
    let resc_hint = kvp.get("destRescName").or_else(|| kvp.get("rescName")).map(|s| s.as_str());
    let writable = is_create || (open_flags & 0x3) != 0 || (open_flags & 0x40) != 0;

    let Some((coll_path, obj_name)) = path.trim_end_matches('/').rsplit_once('/') else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let coll_path = if coll_path.is_empty() { "/" } else { coll_path };

    let Some(coll_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(coll_path)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    let existing = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url, r.size_bytes \
         FROM data_objects d \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE d.collection_id = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(coll_id)
    .bind(obj_name)
    .fetch_optional(&state.pool)
    .await?;

    let (object_id, replica_id, physical_path, mover_url, mut buf) = if let Some(row) = existing {
        let oid: Uuid = row.get(0);
        let rid: Uuid = row.get(1);
        let ppath: String = row.get(2);
        let murl: String = row.get(3);
        let req_perm = if writable {
            PermissionLevel::ModifyObject
        } else {
            PermissionLevel::ReadObject
        };
        if !claims.is_admin
            && acl::effective_permission(&state.pool, &claims, "object", oid)
                .await
                .unwrap_or(PermissionLevel::Null)
                < req_perm
        {
            write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
            return Ok(());
        }
        let trunc = is_create || (open_flags & 0x200) != 0;
        let data = if trunc {
            Vec::new()
        } else {
            // Fetch current bytes from rods-mover
            let ticket = CapabilityTicket {
                replica_id: rid,
                op: TicketOp::Download,
                physical_path: ppath.clone(),
                max_bytes: u64::MAX,
                mover_url: murl.clone(),
                exp: Utc::now().timestamp() + 300,
            };
            let tok = sign_payload(&ticket, &state.ctrl_sk)?;
            let r = state
                .http
                .get(format!("{}/v1/objects/{rid}", murl.trim_end_matches('/')))
                .header("x-rods-ticket", tok)
                .send()
                .await;
            match r {
                Ok(resp) if resp.status().is_success() => resp.bytes().await?.to_vec(),
                _ => Vec::new(),
            }
        };
        (oid, rid, ppath, murl, data)
    } else {
        if !writable {
            write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
            return Ok(());
        }
        if !claims.is_admin
            && acl::effective_permission(&state.pool, &claims, "collection", coll_id)
                .await
                .unwrap_or(PermissionLevel::Null)
                < PermissionLevel::CreateObject
        {
            write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
            return Ok(());
        }
        let (resc_id, murl, _vpath) = pick_default_leaf(state, resc_hint).await?;
        let oid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let rel_path = format!(
            "{}/{}",
            coll_path.trim_start_matches(&format!("/{}/", state.zone_name)).trim_start_matches('/'),
            obj_name
        );
        sqlx::query(
            "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
             VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
        )
        .bind(oid)
        .bind(coll_id)
        .bind(obj_name)
        .bind(claims.principal_id)
        .execute(&state.pool)
        .await?;
        sqlx::query(
            "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
             VALUES ($1, $2, $3, 0, $4, 0, 'good')",
        )
        .bind(rid)
        .bind(oid)
        .bind(resc_id)
        .bind(&rel_path)
        .execute(&state.pool)
        .await?;
        // Copy inherited ACLs from parent collection
        let _ = sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
             SELECT 'object', $1, principal_id, permission_level FROM acls \
             WHERE target_kind = 'collection' AND target_id = $2 \
             ON CONFLICT DO NOTHING",
        )
        .bind(oid)
        .bind(coll_id)
        .execute(&state.pool)
        .await;
        (oid, rid, rel_path, murl, Vec::new())
    };

    let fd = conn.next_fd;
    conn.next_fd += 1;
    let size = buf.len() as u64;
    if is_create {
        buf.clear();
    }
    conn.open_files.insert(
        fd,
        OpenFile {
            object_id,
            replica_id,
            physical_path,
            mover_url,
            offset: 0,
            size,
            writable,
            dirty: is_create,
            buf,
        },
    );
    write_msg(stream, "RODS_API_REPLY", fd, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_read(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (fd, len) = if conn.native_prot {
        let inp = parse_opened_data_obj_inp_native(raw_bytes);
        (inp.l1desc_inx, inp.len.max(0) as usize)
    } else {
        (
            xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1),
            xml_tag(xml, "len").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    let Some(f) = conn.open_files.get_mut(&fd) else {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    };
    let start = (f.offset as usize).min(f.buf.len());
    let end = (start + len).min(f.buf.len());
    let slice = f.buf[start..end].to_vec();
    f.offset = end as u64;
    write_msg(stream, "RODS_API_REPLY", slice.len() as i32, "", "", &slice).await?;
    Ok(())
}

async fn handle_data_obj_write(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
    bs: &[u8],
) -> Result<()> {
    let fd = if conn.native_prot {
        parse_opened_data_obj_inp_native(raw_bytes).l1desc_inx
    } else {
        xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    let Some(f) = conn.open_files.get_mut(&fd) else {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    };
    if !f.writable {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    let start = f.offset as usize;
    let end = start + bs.len();
    if end > f.buf.len() {
        f.buf.resize(end, 0);
    }
    f.buf[start..end].copy_from_slice(bs);
    f.offset = end as u64;
    f.size = f.buf.len() as u64;
    f.dirty = true;
    write_msg(stream, "RODS_API_REPLY", bs.len() as i32, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_lseek(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let (fd, offset, whence) = if conn.native_prot {
        let inp = parse_opened_data_obj_inp_native(raw_bytes);
        (inp.l1desc_inx, inp.offset, inp.whence)
    } else {
        (
            xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1),
            xml_tag(xml, "offset").and_then(|s| s.parse().ok()).unwrap_or(0),
            xml_tag(xml, "whence").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    let Some(f) = conn.open_files.get_mut(&fd) else {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    };
    let new_off = match whence {
        0 => offset.max(0) as u64,
        1 => (f.offset as i64 + offset).max(0) as u64,
        2 => (f.buf.len() as i64 + offset).max(0) as u64,
        _ => f.offset,
    };
    f.offset = new_off;
    if conn.native_prot {
        let mut b = NativeBuf::new();
        b.put_i64(new_off as i64);
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &b.into_bytes(), &[], &[]).await?;
    } else {
        let out = format!("<fileLseekOut_PI>\n<offset>{new_off}</offset>\n</fileLseekOut_PI>\n");
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

async fn handle_data_obj_close(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let fd = if conn.native_prot {
        parse_opened_data_obj_inp_native(raw_bytes).l1desc_inx
    } else {
        xml_tag(xml, "l1descInx").and_then(|s| s.parse().ok()).unwrap_or(-1)
    };
    if let Some(f) = conn.open_files.remove(&fd) {
        if f.dirty {
            let ticket = CapabilityTicket {
                replica_id: f.replica_id,
                op: TicketOp::Upload,
                physical_path: f.physical_path.clone(),
                max_bytes: (f.buf.len() as u64).max(1) + 1024,
                mover_url: f.mover_url.clone(),
                exp: Utc::now().timestamp() + 300,
            };
            let tok = sign_payload(&ticket, &state.ctrl_sk)?;
            let base = f.mover_url.trim_end_matches('/');
            let _ = state
                .http
                .post(format!("{base}/v1/objects/{}/truncate?size={}", f.replica_id, f.buf.len()))
                .header("x-rods-ticket", &tok)
                .send()
                .await;
            if !f.buf.is_empty() {
                let _ = state
                    .http
                    .put(format!("{base}/v1/chunks/{}?offset=0", f.replica_id))
                    .header("x-rods-ticket", &tok)
                    .body(f.buf.clone())
                    .send()
                    .await;
            }
            let digest = Sha256::digest(&f.buf);
            let sha2_irods = format!("sha2:{}", B64.encode(digest));
            sqlx::query(
                "UPDATE replicas SET size_bytes = $1, checksum = $2, status = 'good', modified_at = NOW() WHERE replica_id = $3",
            )
            .bind(f.buf.len() as i64)
            .bind(&sha2_irods)
            .bind(f.replica_id)
            .execute(&state.pool)
            .await?;
            sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
                .bind(f.object_id)
                .execute(&state.pool)
                .await?;
        }
    }
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_unlink(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        parse_data_obj_inp_native(&mut r).obj_path
    } else {
        xml_tag(xml, "objPath").unwrap_or_default()
    };
    let Some((coll_path, obj_name)) = path.trim_end_matches('/').rsplit_once('/') else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let coll_path = if coll_path.is_empty() { "/" } else { coll_path };
    let Some(oid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path = $1 AND d.name = $2",
    )
    .bind(coll_path)
    .bind(obj_name)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "object", oid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::DeleteObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    let repls = sqlx::query(
        "SELECT r.replica_id, r.physical_path, res.mover_url FROM replicas r JOIN resources res ON res.resource_id = r.resource_id WHERE r.object_id = $1",
    )
    .bind(oid)
    .fetch_all(&state.pool)
    .await?;
    for r in repls {
        let rid: Uuid = r.get(0);
        let ppath: String = r.get(1);
        let murl: String = r.get(2);
        if !murl.is_empty() {
            let ticket = CapabilityTicket {
                replica_id: rid,
                op: TicketOp::Delete,
                physical_path: ppath,
                max_bytes: 0,
                mover_url: murl.clone(),
                exp: Utc::now().timestamp() + 120,
            };
            if let Ok(tok) = sign_payload(&ticket, &state.ctrl_sk) {
                let _ = state
                    .http
                    .delete(format!("{}/v1/objects/{rid}", murl.trim_end_matches('/')))
                    .header("x-rods-ticket", tok)
                    .send()
                    .await;
            }
        }
    }
    sqlx::query("DELETE FROM data_objects WHERE object_id = $1")
        .bind(oid)
        .execute(&state.pool)
        .await?;
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_rename(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
            return Ok(());
        }
        (paths[0].clone(), paths[1].clone())
    };
    let src = src_owned.trim_end_matches('/');
    let dst = dst_owned.trim_end_matches('/');

    if let Some(cid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(src)
    .fetch_optional(&state.pool)
    .await?
    {
        let (dst_parent, _) = dst.rsplit_once('/').unwrap_or(("", dst));
        let dst_parent_id: Option<Uuid> = if dst_parent.is_empty() {
            None
        } else {
            sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(dst_parent)
                .fetch_optional(&state.pool)
                .await?
        };
        sqlx::query("UPDATE collections SET path = $1, parent_id = $2, modified_at = NOW() WHERE collection_id = $3")
            .bind(dst)
            .bind(dst_parent_id)
            .bind(cid)
            .execute(&state.pool)
            .await?;
        let prefix = format!("{src}/");
        sqlx::query(
            "UPDATE collections SET path = $1 || substring(path FROM $2), modified_at = NOW() WHERE path LIKE $3",
        )
        .bind(dst)
        .bind((src.len() + 1) as i32)
        .bind(format!("{prefix}%"))
        .execute(&state.pool)
        .await?;
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
        return Ok(());
    }

    if let (Some((sc, sn)), Some((dc, dn))) = (src.rsplit_once('/'), dst.rsplit_once('/')) {
        if let Some(dst_cid) = sqlx::query_scalar::<_, Uuid>(
            "SELECT collection_id FROM collections WHERE path = $1",
        )
        .bind(dc)
        .fetch_optional(&state.pool)
        .await?
        {
            sqlx::query(
                "UPDATE data_objects SET collection_id = $1, name = $2, modified_at = NOW() \
                 WHERE name = $3 AND collection_id = (SELECT collection_id FROM collections WHERE path = $4)",
            )
            .bind(dst_cid)
            .bind(dn)
            .bind(sn)
            .bind(sc)
            .execute(&state.pool)
            .await?;
            write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
            return Ok(());
        }
    }
    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_truncate(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (path, new_size) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let inp = parse_data_obj_inp_native(&mut r);
        (inp.obj_path, inp.data_size.max(0) as u64)
    } else {
        (
            xml_tag(xml, "objPath").unwrap_or_default(),
            xml_tag(xml, "dataSize").and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    };
    if let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') {
        if let Some(row) = sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url \
             FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
             JOIN replicas r ON r.object_id = d.object_id \
             JOIN resources res ON res.resource_id = r.resource_id \
             WHERE c.path = $1 AND d.name = $2 LIMIT 1",
        )
        .bind(cp)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        {
            let rid: Uuid = row.get(0);
            let ppath: String = row.get(1);
            let murl: String = row.get(2);
            let ticket = CapabilityTicket {
                replica_id: rid,
                op: TicketOp::Upload,
                physical_path: ppath,
                max_bytes: new_size + 1024,
                mover_url: murl.clone(),
                exp: Utc::now().timestamp() + 120,
            };
            let tok = sign_payload(&ticket, &state.ctrl_sk)?;
            let _ = state
                .http
                .post(format!("{}/v1/objects/{rid}/truncate?size={new_size}", murl.trim_end_matches('/')))
                .header("x-rods-ticket", tok)
                .send()
                .await;
            sqlx::query("UPDATE replicas SET size_bytes = $1, modified_at = NOW() WHERE replica_id = $2")
                .bind(new_size as i64)
                .bind(rid)
                .execute(&state.pool)
                .await?;
            write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
            return Ok(());
        }
    }
    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_chksum(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    let path = xml_tag(xml, "objPath").unwrap_or_default();
    if let Some((cp, name)) = path.trim_end_matches('/').rsplit_once('/') {
        if let Some(row) = sqlx::query(
            "SELECT r.replica_id, r.physical_path, res.mover_url, COALESCE(r.checksum, '') \
             FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
             JOIN replicas r ON r.object_id = d.object_id \
             JOIN resources res ON res.resource_id = r.resource_id \
             WHERE c.path = $1 AND d.name = $2 LIMIT 1",
        )
        .bind(cp)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        {
            let rid: Uuid = row.get(0);
            let ppath: String = row.get(1);
            let murl: String = row.get(2);
            let mut chksum: String = row.get(3);
            if chksum.is_empty() && !murl.is_empty() {
                let ticket = CapabilityTicket {
                    replica_id: rid,
                    op: TicketOp::Vault,
                    physical_path: ppath,
                    max_bytes: 0,
                    mover_url: murl.clone(),
                    exp: Utc::now().timestamp() + 120,
                };
                if let Ok(tok) = sign_payload(&ticket, &state.ctrl_sk) {
                    if let Ok(resp) = state
                        .http
                        .get(format!("{}/v1/vault/checksum", murl.trim_end_matches('/')))
                        .header("x-rods-ticket", tok)
                        .send()
                        .await
                    {
                        if let Ok(v) = resp.json::<serde_json::Value>().await {
                            if let Some(hex_s) = v.get("sha256_hex").and_then(|x| x.as_str()) {
                                if let Ok(raw) = hex::decode(hex_s) {
                                    chksum = format!("sha2:{}", B64.encode(raw));
                                    let _ = sqlx::query("UPDATE replicas SET checksum = $1 WHERE replica_id = $2")
                                        .bind(&chksum)
                                        .bind(rid)
                                        .execute(&state.pool)
                                        .await;
                                }
                            }
                        }
                    }
                }
            }
            let out = format!("<STR_PI>\n<myStr>{}</myStr>\n</STR_PI>\n", xml_escape(&chksum));
            write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
            return Ok(());
        }
    }
    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

async fn handle_mod_avu(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    let op = xml_tag(xml, "arg0").unwrap_or_default();
    let obj_type = xml_tag(xml, "arg1").unwrap_or_default();
    let target = xml_tag(xml, "arg2").unwrap_or_default();
    let attr = xml_tag(xml, "arg3").unwrap_or_default();
    let val = xml_tag(xml, "arg4").unwrap_or_default();
    let unit = xml_tag(xml, "arg5").unwrap_or_default();

    let (tkind, tid) = match obj_type.as_str() {
        "-d" | "-D" => {
            let Some((cp, n)) = target.trim_end_matches('/').rsplit_once('/') else {
                write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
                return Ok(());
            };
            let id: Option<Uuid> = sqlx::query_scalar(
                "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id WHERE c.path = $1 AND d.name = $2",
            )
            .bind(cp)
            .bind(n)
            .fetch_optional(&state.pool)
            .await?;
            ("object", id)
        }
        "-C" | "-c" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
                .bind(target.trim_end_matches('/'))
                .fetch_optional(&state.pool)
                .await?;
            ("collection", id)
        }
        "-u" | "-U" => {
            let uname = target.split('#').next().unwrap_or(&target);
            let id: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 LIMIT 1")
                .bind(uname)
                .fetch_optional(&state.pool)
                .await?;
            ("principal", id)
        }
        "-R" | "-r" => {
            let id: Option<Uuid> = sqlx::query_scalar("SELECT resource_id FROM resources WHERE name = $1")
                .bind(&target)
                .fetch_optional(&state.pool)
                .await?;
            ("resource", id)
        }
        _ => ("", None),
    };

    let Some(tid) = tid else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    match op.as_str() {
        "add" | "adda" => {
            sqlx::query(
                "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        "set" => {
            sqlx::query("DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3")
                .bind(tkind)
                .bind(tid)
                .bind(&attr)
                .execute(&state.pool)
                .await?;
            sqlx::query(
                "INSERT INTO avus (avu_id, target_kind, target_id, attribute, value, unit, legacy_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        "rm" | "rmi" => {
            sqlx::query(
                "DELETE FROM avus WHERE target_kind = $1 AND target_id = $2 AND attribute = $3 AND value = $4 AND ($5 = '' OR unit = $5)",
            )
            .bind(tkind)
            .bind(tid)
            .bind(&attr)
            .bind(&val)
            .bind(&unit)
            .execute(&state.pool)
            .await?;
        }
        _ => {}
    }

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_mod_acl(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let _claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    let access_level = xml_tag(xml, "accessLevel").unwrap_or_default();
    let user_name = xml_tag(xml, "userName").unwrap_or_default();
    let path = xml_tag(xml, "path").unwrap_or_default();
    let path = path.trim_end_matches('/');

    // Strip optional "admin:" prefix
    let perm_str = access_level.strip_prefix("admin:").unwrap_or(&access_level);
    let perm_level = perm_str.parse::<PermissionLevel>().unwrap_or(PermissionLevel::Null);

    let Some(pid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT principal_id FROM principals WHERE name = $1 LIMIT 1",
    )
    .bind(&user_name)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", CAT_INVALID_USER, "", "", &[]).await?;
        return Ok(());
    };

    if let Some(cid) = sqlx::query_scalar::<_, Uuid>("SELECT collection_id FROM collections WHERE path = $1")
        .bind(path)
        .fetch_optional(&state.pool)
        .await?
    {
        if perm_level == PermissionLevel::Null {
            sqlx::query("DELETE FROM acls WHERE target_kind = 'collection' AND target_id = $1 AND principal_id = $2")
                .bind(cid)
                .bind(pid)
                .execute(&state.pool)
                .await?;
        } else {
            sqlx::query(
                "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ('collection', $1, $2, $3) \
                 ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET permission_level = EXCLUDED.permission_level",
            )
            .bind(cid)
            .bind(pid)
            .bind(perm_level.as_i16())
            .execute(&state.pool)
            .await?;
        }
        write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
        return Ok(());
    }

    if let Some((cp, n)) = path.rsplit_once('/') {
        if let Some(oid) = sqlx::query_scalar::<_, Uuid>(
            "SELECT d.object_id FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id WHERE c.path = $1 AND d.name = $2",
        )
        .bind(cp)
        .bind(n)
        .fetch_optional(&state.pool)
        .await?
        {
            if perm_level == PermissionLevel::Null {
                sqlx::query("DELETE FROM acls WHERE target_kind = 'object' AND target_id = $1 AND principal_id = $2")
                    .bind(oid)
                    .bind(pid)
                    .execute(&state.pool)
                    .await?;
            } else {
                sqlx::query(
                    "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ('object', $1, $2, $3) \
                     ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET permission_level = EXCLUDED.permission_level",
                )
                .bind(oid)
                .bind(pid)
                .bind(perm_level.as_i16())
                .execute(&state.pool)
                .await?;
            }
            write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
            return Ok(());
        }
    }

    write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
    Ok(())
}

async fn handle_general_admin(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            let err = build_rerror_xml(code, msg);
            write_msg(stream, "RODS_API_REPLY", code, "", &err, &[]).await?;
            return Ok(());
        }
    };
    if !claims.is_admin {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }
    let action = xml_tag(xml, "arg0").unwrap_or_default();
    let target = xml_tag(xml, "arg1").unwrap_or_default();
    let a2 = xml_tag(xml, "arg2").unwrap_or_default();
    let a3 = xml_tag(xml, "arg3").unwrap_or_default();
    let a4 = xml_tag(xml, "arg4").unwrap_or_default();

    let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1 LIMIT 1")
        .bind(&state.zone_name)
        .fetch_one(&state.pool)
        .await?;

    match (action.as_str(), target.as_str()) {
        ("add", "user") => {
            let kind = match a3.as_str() {
                "rodsadmin" => "admin",
                "rodsgroup" => "group",
                _ => "user",
            };
            sqlx::query(
                "INSERT INTO principals (principal_id, zone_id, name, kind, legacy_id) \
                 VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq')) ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(zone_id)
            .bind(a2.split('#').next().unwrap_or(&a2))
            .bind(kind)
            .execute(&state.pool)
            .await?;
        }
        ("modify", "group") if a3 == "add" => {
            let g: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'")
                .bind(&a2)
                .fetch_optional(&state.pool)
                .await?;
            let u: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1")
                .bind(a4.split('#').next().unwrap_or(&a4))
                .fetch_optional(&state.pool)
                .await?;
            if let (Some(gid), Some(uid)) = (g, u) {
                sqlx::query("INSERT INTO principal_memberships (group_id, member_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                    .bind(gid)
                    .bind(uid)
                    .execute(&state.pool)
                    .await?;
            }
        }
        ("modify", "group") if a3 == "remove" => {
            let g: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1 AND kind = 'group'")
                .bind(&a2)
                .fetch_optional(&state.pool)
                .await?;
            let u: Option<Uuid> = sqlx::query_scalar("SELECT principal_id FROM principals WHERE name = $1")
                .bind(a4.split('#').next().unwrap_or(&a4))
                .fetch_optional(&state.pool)
                .await?;
            if let (Some(gid), Some(uid)) = (g, u) {
                sqlx::query("DELETE FROM principal_memberships WHERE group_id = $1 AND member_id = $2")
                    .bind(gid)
                    .bind(uid)
                    .execute(&state.pool)
                    .await?;
            }
        }
        ("rm", "user") => {
            sqlx::query("DELETE FROM principals WHERE name = $1")
                .bind(a2.split('#').next().unwrap_or(&a2))
                .execute(&state.pool)
                .await?;
        }
        _ => {}
    }

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_open_collection(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c.clone(),
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let path = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        r.get_cstr().unwrap_or_default()
    } else {
        xml_tag(xml, "collName").unwrap_or_default()
    };
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    let Some(coll_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(path)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    if !claims.is_admin
        && acl::effective_permission(&state.pool, &claims, "collection", coll_id)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::ReadMetadata
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    let mut entries = std::collections::VecDeque::new();

    // 1. Direct subcollections (ACL-filtered for non-admin)
    let sub_rows = if claims.is_admin {
        sqlx::query(
            "SELECT c.path, COALESCE(c.legacy_id::text, c.collection_id::text), u.name, \
                    EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
             FROM collections c JOIN principals u ON u.principal_id = c.owner_id \
             WHERE c.parent_id = $1 ORDER BY c.path",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT c.path, COALESCE(c.legacy_id::text, c.collection_id::text), u.name, \
                    EXTRACT(EPOCH FROM c.created_at)::bigint, EXTRACT(EPOCH FROM c.modified_at)::bigint \
             FROM collections c JOIN principals u ON u.principal_id = c.owner_id \
             WHERE c.parent_id = $1 AND (c.owner_id = $2 OR EXISTS ( \
                 SELECT 1 FROM acls a WHERE a.target_kind = 'collection' AND a.target_id = c.collection_id \
                   AND a.permission_level >= 1020 AND (a.principal_id = $2 OR EXISTS ( \
                       SELECT 1 FROM principal_memberships pm WHERE pm.group_id = a.principal_id AND pm.member_id = $2 \
                   )) \
             )) ORDER BY c.path",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .fetch_all(&state.pool)
        .await?
    };

    for r in sub_rows {
        entries.push_back(CollEntry {
            obj_type: 2,
            coll_name: r.get(0),
            data_name: String::new(),
            data_id: r.get(1),
            data_size: 0,
            create_time: r.get(3),
            modify_time: r.get(4),
            chksum: String::new(),
            resource: String::new(),
            phy_path: String::new(),
            owner_name: r.get(2),
        });
    }

    // 2. Direct data objects (ACL-filtered for non-admin, latest good replica)
    let obj_rows = if claims.is_admin {
        sqlx::query(
            "SELECT d.name, COALESCE(d.legacy_id::text, d.object_id::text), u.name, \
                    COALESCE(rep.size_bytes, 0), COALESCE(rep.checksum, ''), \
                    COALESCE(res.name, ''), COALESCE(rep.physical_path, ''), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN principals u ON u.principal_id = d.owner_id \
             LEFT JOIN LATERAL ( \
                 SELECT r.size_bytes, r.checksum, r.physical_path, r.resource_id \
                 FROM replicas r WHERE r.object_id = d.object_id \
                 ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1 \
             ) rep ON TRUE \
             LEFT JOIN resources res ON res.resource_id = rep.resource_id \
             WHERE d.collection_id = $1 ORDER BY d.name",
        )
        .bind(coll_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT d.name, COALESCE(d.legacy_id::text, d.object_id::text), u.name, \
                    COALESCE(rep.size_bytes, 0), COALESCE(rep.checksum, ''), \
                    COALESCE(res.name, ''), COALESCE(rep.physical_path, ''), \
                    EXTRACT(EPOCH FROM d.created_at)::bigint, EXTRACT(EPOCH FROM d.modified_at)::bigint \
             FROM data_objects d \
             JOIN principals u ON u.principal_id = d.owner_id \
             LEFT JOIN LATERAL ( \
                 SELECT r.size_bytes, r.checksum, r.physical_path, r.resource_id \
                 FROM replicas r WHERE r.object_id = d.object_id \
                 ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1 \
             ) rep ON TRUE \
             LEFT JOIN resources res ON res.resource_id = rep.resource_id \
             WHERE d.collection_id = $1 AND (d.owner_id = $2 OR EXISTS ( \
                 SELECT 1 FROM acls a WHERE a.target_kind = 'object' AND a.target_id = d.object_id \
                   AND a.permission_level >= 1020 AND (a.principal_id = $2 OR EXISTS ( \
                       SELECT 1 FROM principal_memberships pm WHERE pm.group_id = a.principal_id AND pm.member_id = $2 \
                   )) \
             )) ORDER BY d.name",
        )
        .bind(coll_id)
        .bind(claims.principal_id)
        .fetch_all(&state.pool)
        .await?
    };

    for r in obj_rows {
        entries.push_back(CollEntry {
            obj_type: 1,
            coll_name: path.to_string(),
            data_name: r.get(0),
            data_id: r.get(1),
            data_size: r.get(3),
            create_time: r.get(7),
            modify_time: r.get(8),
            chksum: r.get(4),
            resource: r.get(5),
            phy_path: r.get(6),
            owner_name: r.get(2),
        });
    }

    let handle = conn.next_coll_handle;
    conn.next_coll_handle += 1;
    conn.open_colls.insert(handle, OpenCollection { entries });
    write_msg(stream, "RODS_API_REPLY", handle, "", "", &[]).await?;
    Ok(())
}

async fn handle_read_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let handle: i32 = if conn.native_prot {
        NativeReader::new(raw_bytes).get_i32().unwrap_or(-1)
    } else {
        xml_tag(xml, "myInt")
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(-1)
    };
    let Some(coll) = conn.open_colls.get_mut(&handle) else {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    };
    let Some(ent) = coll.entries.pop_front() else {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ROWS_FOUND, "", "", &[]).await?;
        return Ok(());
    };
    if conn.native_prot {
        let mut nb = NativeBuf::new();
        nb.put_i32(ent.obj_type);
        nb.put_i32(0); // replNum
        nb.put_i32(1); // replStatus
        nb.put_i32(0); // dataMode
        nb.put_i64(ent.data_size);
        nb.put_cstr(&ent.coll_name);
        nb.put_cstr(&ent.data_name);
        nb.put_cstr(&ent.data_id);
        nb.put_cstr(&format!("{:011}", ent.create_time));
        nb.put_cstr(&format!("{:011}", ent.modify_time));
        nb.put_cstr(&ent.chksum);
        nb.put_cstr(&ent.resource);
        nb.put_cstr(&ent.resource); // resc_hier
        nb.put_cstr(&ent.phy_path);
        nb.put_cstr(&ent.owner_name);
        nb.put_cstr("generic"); // dataType
        nb.put_empty_spec_coll(); // embedded SpecColl_PI
        let body = nb.into_bytes();
        write_msg_bytes(stream, "RODS_API_REPLY", 0, &body, &[], &[]).await?;
    } else {
        let out = format!(
            "<CollEnt_PI>\n\
             <objType>{}</objType>\n\
             <replNum>0</replNum>\n\
             <replStatus>1</replStatus>\n\
             <dataMode>0</dataMode>\n\
             <dataSize>{}</dataSize>\n\
             <collName>{}</collName>\n\
             <dataName>{}</dataName>\n\
             <dataId>{}</dataId>\n\
             <createTime>{:011}</createTime>\n\
             <modifyTime>{:011}</modifyTime>\n\
             <chksum>{}</chksum>\n\
             <resource>{}</resource>\n\
             <resc_hier>{}</resc_hier>\n\
             <phyPath>{}</phyPath>\n\
             <ownerName>{}</ownerName>\n\
             <specColl>0</specColl>\n\
             </CollEnt_PI>\n",
            ent.obj_type,
            ent.data_size,
            xml_escape(&ent.coll_name),
            xml_escape(&ent.data_name),
            xml_escape(&ent.data_id),
            ent.create_time,
            ent.modify_time,
            xml_escape(&ent.chksum),
            xml_escape(&ent.resource),
            xml_escape(&ent.resource),
            xml_escape(&ent.phy_path),
            xml_escape(&ent.owner_name),
        );
        write_msg(stream, "RODS_API_REPLY", 0, &out, "", &[]).await?;
    }
    Ok(())
}

async fn handle_close_collection(
    stream: &mut IrodsStream,
    conn: &mut ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let handle: i32 = if conn.native_prot {
        NativeReader::new(raw_bytes).get_i32().unwrap_or(-1)
    } else {
        xml_tag(xml, "myInt")
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(-1)
    };
    conn.open_colls.remove(&handle);
    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}

async fn handle_data_obj_copy(
    stream: &mut IrodsStream,
    state: &AppState,
    conn: &ConnState,
    xml: &str,
    raw_bytes: &[u8],
) -> Result<()> {
    let claims = match require_auth(conn) {
        Ok(c) => c,
        Err((code, msg)) => {
            write_api_err(stream, conn, code, msg).await?;
            return Ok(());
        }
    };
    let (src_owned, dst_owned) = if conn.native_prot {
        let mut r = NativeReader::new(raw_bytes);
        let s = parse_data_obj_inp_native(&mut r).obj_path;
        let d = parse_data_obj_inp_native(&mut r).obj_path;
        (s, d)
    } else {
        let paths = crate::irods_wire::xml_all_tags(xml, "objPath");
        if paths.len() < 2 {
            write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
            return Ok(());
        }
        (paths[0].clone(), paths[1].clone())
    };
    if src_owned.is_empty() || dst_owned.is_empty() {
        write_msg(stream, "RODS_API_REPLY", SYS_INTERNAL_ERR, "", "", &[]).await?;
        return Ok(());
    }
    let src = src_owned.trim_end_matches('/');
    let dst = dst_owned.trim_end_matches('/');

    let (Some((sc, sn)), Some((dc, dn))) = (src.rsplit_once('/'), dst.rsplit_once('/')) else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };
    let sc = if sc.is_empty() { "/" } else { sc };
    let dc = if dc.is_empty() { "/" } else { dc };

    let Some(src_row) = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path, res.mover_url \
         FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         JOIN replicas r ON r.object_id = d.object_id \
         JOIN resources res ON res.resource_id = r.resource_id \
         WHERE c.path = $1 AND d.name = $2 \
         ORDER BY (r.status = 'good') DESC, r.replica_num ASC LIMIT 1",
    )
    .bind(sc)
    .bind(sn)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    let src_oid: Uuid = src_row.get(0);
    let src_rid: Uuid = src_row.get(1);
    let src_ppath: String = src_row.get(2);
    let src_murl: String = src_row.get(3);

    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "object", src_oid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::ReadObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    let Some(dst_cid) = sqlx::query_scalar::<_, Uuid>(
        "SELECT collection_id FROM collections WHERE path = $1",
    )
    .bind(dc)
    .fetch_optional(&state.pool)
    .await?
    else {
        write_msg(stream, "RODS_API_REPLY", OBJ_PATH_DOES_NOT_EXIST, "", "", &[]).await?;
        return Ok(());
    };

    if !claims.is_admin
        && acl::effective_permission(&state.pool, claims, "collection", dst_cid)
            .await
            .unwrap_or(PermissionLevel::Null)
            < PermissionLevel::CreateObject
    {
        write_msg(stream, "RODS_API_REPLY", CAT_NO_ACCESS_PERMISSION, "", "", &[]).await?;
        return Ok(());
    }

    // Download source bytes from mover
    let dl_ticket = CapabilityTicket {
        replica_id: src_rid,
        op: TicketOp::Download,
        physical_path: src_ppath,
        max_bytes: u64::MAX,
        mover_url: src_murl.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let dl_tok = sign_payload(&dl_ticket, &state.ctrl_sk)?;
    let data = state
        .http
        .get(format!("{}/v1/objects/{src_rid}", src_murl.trim_end_matches('/')))
        .header("x-rods-ticket", dl_tok)
        .send()
        .await?
        .bytes()
        .await?
        .to_vec();

    // Upsert destination object & replica
    let (dst_resc_id, dst_murl, _) = pick_default_leaf(state, None).await?;
    let existing_dst: Option<(Uuid, Uuid, String)> = sqlx::query(
        "SELECT d.object_id, r.replica_id, r.physical_path \
         FROM data_objects d JOIN replicas r ON r.object_id = d.object_id \
         WHERE d.collection_id = $1 AND d.name = $2 LIMIT 1",
    )
    .bind(dst_cid)
    .bind(dn)
    .fetch_optional(&state.pool)
    .await?
    .map(|r| (r.get(0), r.get(1), r.get(2)));

    let (dst_oid, dst_rid, dst_ppath) = if let Some(ex) = existing_dst {
        ex
    } else {
        let oid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let rel = format!(
            "{}/{}",
            dc.trim_start_matches(&format!("/{}/", state.zone_name))
                .trim_start_matches('/'),
            dn
        );
        sqlx::query(
            "INSERT INTO data_objects (object_id, collection_id, name, owner_id, legacy_id) \
             VALUES ($1, $2, $3, $4, nextval('rods_legacy_id_seq'))",
        )
        .bind(oid)
        .bind(dst_cid)
        .bind(dn)
        .bind(claims.principal_id)
        .execute(&state.pool)
        .await?;
        sqlx::query(
            "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
             VALUES ($1, $2, $3, 0, $4, 0, 'good')",
        )
        .bind(rid)
        .bind(oid)
        .bind(dst_resc_id)
        .bind(&rel)
        .execute(&state.pool)
        .await?;
        let _ = sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
             SELECT 'object', $1, principal_id, permission_level FROM acls \
             WHERE target_kind = 'collection' AND target_id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(oid)
        .bind(dst_cid)
        .execute(&state.pool)
        .await;
        (oid, rid, rel)
    };

    let ul_ticket = CapabilityTicket {
        replica_id: dst_rid,
        op: TicketOp::Upload,
        physical_path: dst_ppath,
        max_bytes: (data.len() as u64).max(1) + 1024,
        mover_url: dst_murl.clone(),
        exp: Utc::now().timestamp() + 300,
    };
    let ul_tok = sign_payload(&ul_ticket, &state.ctrl_sk)?;
    let base = dst_murl.trim_end_matches('/');
    let _ = state
        .http
        .post(format!("{base}/v1/objects/{dst_rid}/truncate?size={}", data.len()))
        .header("x-rods-ticket", &ul_tok)
        .send()
        .await;
    if !data.is_empty() {
        let _ = state
            .http
            .put(format!("{base}/v1/chunks/{dst_rid}?offset=0"))
            .header("x-rods-ticket", &ul_tok)
            .body(data.clone())
            .send()
            .await;
    }
    let sha2_irods = format!("sha2:{}", B64.encode(Sha256::digest(&data)));
    sqlx::query(
        "UPDATE replicas SET size_bytes = $1, checksum = $2, status = 'good', modified_at = NOW() WHERE replica_id = $3",
    )
    .bind(data.len() as i64)
    .bind(&sha2_irods)
    .bind(dst_rid)
    .execute(&state.pool)
    .await?;
    sqlx::query("UPDATE data_objects SET modified_at = NOW() WHERE object_id = $1")
        .bind(dst_oid)
        .execute(&state.pool)
        .await?;

    write_msg(stream, "RODS_API_REPLY", 0, "", "", &[]).await?;
    Ok(())
}
