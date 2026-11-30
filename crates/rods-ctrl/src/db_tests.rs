//! Database-backed tests: one per catalog operation and front end (HTTP API, iRODS wire
//! protocol, internal RPC for the rule engine), as a safety net for the service-layer
//! refactor (code review item 8).
//!
//! They need a PostgreSQL role that may create databases; `#[sqlx::test]` gives every test a
//! fresh database and drops it afterwards:
//!
//! ```sh
//! DATABASE_URL=postgres://rods:pw@127.0.0.1/rods_test cargo test -p rods-ctrl --features db-tests
//! ```
//!
//! Nothing here starts a mover: `AppState` gets a `FakeMover`, which keeps replicas in
//! memory, so byte transfers run against it. The real mover protocol is left to the Python
//! and shell suites in CI. Objects are created with `register`, which only writes the
//! catalog (seed their bytes with `Env::mover`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rods_core::irods::{api::*, err::*};
use rods_core::{
    AvuItem, AvuMutationRequest, CreateCollectionRequest, CreateResourceRequest, CreateUserRequest,
    MovePathRequest, RegisterObjectRequest, SessionClaims, SetAclRequest,
};
use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::http::avus::{add_avu, delete_avu, list_avus, AvuListQuery};
use crate::http::collections::{create_collection, list_collection};
use crate::http::objects::{
    delete_object, get_sysmeta, move_path, register_object, DeleteObjectQuery,
};
use crate::http::resources::create_resource;
use crate::http::users::create_user;
use crate::internal_api::{internal_msi, InternalMsiReq};
use crate::irods_wire::{read_msg, write_msg, xml_tag, FrameSink, IrodsMsg};
use crate::mover::FakeMover;
use crate::{
    acl, audit, auth, native_pw, pam_temp, pep, resc, run_migrations_and_bootstrap, AppState,
    PathQuery,
};

pub(crate) const ZONE: &str = "tempZone";
pub(crate) const ADMIN: &str = "rods";
const ADMIN_PW: &str = "admin-pw-123";
pub(crate) const ALICE: &str = "alice";
const ALICE_PW: &str = "alice-pw-456";
const HOME: &str = "/tempZone/home/rods";

pub(crate) struct Env {
    pub(crate) state: AppState,
    /// The same mover as `state.mover`, for seeding and inspecting replica files.
    pub(crate) mover: Arc<FakeMover>,
    /// Signs commit receipts as a mover would (`state.mover_vk` verifies them).
    mover_sk: ed25519_dalek::SigningKey,
    admin: HeaderMap,
    alice: HeaderMap,
    audit_file: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.audit_file);
    }
}

/// Bootstrap the zone (admin `rods`), add user `alice`, and build an `AppState` with
/// native passwords on (so the wire tests can log in) and a JSONL audit file.
pub(crate) async fn env(pool: PgPool) -> Env {
    env_with(pool, pep::PepExtensions::default()).await
}

/// `env` with native policy registered (the core's own tests run without any).
pub(crate) async fn env_with(pool: PgPool, pep_ext: pep::PepExtensions) -> Env {
    let ctrl_sk = rods_core::generate_signing_key();
    let native_key = native_pw::key_from_signing_key(&ctrl_sk);
    run_migrations_and_bootstrap(&pool, ZONE, ADMIN, Some(ADMIN_PW), Some(&native_key))
        .await
        .expect("bootstrap");
    let audit_file =
        std::env::temp_dir().join(format!("rods-ctrl-db-test-{}.jsonl", Uuid::new_v4()));
    let audit = audit::AuditEmitter::start(audit::AuditConfig {
        file_path: Some(audit_file.clone()),
        audit_reads: true,
        ..Default::default()
    })
    .expect("audit");
    let mover = Arc::new(FakeMover::default());
    let mover_sk = rods_core::generate_signing_key();
    let state = AppState {
        pool,
        ctrl_vk: ctrl_sk.verifying_key(),
        mover_vk: mover_sk.verifying_key(),
        mover: mover.clone(),
        zone_name: ZONE.to_string(),
        internal_secret: None,
        pam_temp_key: Arc::new(rods_core::Zeroizing::new(pam_temp::key_from_signing_key(
            &ctrl_sk,
        ))),
        pam_password_ttl_secs: 3600,
        native_pw_key: Some(Arc::new(rods_core::Zeroizing::new(native_key))),
        query_timeout_ms: 10_000,
        query_default_limit: 1000,
        query_max_limit: 10_000,
        auth: Arc::new(auth::DefaultAuthProvider),
        resc_cache: resc::RescCache::new(),
        pep: pep::PepDispatcher::new_with_audit(
            None,
            false,
            audit::AuditEmitter::noop(),
            pep_ext,
            Default::default(),
        ),
        audit,
        ctrl_sk,
    };
    let admin = bearer(&state, ADMIN).await;
    create_user(
        State(state.clone()),
        admin.clone(),
        Json(CreateUserRequest {
            username: ALICE.into(),
            password: ALICE_PW.into(),
            kind: "user".into(),
        }),
    )
    .await
    .expect("create alice");
    let alice = bearer(&state, ALICE).await;
    Env {
        state,
        mover,
        mover_sk,
        admin,
        alice,
        audit_file,
    }
}

async fn bearer(state: &AppState, user: &str) -> HeaderMap {
    let (pid, kind): (Uuid, String) =
        sqlx::query_as("SELECT principal_id, kind FROM principals WHERE name = $1")
            .bind(user)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let claims = SessionClaims {
        principal_id: pid,
        username: user.to_string(),
        zone_name: ZONE.to_string(),
        is_admin: kind == "admin" || kind == "rodsadmin",
        exp: chrono::Utc::now().timestamp() + 3600,
    };
    let tok = rods_core::sign_payload(&claims, &state.ctrl_sk).unwrap();
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        format!("Bearer {tok}").parse().unwrap(),
    );
    h
}

async fn exists(pool: &PgPool, sql: &str, arg: &str) -> bool {
    sqlx::query_scalar::<_, bool>(&format!("SELECT EXISTS({sql})"))
        .bind(arg)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn coll_exists(pool: &PgPool, path: &str) -> bool {
    exists(pool, "SELECT 1 FROM collections WHERE path = $1", path).await
}

async fn obj_exists(pool: &PgPool, path: &str) -> bool {
    exists(
        pool,
        "SELECT 1 FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path || '/' || d.name = $1",
        path,
    )
    .await
}

async fn mkdir(e: &Env, path: &str) {
    create_collection(
        State(e.state.clone()),
        e.admin.clone(),
        Json(CreateCollectionRequest {
            path: path.into(),
            parents: true,
        }),
    )
    .await
    .expect("mkdir");
}

/// A data object with one `good` replica, written to the catalog only.
async fn register(e: &Env, path: &str) {
    let have_resc = exists(
        &e.state.pool,
        "SELECT 1 FROM resources WHERE name = $1",
        "demoResc",
    )
    .await;
    if !have_resc {
        let _resc = create_resource(
            State(e.state.clone()),
            e.admin.clone(),
            Json(CreateResourceRequest {
                name: "demoResc".into(),
                kind: "unixfilesystem".into(),
                mover_url: "http://127.0.0.1:9".into(),
                vault_path: "/tmp/rods-ctrl-db-test-vault".into(),
            }),
        )
        .await
        .expect("create resource");
    }
    register_object(
        State(e.state.clone()),
        e.admin.clone(),
        Json(RegisterObjectRequest {
            physical_path: format!("/tmp/rods-ctrl-db-test-vault{path}"),
            logical_path: path.into(),
            resource_name: Some("demoResc".into()),
            size_bytes: 5,
            checksum: None,
        }),
    )
    .await
    .expect("register");
}

// ---------------------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn http_create_and_list_collection(pool: PgPool) {
    let e = env(pool).await;
    mkdir(&e, &format!("{HOME}/a/b")).await;
    assert!(coll_exists(&e.state.pool, &format!("{HOME}/a/b")).await);
    let list = list_collection(
        State(e.state.clone()),
        e.admin.clone(),
        Query(PathQuery {
            path: format!("{HOME}/a"),
        }),
    )
    .await
    .unwrap();
    assert_eq!(list.0.subcollections, vec![format!("{HOME}/a/b")]);
}

#[sqlx::test(migrations = false)]
async fn http_list_collection_shows_each_objects_replicas(pool: PgPool) {
    let e = env(pool).await;
    register(&e, &format!("{HOME}/seed.txt")).await;
    mkdir(&e, &format!("{HOME}/l")).await;
    for name in ["x", "y"] {
        http_put(&e, &format!("{HOME}/l/{name}"), name.as_bytes(), false)
            .await
            .expect("upload");
    }
    let list = list_collection(
        State(e.state.clone()),
        e.admin.clone(),
        Query(PathQuery {
            path: format!("{HOME}/l"),
        }),
    )
    .await
    .unwrap()
    .0;
    let got: Vec<(String, Vec<i64>)> = list
        .objects
        .iter()
        .map(|o| {
            (
                o.name.clone(),
                o.replicas.iter().map(|r| r.size_bytes).collect(),
            )
        })
        .collect();
    assert_eq!(got, vec![("x".into(), vec![1]), ("y".into(), vec![1])]);
}

#[sqlx::test(migrations = false)]
async fn http_public_body_limit(pool: PgPool) {
    let e = env(pool).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = crate::http::router(e.state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let auth = e
        .admin
        .get(header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let post = |path: &'static str, len: usize| {
        reqwest::Client::new()
            .post(format!("{base}{path}"))
            .header(header::AUTHORIZATION, auth.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(vec![b' '; len])
            .send()
    };
    let over = crate::http::PUBLIC_BODY_LIMIT + 1;
    assert_eq!(
        post("/v1/avus", over).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // A body under the limit reaches the handler (and fails there as malformed JSON).
    assert_ne!(
        post("/v1/avus", 1024).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // The msi route keeps the larger limit for whole objects.
    assert_ne!(
        post("/v1/internal/msi", over).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[sqlx::test(migrations = false)]
async fn http_create_collection_needs_permission(pool: PgPool) {
    let e = env(pool).await;
    let err = create_collection(
        State(e.state.clone()),
        e.alice.clone(),
        Json(CreateCollectionRequest {
            path: format!("{HOME}/x"),
            parents: false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::FORBIDDEN, "{err}");
    assert!(!coll_exists(&e.state.pool, &format!("{HOME}/x")).await);
}

#[sqlx::test(migrations = false)]
async fn http_create_user_makes_home(pool: PgPool) {
    let e = env(pool).await;
    assert!(coll_exists(&e.state.pool, "/tempZone/home/alice").await);
}

#[sqlx::test(migrations = false)]
async fn http_register_and_sysmeta(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/reg.txt");
    register(&e, &p).await;
    let meta = get_sysmeta(
        State(e.state.clone()),
        e.admin.clone(),
        Query(PathQuery { path: p.clone() }),
    )
    .await
    .unwrap();
    assert_eq!(meta.0.logical_path, p);
    let status: String = sqlx::query_scalar("SELECT status FROM replicas WHERE object_id = $1")
        .bind(meta.0.object_id)
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(status, "good");
}

#[sqlx::test(migrations = false)]
async fn http_rename_collection(pool: PgPool) {
    let e = env(pool).await;
    mkdir(&e, &format!("{HOME}/old/sub")).await;
    move_path(
        State(e.state.clone()),
        e.admin.clone(),
        Json(MovePathRequest {
            src: format!("{HOME}/old"),
            dst: format!("{HOME}/new"),
        }),
    )
    .await
    .unwrap();
    assert!(!coll_exists(&e.state.pool, &format!("{HOME}/old")).await);
    assert!(coll_exists(&e.state.pool, &format!("{HOME}/new/sub")).await);
}

#[sqlx::test(migrations = false)]
async fn http_unregister_object(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/gone.txt");
    register(&e, &p).await;
    delete_object(
        State(e.state.clone()),
        e.admin.clone(),
        Query(DeleteObjectQuery {
            path: p.clone(),
            force: true,
            unregister: true,
        }),
    )
    .await
    .unwrap();
    assert!(!obj_exists(&e.state.pool, &p).await);
}

#[sqlx::test(migrations = false)]
async fn http_avu_add_list_delete(pool: PgPool) {
    let e = env(pool).await;
    let req = || AvuMutationRequest {
        target_kind: "collection".into(),
        logical_path: HOME.into(),
        avu: AvuItem {
            attribute: "color".into(),
            value: "blue".into(),
            unit: "".into(),
        },
    };
    add_avu(State(e.state.clone()), e.admin.clone(), Json(req()))
        .await
        .unwrap();
    let list = |e: &Env| {
        list_avus(
            State(e.state.clone()),
            e.admin.clone(),
            Query(AvuListQuery {
                target_kind: "collection".into(),
                path: HOME.into(),
            }),
        )
    };
    assert_eq!(list(&e).await.unwrap().0.avus.len(), 1);
    delete_avu(State(e.state.clone()), e.admin.clone(), Json(req()))
        .await
        .unwrap();
    assert!(list(&e).await.unwrap().0.avus.is_empty());
}

/// Yoda's module, when installed, keeps its `org_lock` cache current from AVU changes.
#[sqlx::test(migrations = false)]
async fn yoda_lock_cache_follows_avu_changes(pool: PgPool) {
    let mut ext = pep::PepExtensions::default();
    let locks = crate::yoda::install(&mut ext, &pool).await;
    let e = env_with(pool, ext).await;
    let req = || AvuMutationRequest {
        target_kind: "collection".into(),
        logical_path: HOME.into(),
        avu: AvuItem {
            attribute: "org_lock".into(),
            value: HOME.into(),
            unit: "".into(),
        },
    };
    let inside = format!("{HOME}/x");
    assert!(!locks.is_locked(&inside));
    add_avu(State(e.state.clone()), e.admin.clone(), Json(req()))
        .await
        .unwrap();
    assert!(locks.is_locked(&inside));
    delete_avu(State(e.state.clone()), e.admin.clone(), Json(req()))
        .await
        .unwrap();
    assert!(!locks.is_locked(&inside));
}

#[sqlx::test(migrations = false)]
async fn http_set_and_list_acl(pool: PgPool) {
    let e = env(pool).await;
    acl::set_acl(
        State(e.state.clone()),
        e.admin.clone(),
        Json(SetAclRequest {
            path: HOME.into(),
            principal: ALICE.into(),
            permission: "read".into(),
            recursive: false,
        }),
    )
    .await
    .unwrap();
    let acls = acl::list_acls(
        State(e.state.clone()),
        e.admin.clone(),
        Query(PathQuery { path: HOME.into() }),
    )
    .await
    .unwrap();
    assert!(
        acls.0.acls.iter().any(|a| a.principal_name == ALICE),
        "{:?}",
        acls.0.acls
    );
    assert_eq!(acls.0.target_kind, "collection");
}

// ---------------------------------------------------------------------------------------
// iRODS wire protocol (XML), driven over a loopback TCP connection
// ---------------------------------------------------------------------------------------

impl FrameSink for TcpStream {}

struct Wire {
    s: TcpStream,
}

impl Wire {
    async fn connect(state: &AppState, user: &str, password: &str) -> Wire {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        tokio::spawn(async move {
            let (tcp, peer) = listener.accept().await.unwrap();
            let _ = crate::irods::handle_connection(
                tcp,
                peer,
                st,
                Arc::new(None),
                Duration::from_secs(30),
            )
            .await;
        });
        let mut s = TcpStream::connect(addr).await.unwrap();
        let startup = format!(
            "<StartupPack_PI>\n<irodsProt>1</irodsProt>\n<reconnFlag>0</reconnFlag>\n<connectCnt>0</connectCnt>\n\
             <proxyUser>{user}</proxyUser>\n<proxyRcatZone>{ZONE}</proxyRcatZone>\n<clientUser>{user}</clientUser>\n\
             <clientRcatZone>{ZONE}</clientRcatZone>\n<relVersion>rods4.3.0</relVersion>\n<apiVersion>d</apiVersion>\n\
             <option>db-test</option>\n</StartupPack_PI>\n"
        );
        write_msg(&mut s, "RODS_CONNECT", 0, &startup, "", &[])
            .await
            .unwrap();
        let v = read_msg(&mut s).await.unwrap().unwrap();
        assert_eq!(v.msg_type, "RODS_VERSION");
        let mut w = Wire { s };
        let ch = w.call(AUTH_REQUEST_AN, "").await;
        let challenge = B64
            .decode(xml_tag(&ch.main_msg, "challenge").unwrap().trim())
            .unwrap();
        let resp = pam_temp::native_response(&challenge, password);
        let r = w
            .call(
                AUTH_RESPONSE_AN,
                &format!(
                    "<authResponseInp_PI>\n<response>{}</response>\n<username>{user}</username>\n</authResponseInp_PI>\n",
                    B64.encode(resp)
                ),
            )
            .await;
        assert_eq!(r.int_info, 0, "native login failed: {}", r.error_msg);
        w
    }

    async fn call(&mut self, api: i32, xml: &str) -> IrodsMsg {
        self.call_bs(api, xml, &[]).await
    }

    async fn call_bs(&mut self, api: i32, xml: &str, bs: &[u8]) -> IrodsMsg {
        write_msg(&mut self.s, "RODS_API_REQ", api, xml, "", bs)
            .await
            .unwrap();
        read_msg(&mut self.s)
            .await
            .unwrap()
            .expect("server closed the connection")
    }
}

fn kvp(keys: &[&str]) -> String {
    let mut s = format!("<KeyValPair_PI>\n<ssLen>{}</ssLen>\n", keys.len());
    for k in keys {
        s.push_str(&format!("<keyWord>{k}</keyWord>\n"));
    }
    for _ in keys {
        s.push_str("<svalue></svalue>\n");
    }
    s.push_str("</KeyValPair_PI>\n");
    s
}

fn data_obj_inp(path: &str, keys: &[&str]) -> String {
    format!(
        "<DataObjInp_PI>\n<objPath>{path}</objPath>\n<createMode>0</createMode>\n<openFlags>0</openFlags>\n\
         <offset>0</offset>\n<dataSize>0</dataSize>\n<numThreads>0</numThreads>\n<oprType>0</oprType>\n{}</DataObjInp_PI>\n",
        kvp(keys)
    )
}

fn coll_inp(path: &str, keys: &[&str]) -> String {
    format!(
        "<CollInpNew_PI>\n<collName>{path}</collName>\n<flags>0</flags>\n<oprType>0</oprType>\n{}</CollInpNew_PI>\n",
        kvp(keys)
    )
}

fn mod_avu(args: [&str; 6]) -> String {
    let mut s = String::from("<ModAVUMetadataInp_PI>\n");
    for (i, a) in args.iter().enumerate() {
        s.push_str(&format!("<arg{i}>{a}</arg{i}>\n"));
    }
    for i in 6..10 {
        s.push_str(&format!("<arg{i}></arg{i}>\n"));
    }
    s.push_str(&kvp(&[]));
    s.push_str("</ModAVUMetadataInp_PI>\n");
    s
}

/// Audit events written so far (the emitter flushes every 100 ms).
async fn audit_events(e: &Env, min: usize) -> Vec<serde_json::Value> {
    for _ in 0..50 {
        let text = std::fs::read_to_string(&e.audit_file).unwrap_or_default();
        let evs: Vec<serde_json::Value> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if evs.len() >= min {
            return evs;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "fewer than {min} audit events in {}",
        e.audit_file.display()
    );
}

#[sqlx::test(migrations = false)]
async fn wire_obj_stat(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/stat.txt");
    register(&e, &p).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let r = w.call(OBJ_STAT_AN, &data_obj_inp(&p, &[])).await;
    assert_eq!(r.int_info, obj_type_data(), "{}", r.error_msg);
    assert_eq!(xml_tag(&r.main_msg, "objSize").as_deref(), Some("5"));
    let r = w.call(OBJ_STAT_AN, &data_obj_inp(HOME, &[])).await;
    assert_eq!(r.int_info, rods_core::irods::obj_type::COLL_OBJ_T);
}

fn obj_type_data() -> i32 {
    rods_core::irods::obj_type::DATA_OBJ_T
}

#[sqlx::test(migrations = false)]
async fn wire_error_reply_keeps_connection(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let r = w
        .call(OBJ_STAT_AN, &data_obj_inp(&format!("{HOME}/missing"), &[]))
        .await;
    assert_eq!(r.int_info, USER_FILE_DOES_NOT_EXIST);
    // Same connection, next request still served.
    let r = w.call(OBJ_STAT_AN, &data_obj_inp(HOME, &[])).await;
    assert_eq!(r.int_info, rods_core::irods::obj_type::COLL_OBJ_T);
}

/// Handlers return their errors; the dispatcher writes the reply and audits its code.
#[sqlx::test(migrations = false)]
async fn wire_handler_errors_become_replies(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let r = w
        .call(
            DATA_OBJ_OPEN_AN,
            &data_obj_inp(&format!("{HOME}/missing"), &[]),
        )
        .await;
    assert_eq!(r.int_info, USER_FILE_DOES_NOT_EXIST, "{}", r.error_msg);
    assert_eq!(
        w.call(DATA_OBJ_READ_AN, &opened(42, 10)).await.int_info,
        SYS_INTERNAL_ERR
    );
    let ticket = |op: &str| {
        format!("<ticketAdminInp_PI>\n<arg1>{op}</arg1>\n<arg2>t</arg2>\n<arg3></arg3>\n<arg4></arg4>\n<arg5></arg5>\n<arg6></arg6>\n</ticketAdminInp_PI>\n")
    };
    assert_eq!(
        w.call(TICKET_ADMIN_AN, &ticket("frobnicate"))
            .await
            .int_info,
        SYS_NOT_SUPPORTED
    );
    assert_eq!(
        w.call(TICKET_ADMIN_AN, &ticket("session")).await.int_info,
        CAT_TICKET_INVALID
    );
    // Still serving.
    let r = w.call(OBJ_STAT_AN, &data_obj_inp(HOME, &[])).await;
    assert_eq!(r.int_info, rods_core::irods::obj_type::COLL_OBJ_T);
    let mut open = None;
    for _ in 0..50 {
        let evs = audit_events(&e, 1).await;
        open = evs
            .into_iter()
            .find(|v| v["access"]["action"] == "data.open");
        if open.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        open.expect("open audited")["outcome"]["code"].as_i64(),
        Some(USER_FILE_DOES_NOT_EXIST as i64)
    );
}

/// C5: a database error inside a handler is answered, not a dropped connection.
#[sqlx::test(migrations = false)]
async fn wire_database_error_is_answered(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    e.state.pool.close().await;
    let r = w.call(OBJ_STAT_AN, &data_obj_inp(HOME, &[])).await;
    assert_eq!(r.int_info, CAT_SQL_ERR, "{}", r.error_msg);
    let r = w
        .call(COLL_CREATE_AN, &coll_inp(&format!("{HOME}/x"), &[]))
        .await;
    assert_eq!(r.int_info, CAT_SQL_ERR, "{}", r.error_msg);
}

/// C6: the audit event carries the reply's real outcome.
#[sqlx::test(migrations = false)]
async fn wire_audit_records_outcome(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ALICE, ALICE_PW).await;
    let r = w
        .call(COLL_CREATE_AN, &coll_inp(&format!("{HOME}/not-yours"), &[]))
        .await;
    assert_eq!(r.int_info, CAT_NO_ACCESS_PERMISSION);
    let r = w
        .call(COLL_CREATE_AN, &coll_inp("/tempZone/home/alice/mine", &[]))
        .await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    let evs = audit_events(&e, 3).await;
    let creates: Vec<_> = evs
        .iter()
        .filter(|v| v["access"]["action"] == "collection.create")
        .map(|v| {
            (
                v["outcome"]["status"].as_str().unwrap().to_string(),
                v["outcome"]["code"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        creates,
        vec![
            ("denied".to_string(), CAT_NO_ACCESS_PERMISSION as i64),
            ("ok".to_string(), 0)
        ]
    );
}

#[sqlx::test(migrations = false)]
async fn wire_coll_create_and_rm(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let deep = format!("{HOME}/w/x/y");
    let r = w.call(COLL_CREATE_AN, &coll_inp(&deep, &[])).await;
    assert_eq!(
        r.int_info, USER_FILE_DOES_NOT_EXIST,
        "parents need recursiveOpr"
    );
    let r = w
        .call(COLL_CREATE_AN, &coll_inp(&deep, &["recursiveOpr"]))
        .await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(coll_exists(&e.state.pool, &deep).await);
    let top = format!("{HOME}/w");
    let r = w.call(RM_COLL_AN, &coll_inp(&top, &[])).await;
    assert_eq!(r.int_info, CAT_COLLECTION_NOT_EMPTY);
    let r = w
        .call(RM_COLL_AN, &coll_inp(&top, &["recursiveOpr", "forceFlag"]))
        .await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(!coll_exists(&e.state.pool, &deep).await);
}

#[sqlx::test(migrations = false)]
async fn wire_rename_object(pool: PgPool) {
    let e = env(pool).await;
    let src = format!("{HOME}/a.txt");
    let dst = format!("{HOME}/b.txt");
    register(&e, &src).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let body = format!(
        "<DataObjCopyInp_PI>\n{}{}</DataObjCopyInp_PI>\n",
        data_obj_inp(&src, &[]),
        data_obj_inp(&dst, &[])
    );
    let r = w.call(DATA_OBJ_RENAME_AN, &body).await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(!obj_exists(&e.state.pool, &src).await);
    assert!(obj_exists(&e.state.pool, &dst).await);
    // Destination taken: CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, nothing moves.
    register(&e, &src).await;
    let r = w.call(DATA_OBJ_RENAME_AN, &body).await;
    assert_eq!(r.int_info, CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME);
    assert!(obj_exists(&e.state.pool, &src).await);
}

#[sqlx::test(migrations = false)]
async fn wire_unlink_to_trash(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/trash-me.txt");
    register(&e, &p).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let r = w.call(DATA_OBJ_UNLINK_AN, &data_obj_inp(&p, &[])).await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(!obj_exists(&e.state.pool, &p).await);
    assert!(
        exists(
            &e.state.pool,
            "SELECT 1 FROM data_objects WHERE name = $1",
            "trash-me.txt"
        )
        .await,
        "object should be in the trash"
    );
    let r = w.call(DATA_OBJ_UNLINK_AN, &data_obj_inp(&p, &[])).await;
    assert_eq!(r.int_info, CAT_NO_ROWS_FOUND);
}

#[sqlx::test(migrations = false)]
async fn wire_mod_avu(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let r = w
        .call(
            MOD_AVU_METADATA_AN,
            &mod_avu(["add", "-C", HOME, "k", "v", ""]),
        )
        .await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(
        exists(
            &e.state.pool,
            "SELECT 1 FROM avus WHERE attribute = $1",
            "k"
        )
        .await
    );
    let r = w
        .call(
            MOD_AVU_METADATA_AN,
            &mod_avu(["rm", "-C", HOME, "k", "v", ""]),
        )
        .await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    assert!(
        !exists(
            &e.state.pool,
            "SELECT 1 FROM avus WHERE attribute = $1",
            "k"
        )
        .await
    );
}

#[sqlx::test(migrations = false)]
async fn wire_mod_acl(pool: PgPool) {
    let e = env(pool).await;
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;
    let body = format!(
        "<modAccessControlInp_PI>\n<recursiveFlag>0</recursiveFlag>\n<accessLevel>read</accessLevel>\n\
         <userName>{ALICE}</userName>\n<zone>{ZONE}</zone>\n<path>{HOME}</path>\n</modAccessControlInp_PI>\n"
    );
    let r = w.call(MOD_ACCESS_CONTROL_AN, &body).await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    // alice can now stat rods' home over the wire.
    let mut wa = Wire::connect(&e.state, ALICE, ALICE_PW).await;
    let r = wa.call(OBJ_STAT_AN, &data_obj_inp(HOME, &[])).await;
    assert_eq!(
        r.int_info,
        rods_core::irods::obj_type::COLL_OBJ_T,
        "{}",
        r.error_msg
    );
}

// ---------------------------------------------------------------------------------------
// Internal RPC (rule engine microservices)
// ---------------------------------------------------------------------------------------

async fn msi(e: &Env, op: &str, params: serde_json::Value) -> (i32, serde_json::Value) {
    let r = internal_msi(
        State(e.state.clone()),
        None,
        e.admin.clone(),
        Json(InternalMsiReq {
            op: op.into(),
            params,
            as_admin: false,
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("{op}: {err}"));
    (r.0.status, r.0.data)
}

#[sqlx::test(migrations = false)]
async fn internal_get_obj_type(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/t.txt");
    register(&e, &p).await;
    assert_eq!(
        msi(&e, "get_obj_type", serde_json::json!({ "path": HOME }))
            .await
            .1["obj_type"],
        "-c"
    );
    assert_eq!(
        msi(&e, "get_obj_type", serde_json::json!({ "path": p }))
            .await
            .1["obj_type"],
        "-d"
    );
    let (st, _) = msi(
        &e,
        "get_obj_type",
        serde_json::json!({ "path": format!("{HOME}/nope") }),
    )
    .await;
    assert_eq!(st, USER_FILE_DOES_NOT_EXIST);
}

#[sqlx::test(migrations = false)]
async fn internal_coll_create(pool: PgPool) {
    let e = env(pool).await;
    let p = format!("{HOME}/i/j");
    let (st, _) = msi(
        &e,
        "coll_create",
        serde_json::json!({ "path": p, "recursive": true }),
    )
    .await;
    assert_eq!(st, 0);
    assert!(coll_exists(&e.state.pool, &p).await);
}

#[sqlx::test(migrations = false)]
async fn internal_mod_avu(pool: PgPool) {
    let e = env(pool).await;
    let avu = |action: &str| serde_json::json!({ "action": action, "obj_type": "-C", "target": HOME, "attr": "a", "val": "1", "unit": "" });
    assert_eq!(msi(&e, "mod_avu", avu("add")).await.0, 0);
    assert!(
        exists(
            &e.state.pool,
            "SELECT 1 FROM avus WHERE attribute = $1",
            "a"
        )
        .await
    );
    assert_eq!(msi(&e, "mod_avu", avu("rm")).await.0, 0);
    assert!(
        !exists(
            &e.state.pool,
            "SELECT 1 FROM avus WHERE attribute = $1",
            "a"
        )
        .await
    );
    // C7: an unknown action is an error, not a silent success.
    assert_eq!(
        msi(&e, "mod_avu", avu("frobnicate")).await.0,
        CAT_INVALID_ARGUMENT
    );
}

#[sqlx::test(migrations = false)]
async fn internal_atomic_metadata_rolls_back_unknown_operation(pool: PgPool) {
    let e = env(pool).await;
    let (st, _) = msi(
        &e,
        "atomic_apply_metadata",
        serde_json::json!({
            "entity_name": HOME,
            "entity_type": "collection",
            "operations": [
                { "operation": "add", "attribute": "x", "value": "1", "units": "" },
                { "operation": "bogus", "attribute": "y", "value": "2", "units": "" },
            ],
        }),
    )
    .await;
    assert_eq!(st, CAT_INVALID_ARGUMENT);
    assert!(
        !exists(
            &e.state.pool,
            "SELECT 1 FROM avus WHERE attribute = $1",
            "x"
        )
        .await
    );
}

/// C7: an unknown op must not answer status 0.
#[sqlx::test(migrations = false)]
async fn internal_unknown_op_is_an_error(pool: PgPool) {
    let e = env(pool).await;
    let (st, data) = msi(&e, "no_such_op", serde_json::json!({})).await;
    assert_eq!(st, SYS_NOT_SUPPORTED);
    assert!(data["error"].as_str().unwrap().contains("no_such_op"));
}

#[sqlx::test(migrations = false)]
async fn internal_set_acl_and_check_access(pool: PgPool) {
    let e = env(pool).await;
    let (st, _) = msi(
        &e,
        "set_acl",
        serde_json::json!({ "path": HOME, "principal": ALICE, "permission": "read", "recursive": false }),
    )
    .await;
    assert_eq!(st, 0);
    let alice = e.state.pool.clone();
    let has: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM acls a JOIN principals p ON p.principal_id = a.principal_id \
         JOIN collections c ON c.collection_id = a.target_id WHERE p.name = $1 AND c.path = $2)",
    )
    .bind(ALICE)
    .bind(HOME)
    .fetch_one(&alice)
    .await
    .unwrap();
    assert!(has);
}

#[sqlx::test(migrations = false)]
async fn internal_rename(pool: PgPool) {
    let e = env(pool).await;
    let src = format!("{HOME}/r1.txt");
    let dst = format!("{HOME}/r2.txt");
    register(&e, &src).await;
    let (st, _) = msi(&e, "rename", serde_json::json!({ "src": src, "dst": dst })).await;
    assert_eq!(st, 0);
    assert!(obj_exists(&e.state.pool, &dst).await);
    assert!(!obj_exists(&e.state.pool, &src).await);
}

#[sqlx::test(migrations = false)]
async fn internal_group_membership(pool: PgPool) {
    let e = env(pool).await;
    let sudo = |op: &str, params: serde_json::Value| {
        let e = &e;
        let op = op.to_string();
        async move {
            internal_msi(
                State(e.state.clone()),
                None,
                e.admin.clone(),
                Json(InternalMsiReq {
                    op,
                    params,
                    as_admin: true,
                }),
            )
            .await
            .unwrap()
            .0
            .status
        }
    };
    assert_eq!(
        sudo(
            "sudo_group_add",
            serde_json::json!({ "group_name": "research-x" })
        )
        .await,
        0
    );
    assert!(coll_exists(&e.state.pool, "/tempZone/home/research-x").await);
    assert_eq!(
        sudo(
            "sudo_group_member_add",
            serde_json::json!({ "group_name": "research-x", "user_name": ALICE })
        )
        .await,
        0
    );
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM principal_memberships m JOIN principals g ON g.principal_id = m.group_id \
         JOIN principals u ON u.principal_id = m.member_id WHERE g.name = $1 AND u.name = $2)",
    )
    .bind("research-x")
    .bind(ALICE)
    .fetch_one(&e.state.pool)
    .await
    .unwrap();
    assert!(member);
    assert_eq!(
        sudo("sudo_group_member_remove", serde_json::json!({ "group_name": "research-x", "user_name": format!("{ALICE}#{ZONE}") })).await,
        0
    );
    let members: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM principal_memberships m JOIN principals g ON g.principal_id = m.group_id WHERE g.name = $1",
    )
    .bind("research-x")
    .fetch_one(&e.state.pool)
    .await
    .unwrap();
    assert_eq!(members, 0);
    // A missing group or user is a no-op.
    assert_eq!(
        sudo(
            "sudo_group_member_add",
            serde_json::json!({ "group_name": "nope", "user_name": ALICE })
        )
        .await,
        0
    );
    assert_eq!(
        sudo(
            "sudo_group_remove",
            serde_json::json!({ "group_name": "research-x" })
        )
        .await,
        0
    );
    assert!(
        !exists(
            &e.state.pool,
            "SELECT 1 FROM principals WHERE name = $1",
            "research-x"
        )
        .await
    );

    assert_eq!(
        sudo(
            "sudo_user_add",
            serde_json::json!({ "user_name": format!("bob#{ZONE}") })
        )
        .await,
        0
    );
    assert!(
        exists(
            &e.state.pool,
            "SELECT 1 FROM principals WHERE name = $1 AND kind = 'user'",
            "bob"
        )
        .await
    );
    assert_eq!(
        sudo("sudo_user_add", serde_json::json!({ "user_name": "bob" })).await,
        0,
        "adding twice is fine"
    );
    assert_eq!(
        sudo(
            "sudo_user_remove",
            serde_json::json!({ "user_name": "bob" })
        )
        .await,
        0
    );
    assert_eq!(
        sudo(
            "sudo_user_remove",
            serde_json::json!({ "user_name": "bob" })
        )
        .await,
        CAT_INVALID_USER
    );

    assert_eq!(
        sudo("no_such_op", serde_json::json!({})).await,
        SYS_NOT_SUPPORTED
    );
}

#[sqlx::test(migrations = false)]
async fn internal_delay_exec_queues_the_rule(pool: PgPool) {
    let e = env(pool).await;
    let (st, data) = msi(
        &e,
        "delay_exec",
        serde_json::json!({
            "delay_spec": "<PLUSET>60s</PLUSET><EF>1h REPEAT 3 TIMES</EF>",
            "rule_body": "\n  myRule { writeLine('serverLog', 'x'); }\n",
        }),
    )
    .await;
    assert_eq!(st, 0);
    let id = data["rule_exec_id"].as_i64().expect("rule_exec_id");
    let (name, freq, user, wait): (String, String, String, f64) = sqlx::query_as(
        "SELECT rule_name, exe_frequency, user_name, EXTRACT(EPOCH FROM next_run_at - now())::float8 \
         FROM rule_exec WHERE rule_exec_id = $1",
    )
    .bind(id)
    .fetch_one(&e.state.pool)
    .await
    .unwrap();
    assert_eq!(
        (name.as_str(), freq.as_str(), user.as_str()),
        (
            "myRule { writeLine('serverLog', 'x'); }",
            "1h REPEAT 3 TIMES",
            ADMIN
        )
    );
    assert!((50.0..=61.0).contains(&wait), "next run in {wait}s");
}

// ---------------------------------------------------------------------------------------
// Byte transfers through the mover client (FakeMover)
// ---------------------------------------------------------------------------------------

/// The `(replica_id, replica_num)` pairs of an object's good replicas.
async fn good_replicas(pool: &PgPool, path: &str) -> Vec<(Uuid, i32)> {
    sqlx::query_as(
        "SELECT r.replica_id, r.replica_num FROM replicas r JOIN data_objects d ON d.object_id = r.object_id \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path || '/' || d.name = $1 AND r.status = 'good' ORDER BY r.replica_num",
    )
    .bind(path)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn second_resource(e: &Env) {
    let _resc = create_resource(
        State(e.state.clone()),
        e.admin.clone(),
        Json(CreateResourceRequest {
            name: "otherResc".into(),
            kind: "unixfilesystem".into(),
            mover_url: "http://127.0.0.1:10".into(),
            vault_path: "/tmp/rods-ctrl-db-test-vault2".into(),
        }),
    )
    .await
    .expect("create resource");
}

fn fake_loc(replica_id: Uuid) -> crate::mover::ReplicaLoc {
    crate::mover::ReplicaLoc {
        replica_id,
        physical_path: String::new(),
        mover_url: String::new(),
    }
}

#[sqlx::test(migrations = false)]
async fn replicate_and_trim_go_through_the_mover(pool: PgPool) {
    let e = env(pool).await;
    let path = format!("{HOME}/r.txt");
    register(&e, &path).await;
    second_resource(&e).await;
    let (src_rid, _) = good_replicas(&e.state.pool, &path).await[0];
    e.mover.put(&fake_loc(src_rid), b"hello");
    let claims = crate::authenticate(&e.admin, &e.state).unwrap();

    let resp = crate::ops::replica::replicate(
        &crate::ctx::OpCtx::from_http(&e.state, &claims),
        &rods_core::ReplicateRequest {
            logical_path: path.clone(),
            target_resource: Some("otherResc".into()),
        },
    )
    .await
    .expect("replicate");
    assert_eq!(resp.size_bytes, 5);
    assert_eq!(e.mover.get_id(resp.replica_id).unwrap(), b"hello");
    assert_eq!(good_replicas(&e.state.pool, &path).await.len(), 2);

    let trimmed = crate::ops::replica::trim(
        &crate::ctx::OpCtx::from_http(&e.state, &claims),
        &rods_core::TrimRequest {
            logical_path: path.clone(),
            resource_name: None,
            min_copies: Some(1),
        },
        None,
    )
    .await
    .expect("trim");
    assert_eq!(trimmed.trimmed_replicas, vec![resp.replica_num]);
    assert_eq!(e.mover.deleted(), vec![resp.replica_id]);
    assert_eq!(
        good_replicas(&e.state.pool, &path).await,
        vec![(src_rid, 0)]
    );

    // A trim whose file delete fails keeps the replica.
    crate::ops::replica::replicate(
        &crate::ctx::OpCtx::from_http(&e.state, &claims),
        &rods_core::ReplicateRequest {
            logical_path: path.clone(),
            target_resource: Some("otherResc".into()),
        },
    )
    .await
    .expect("replicate again");
    e.mover.fail_next("delete");
    let r = crate::ops::replica::trim(
        &crate::ctx::OpCtx::from_http(&e.state, &claims),
        &rods_core::TrimRequest {
            logical_path: path.clone(),
            resource_name: None,
            min_copies: Some(1),
        },
        None,
    )
    .await;
    assert_eq!(r.unwrap_err().http_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(good_replicas(&e.state.pool, &path).await.len(), 2);
}

#[sqlx::test(migrations = false)]
async fn replicate_checks_the_size_and_cleans_up(pool: PgPool) {
    let e = env(pool).await;
    let path = format!("{HOME}/r.txt");
    register(&e, &path).await;
    second_resource(&e).await;
    let (src_rid, _) = good_replicas(&e.state.pool, &path).await[0];
    // The catalog says 5 bytes; the stored file has 6.
    e.mover.put(&fake_loc(src_rid), b"hello!");
    let claims = crate::authenticate(&e.admin, &e.state).unwrap();
    let r = crate::ops::replica::replicate(
        &crate::ctx::OpCtx::from_http(&e.state, &claims),
        &rods_core::ReplicateRequest {
            logical_path: path.clone(),
            target_resource: Some("otherResc".into()),
        },
    )
    .await;
    let err = r.unwrap_err();
    assert_eq!(err.http_status(), StatusCode::BAD_GATEWAY);
    assert!(err.to_string().contains("byte count mismatch"), "{err}");
    // The new replica's row and file are gone.
    let replicas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM replicas")
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(replicas, 1);
    assert_eq!(e.mover.deleted().len(), 1);
}

#[sqlx::test(migrations = false)]
async fn internal_write_read_copy_and_checksum(pool: PgPool) {
    let e = env(pool).await;
    let path = format!("{HOME}/w.txt");
    // A resource for the new object; its bytes go to the fake mover.
    register(&e, &format!("{HOME}/seed.txt")).await;
    let (st, d) = msi(
        &e,
        "write_object",
        serde_json::json!({ "path": path, "content_b64": B64.encode(b"data!") }),
    )
    .await;
    assert_eq!((st, d["bytes_written"].as_u64()), (0, Some(5)), "{d}");
    let (st, d) = msi(
        &e,
        "read_object",
        serde_json::json!({ "path": path, "offset": 1, "length": 3 }),
    )
    .await;
    assert_eq!(st, 0, "{d}");
    assert_eq!(
        B64.decode(d["content_b64"].as_str().unwrap()).unwrap(),
        b"ata"
    );

    let copy = format!("{HOME}/w2.txt");
    let (st, d) = msi(
        &e,
        "copy_object",
        serde_json::json!({ "src": path, "dst": copy }),
    )
    .await;
    assert_eq!((st, d["bytes_written"].as_u64()), (0, Some(5)), "{d}");
    let (copy_rid, _) = good_replicas(&e.state.pool, &copy).await[0];
    assert_eq!(e.mover.get_id(copy_rid).unwrap(), b"data!");

    let (st, d) = msi(
        &e,
        "chksum_object",
        serde_json::json!({ "path": copy, "force": true }),
    )
    .await;
    assert_eq!(st, 0, "{d}");
    assert_eq!(
        d["checksum"],
        crate::mover::Written {
            bytes: 5,
            sha256_hex: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"data!")),
        }
        .irods_checksum()
    );

    // A failed write of a new object leaves neither a catalog entry nor a file.
    e.mover.fail_next("put_chunk");
    let failed = format!("{HOME}/fail.txt");
    let (st, _) = msi(
        &e,
        "write_object",
        serde_json::json!({ "path": failed, "content_b64": B64.encode(b"x") }),
    )
    .await;
    assert_eq!(st, SYS_INTERNAL_ERR);
    assert!(!obj_exists(&e.state.pool, &failed).await);
}

fn opened(fd: i32, len: usize) -> String {
    format!(
        "<OpenedDataObjInp_PI>\n<l1descInx>{fd}</l1descInx>\n<len>{len}</len>\n<whence>0</whence>\n<oprType>0</oprType>\n\
         <offset>0</offset>\n<bytesWritten>0</bytesWritten>\n{}</OpenedDataObjInp_PI>\n",
        kvp(&[])
    )
}

#[sqlx::test(migrations = false)]
async fn wire_create_write_close_read(pool: PgPool) {
    let e = env(pool).await;
    register(&e, &format!("{HOME}/seed.txt")).await; // a resource for new replicas
    let path = format!("{HOME}/put.txt");
    let mut w = Wire::connect(&e.state, ADMIN, ADMIN_PW).await;

    let fd = w
        .call(DATA_OBJ_CREATE_AN, &data_obj_inp(&path, &[]))
        .await
        .int_info;
    assert!(fd >= 3, "create: {fd}");
    let r = w.call_bs(DATA_OBJ_WRITE_AN, &opened(fd, 5), b"hello").await;
    assert_eq!(r.int_info, 5, "{}", r.error_msg);
    let r = w.call(DATA_OBJ_CLOSE_AN, &opened(fd, 0)).await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    let (rid, _) = good_replicas(&e.state.pool, &path).await[0];
    assert_eq!(e.mover.get_id(rid).unwrap(), b"hello");
    let (size, sum): (i64, Option<String>) =
        sqlx::query_as("SELECT size_bytes, checksum FROM replicas WHERE replica_id = $1")
            .bind(rid)
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
    assert_eq!(size, 5);
    assert!(sum.unwrap().starts_with("sha2:"));

    let fd = w
        .call(DATA_OBJ_OPEN_AN, &data_obj_inp(&path, &[]))
        .await
        .int_info;
    assert!(fd >= 3, "open: {fd}");
    let r = w.call(DATA_OBJ_READ_AN, &opened(fd, 100)).await;
    assert_eq!(
        (r.int_info, r.bs.as_slice()),
        (5, &b"hello"[..]),
        "{}",
        r.error_msg
    );
    assert_eq!(w.call(DATA_OBJ_CLOSE_AN, &opened(fd, 0)).await.int_info, 0);

    // icp: the bytes copied by the mover, a good replica committed; never onto itself.
    let copy_inp = |src: &str, dst: &str| {
        format!(
            "<DataObjCopyInp_PI>\n{}{}</DataObjCopyInp_PI>\n",
            data_obj_inp(src, &[]),
            data_obj_inp(dst, &[])
        )
    };
    let dst = format!("{HOME}/copied.txt");
    let r = w.call(DATA_OBJ_COPY_AN, &copy_inp(&path, &dst)).await;
    assert_eq!(r.int_info, 0, "{}", r.error_msg);
    let (crid, _) = good_replicas(&e.state.pool, &dst).await[0];
    assert_eq!(e.mover.get_id(crid).unwrap(), b"hello");
    assert!(
        w.call(DATA_OBJ_COPY_AN, &copy_inp(&path, &path))
            .await
            .int_info
            < 0
    );
    assert_eq!(
        e.mover.get_id(rid).unwrap(),
        b"hello",
        "the source is untouched"
    );

    // A write the mover refuses fails the close and leaves the replica stale.
    let fd = w
        .call(DATA_OBJ_CREATE_AN, &data_obj_inp(&path, &[]))
        .await
        .int_info;
    assert!(fd >= 3, "create again: {fd}");
    e.mover.fail_next("put_chunk");
    w.call_bs(DATA_OBJ_WRITE_AN, &opened(fd, 1), b"x").await;
    let r = w.call(DATA_OBJ_CLOSE_AN, &opened(fd, 0)).await;
    assert_eq!(r.int_info, SYS_INTERNAL_ERR);
    assert!(good_replicas(&e.state.pool, &path).await.is_empty());
}

// ---------------------------------------------------------------------------------------
// HTTP upload and copy on the write lifecycle
// ---------------------------------------------------------------------------------------

/// `initiate_upload`, the client's bytes to the (fake) mover, a signed receipt and
/// `complete_upload`. Returns the new replica's id.
async fn http_put(e: &Env, path: &str, data: &[u8], force: bool) -> Result<Uuid, ApiErrorT> {
    let Json(up) = crate::http::transfers::initiate_upload(
        State(e.state.clone()),
        e.admin.clone(),
        Json(rods_core::InitiateUploadRequest {
            logical_path: path.into(),
            resource_name: None,
            size_bytes: data.len() as u64,
            force,
        }),
    )
    .await?;
    e.mover.put(&fake_loc(up.replica_id), data);
    let receipt = rods_core::CommitReceipt {
        replica_id: up.replica_id,
        physical_path: String::new(),
        bytes_written: data.len() as u64,
        sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data)),
        exp: chrono::Utc::now().timestamp() + 60,
    };
    let signed_receipt = rods_core::sign_payload(&receipt, &e.mover_sk).unwrap();
    crate::http::transfers::complete_upload(
        State(e.state.clone()),
        e.admin.clone(),
        Json(rods_core::CompleteUploadRequest { signed_receipt }),
    )
    .await?;
    Ok(up.replica_id)
}

type ApiErrorT = crate::ApiError;

async fn replica_statuses(pool: &PgPool, path: &str) -> Vec<(i32, rods_core::ReplicaStatus)> {
    sqlx::query_as(
        "SELECT r.replica_num, r.status FROM replicas r JOIN data_objects d ON d.object_id = r.object_id \
         JOIN collections c ON c.collection_id = d.collection_id \
         WHERE c.path || '/' || d.name = $1 ORDER BY r.replica_num",
    )
    .bind(path)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = false)]
async fn http_upload_new_and_overwrite(pool: PgPool) {
    use rods_core::ReplicaStatus::*;
    let e = env(pool).await;
    register(&e, &format!("{HOME}/seed.txt")).await; // a resource for new replicas
    let path = format!("{HOME}/up.txt");

    let first = http_put(&e, &path, b"hello", false).await.expect("upload");
    let (checksum, physical): (Option<String>, String) =
        sqlx::query_as("SELECT checksum, physical_path FROM replicas WHERE replica_id = $1")
            .bind(first)
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
    // The HTTP API stores iRODS-form checksums and physical paths without the zone, like
    // the wire.
    let hex = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"hello"));
    assert_eq!(checksum.unwrap(), crate::mover::sha2_irods_from_hex(&hex));
    assert_eq!(
        physical,
        format!("{}/up.txt", HOME.trim_start_matches(&format!("/{ZONE}/")))
    );
    assert_eq!(
        replica_statuses(&e.state.pool, &path).await,
        vec![(0, Good)]
    );
    let outbox: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM outbox_events WHERE topic = 'object.put'")
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
    assert_eq!(outbox, 1);

    // Without force an existing object is a conflict; with it the replica is rewritten in
    // place (decision D1).
    let err = http_put(&e, &path, b"again", false).await.unwrap_err();
    assert_eq!(err.0, StatusCode::CONFLICT, "{}", err.1);
    http_put(&e, &path, b"again", true)
        .await
        .expect("overwrite");
    assert_eq!(
        replica_statuses(&e.state.pool, &path).await,
        vec![(0, Good)]
    );
    let (rid, _) = good_replicas(&e.state.pool, &path).await[0];
    assert_eq!(rid, first, "the same replica");
    assert_eq!(e.mover.get_id(rid).unwrap(), b"again");

    // While an upload is in flight the object is locked against another one.
    let Json(_) = crate::http::transfers::initiate_upload(
        State(e.state.clone()),
        e.admin.clone(),
        Json(rods_core::InitiateUploadRequest {
            logical_path: path.clone(),
            resource_name: None,
            size_bytes: 1,
            force: true,
        }),
    )
    .await
    .expect("initiate");
    let err = http_put(&e, &path, b"x", true).await.unwrap_err();
    assert_eq!(err.0, StatusCode::LOCKED, "{}", err.1);
}

#[sqlx::test(migrations = false)]
async fn http_copy_commits_or_cleans_up(pool: PgPool) {
    use rods_core::ReplicaStatus::*;
    let e = env(pool).await;
    register(&e, &format!("{HOME}/seed.txt")).await;
    let src = format!("{HOME}/src.txt");
    http_put(&e, &src, b"hello", false).await.expect("upload");
    let copy = |dst: String, force: bool| {
        let e = &e;
        let src = src.clone();
        async move {
            crate::http::transfers::copy_object_endpoint(
                State(e.state.clone()),
                e.admin.clone(),
                Json(crate::http::transfers::CopyObjectRequest {
                    src_path: src,
                    dst_path: dst,
                    resource_name: None,
                    force,
                }),
            )
            .await
        }
    };

    let dst = format!("{HOME}/dst.txt");
    let Json(out) = copy(dst.clone(), false).await.expect("copy");
    assert_eq!(out["bytes"], 5);
    let (rid, _) = good_replicas(&e.state.pool, &dst).await[0];
    assert_eq!(e.mover.get_id(rid).unwrap(), b"hello");

    // A failed copy onto a new name leaves no object; onto an existing one (force), the
    // replica it was rewriting is stale, as in iRODS.
    e.mover.fail_next("copy");
    let fresh = format!("{HOME}/fresh.txt");
    assert_eq!(
        copy(fresh.clone(), false).await.unwrap_err().0,
        StatusCode::BAD_GATEWAY
    );
    assert!(!obj_exists(&e.state.pool, &fresh).await);
    e.mover.fail_next("copy");
    assert_eq!(
        copy(dst.clone(), true).await.unwrap_err().0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        replica_statuses(&e.state.pool, &dst).await,
        vec![(0, Stale)]
    );
}
