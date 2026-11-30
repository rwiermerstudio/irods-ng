//! Fast internal HTTP RPC endpoints on rods-ctrl used by the Stock Yoda Rule Engine
//! for GenQuery1 and all iRODS / UU / Sudo microservices.
//!
//! `POST /v1/internal/msi` takes `{op, params, as_admin}`. [`Msi`] is the typed form of
//! `op` + `params`; each arm hands over to `ops/` (or `catalog/` for the admin calls) in
//! [`data`], [`meta`] or [`admin`]. Parameters are read leniently, as the rule engine has
//! always relied on: a missing or mistyped field takes its default instead of failing the
//! call. An unknown op answers `SYS_NOT_SUPPORTED`.

mod admin;
mod data;
mod genquery;
mod meta;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::irods::err;
use rods_core::SessionClaims;
use serde::{Deserialize, Serialize};

use crate::{authenticate, ApiError, AppState};

pub use genquery::internal_genquery1;

/// Set exclusively by the `internal_uds` listener after verifying Linux `SO_PEERCRED` UID.
#[derive(Debug, Clone, Copy)]
pub struct UdsPeerTrusted(pub bool);

fn is_internal_privileged(
    state: &AppState,
    headers: &HeaderMap,
    claims: &SessionClaims,
    uds_trusted: Option<axum::Extension<UdsPeerTrusted>>,
) -> bool {
    if claims.is_admin {
        return true;
    }
    if uds_trusted.map(|axum::Extension(t)| t.0).unwrap_or(false) {
        return true;
    }
    let Some(ref expected) = state.internal_secret else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    headers
        .get("x-rods-internal-secret")
        .and_then(|v| v.to_str().ok())
        .map(|got| rods_core::ct_eq(got.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

#[derive(Deserialize)]
pub struct InternalMsiReq {
    pub op: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub as_admin: bool,
}

#[derive(Serialize)]
pub struct InternalMsiResp {
    pub status: i32,
    pub data: serde_json::Value,
}

type Reply = Result<Json<InternalMsiResp>, ApiError>;

/// A reply with `status` (0 or an iRODS error code) and `data`.
fn reply(status: i32, data: serde_json::Value) -> Reply {
    Ok(Json(InternalMsiResp { status, data }))
}

/// Status 0 with no data.
fn done() -> Reply {
    reply(0, serde_json::json!({}))
}

/// Lenient field readers: a missing field takes the `#[serde(default)]`, a field of the
/// wrong type the same default, so no known op fails to parse.
mod lenient {
    use serde::{Deserialize, Deserializer};
    use serde_json::Value;

    pub fn string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Ok(Value::deserialize(d)?.as_str().unwrap_or("").to_string())
    }
    pub fn bool_or_false<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        Ok(Value::deserialize(d)?.as_bool().unwrap_or(false))
    }
    pub fn bool_or_true<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        Ok(Value::deserialize(d)?.as_bool().unwrap_or(true))
    }
    pub fn yes() -> bool {
        true
    }
    pub fn u64_or_zero<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        Ok(Value::deserialize(d)?.as_u64().unwrap_or(0))
    }
    pub fn opt_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Ok(Value::deserialize(d)?.as_u64())
    }
    pub fn array<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Value>, D::Error> {
        Ok(match Value::deserialize(d)? {
            Value::Array(a) => a,
            _ => Vec::new(),
        })
    }
}

// Params of each op. Every field is read leniently (see `lenient`).

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PathP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SrcDst {
    #[serde(default, deserialize_with = "lenient::string")]
    pub src: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub dst: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct CheckAccessP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub permission: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SetAclP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub permission: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub principal: String,
    #[serde(default, deserialize_with = "lenient::bool_or_false")]
    pub recursive: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ModAvuP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub action: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub attr: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub val: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub unit: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub obj_type: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub target: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AtomicMetaP {
    #[serde(default, deserialize_with = "lenient::array")]
    pub operations: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "lenient::string")]
    pub entity_type: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub entity_name: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct CollCreateP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default = "lenient::yes", deserialize_with = "lenient::bool_or_true")]
    pub recursive: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadObjectP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default, deserialize_with = "lenient::u64_or_zero")]
    pub offset: u64,
    #[serde(default, deserialize_with = "lenient::opt_u64")]
    pub length: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct WriteObjectP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub content_b64: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ChksumP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub path: String,
    #[serde(default, deserialize_with = "lenient::bool_or_false")]
    pub force: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct GroupP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub group_name: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct MemberP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub group_name: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub user_name: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct UserP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub user_name: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct DelayExecP {
    #[serde(default, deserialize_with = "lenient::string")]
    pub delay_spec: String,
    #[serde(default, deserialize_with = "lenient::string")]
    pub rule_body: String,
}

/// One internal RPC call: `op` with its `params`.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", content = "params", rename_all = "snake_case")]
pub(crate) enum Msi {
    GetObjType(PathP),
    ObjStat(PathP),
    CheckAccess(CheckAccessP),
    SetAcl(SetAclP),
    ModAvu(ModAvuP),
    AtomicApplyMetadata(AtomicMetaP),
    CollCreate(CollCreateP),
    RmColl(PathP),
    ReadObject(ReadObjectP),
    WriteObject(WriteObjectP),
    CopyObject(SrcDst),
    ChksumObject(ChksumP),
    UnlinkObject(PathP),
    Rename(SrcDst),
    SudoGroupAdd(GroupP),
    SudoGroupRemove(GroupP),
    SudoGroupMemberAdd(MemberP),
    SudoGroupMemberRemove(MemberP),
    SudoUserAdd(UserP),
    SudoUserRemove(UserP),
    VaultStat(PathP),
    VaultChecksum(PathP),
    VaultDirList(PathP),
    DelayExec(DelayExecP),
}

impl Msi {
    /// The typed call for `op`, or `None` for an op this server does not know. Params
    /// that are not a JSON object read as `{}`.
    pub(crate) fn parse(op: &str, params: serde_json::Value) -> Option<Msi> {
        let params = if params.is_object() {
            params
        } else {
            serde_json::json!({})
        };
        match serde_json::from_value(serde_json::json!({ "op": op, "params": params })) {
            Ok(m) => Some(m),
            Err(e) => {
                tracing::debug!(op, error = %e, "internal msi op not recognised");
                None
            }
        }
    }
}

tokio::task_local! {
    /// The PEP depth of the internal RPC request being served.
    static PEP_DEPTH: u8;
}

/// The PEP depth the ops of this request run at (1 outside a request).
fn pep_depth() -> u8 {
    PEP_DEPTH.try_with(|d| *d).unwrap_or(1)
}

pub async fn internal_msi(
    State(state): State<AppState>,
    uds_trusted: Option<axum::Extension<UdsPeerTrusted>>,
    headers: HeaderMap,
    Json(req): Json<InternalMsiReq>,
) -> Reply {
    let mut claims = authenticate(&headers, &state)?;
    // This handler is also mounted on the public HTTP router. There it serves only admins
    // and callers holding the internal secret; the rule engine normally comes in over the
    // UDS (SO_PEERCRED). A plain user token must not reach the microservices directly.
    if !is_internal_privileged(&state, &headers, &claims, uds_trusted) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "internal RPC requires admin, the rule-engine socket or the internal secret".into(),
        ));
    }
    if req.as_admin {
        claims.is_admin = true;
    }
    let Some(msi) = Msi::parse(&req.op, req.params) else {
        // A typo in the rule engine must not look like success.
        tracing::warn!(op = %req.op, "unknown internal msi op");
        return reply(
            err::SYS_NOT_SUPPORTED,
            serde_json::json!({ "error": format!("unknown op: {:?}", req.op) }),
        );
    };
    // The PEP depth of the rule that calls back (the rule engine sends it once nested).
    let depth = headers
        .get("x-rods-pep-depth")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(1);
    // Every operation below acts as `claims` (the rule's client user unless elevated) and
    // checks its permissions; a denial is err::CAT_NO_ACCESS_PERMISSION, as on iRODS.
    match PEP_DEPTH.scope(depth, dispatch(&state, &claims, msi)).await {
        Err(ApiError(StatusCode::FORBIDDEN, msg)) => reply(
            err::CAT_NO_ACCESS_PERMISSION,
            serde_json::json!({ "error": msg }),
        ),
        other => other,
    }
}

async fn dispatch(state: &AppState, claims: &SessionClaims, msi: Msi) -> Reply {
    use admin::VaultOp;
    match msi {
        Msi::GetObjType(p) => data::get_obj_type(state, &p.path).await,
        Msi::ObjStat(p) => data::obj_stat(state, claims, &p.path).await,
        Msi::CheckAccess(p) => data::check_access(state, claims, p).await,
        Msi::SetAcl(p) => meta::set_acl(state, claims, p).await,
        Msi::ModAvu(p) => meta::mod_avu(state, claims, p).await,
        Msi::AtomicApplyMetadata(p) => meta::atomic_apply_metadata(state, claims, p).await,
        Msi::CollCreate(p) => data::coll_create(state, claims, &p.path, p.recursive).await,
        Msi::RmColl(p) => data::rm_coll(state, claims, &p.path).await,
        Msi::ReadObject(p) => data::read_object(state, claims, p).await,
        Msi::WriteObject(p) => data::write_object(state, claims, p).await,
        Msi::CopyObject(p) => data::copy_object(state, claims, p).await,
        Msi::ChksumObject(p) => data::chksum_object(state, claims, p).await,
        Msi::UnlinkObject(p) => data::unlink_object(state, claims, &p.path).await,
        Msi::Rename(p) => data::rename(state, claims, p).await,
        Msi::SudoGroupAdd(p) => admin::group_add(state, claims, &p.group_name).await,
        Msi::SudoGroupRemove(p) => admin::group_remove(state, &p.group_name).await,
        Msi::SudoGroupMemberAdd(p) => admin::group_member(state, p, true).await,
        Msi::SudoGroupMemberRemove(p) => admin::group_member(state, p, false).await,
        Msi::SudoUserAdd(p) => admin::user_add(state, &p.user_name).await,
        Msi::SudoUserRemove(p) => admin::user_remove(state, &p.user_name).await,
        Msi::VaultStat(p) => admin::vault(state, claims, VaultOp::Stat, &p.path).await,
        Msi::VaultChecksum(p) => admin::vault(state, claims, VaultOp::Checksum, &p.path).await,
        Msi::VaultDirList(p) => admin::vault(state, claims, VaultOp::DirList, &p.path).await,
        Msi::DelayExec(p) => admin::delay_exec(state, claims, p).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OPS: &[&str] = &[
        "get_obj_type",
        "obj_stat",
        "check_access",
        "set_acl",
        "mod_avu",
        "atomic_apply_metadata",
        "coll_create",
        "rm_coll",
        "read_object",
        "write_object",
        "copy_object",
        "chksum_object",
        "unlink_object",
        "rename",
        "sudo_group_add",
        "sudo_group_remove",
        "sudo_group_member_add",
        "sudo_group_member_remove",
        "sudo_user_add",
        "sudo_user_remove",
        "vault_stat",
        "vault_checksum",
        "vault_dir_list",
        "delay_exec",
    ];

    #[test]
    fn every_known_op_parses_whatever_its_params() {
        let junk = json!({
            "path": 7, "permission": null, "recursive": "yes", "offset": -1, "length": "x",
            "operations": {}, "content_b64": [], "force": 1, "user_name": false,
        });
        for op in OPS {
            for params in [json!(null), json!({}), json!("text"), junk.clone()] {
                assert!(
                    Msi::parse(op, params.clone()).is_some(),
                    "{op} with {params}"
                );
            }
        }
        assert!(Msi::parse("no_such_op", json!({})).is_none());
        assert!(
            Msi::parse("GetObjType", json!({})).is_none(),
            "op names are snake_case"
        );
    }

    #[test]
    fn params_take_their_defaults() {
        let Some(Msi::CollCreate(p)) = Msi::parse("coll_create", json!({ "path": "/z/a" })) else {
            panic!()
        };
        assert_eq!((p.path.as_str(), p.recursive), ("/z/a", true));
        let Some(Msi::CollCreate(p)) = Msi::parse("coll_create", json!({ "recursive": "no" }))
        else {
            panic!()
        };
        assert_eq!((p.path.as_str(), p.recursive), ("", true));
        let Some(Msi::CollCreate(p)) = Msi::parse("coll_create", json!({ "recursive": false }))
        else {
            panic!()
        };
        assert!(!p.recursive);
        let Some(Msi::ReadObject(p)) =
            Msi::parse("read_object", json!({ "offset": 5, "length": 9 }))
        else {
            panic!()
        };
        assert_eq!((p.offset, p.length), (5, Some(9)));
        let Some(Msi::SetAcl(p)) =
            Msi::parse("set_acl", json!({ "permission": "own", "recursive": true }))
        else {
            panic!()
        };
        assert_eq!(
            (p.permission.as_str(), p.principal.as_str(), p.recursive),
            ("own", "", true)
        );
        let Some(Msi::AtomicApplyMetadata(p)) =
            Msi::parse("atomic_apply_metadata", json!({ "operations": [{}, 3] }))
        else {
            panic!()
        };
        assert_eq!(p.operations.len(), 2);
    }
}
