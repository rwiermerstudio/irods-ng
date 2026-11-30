//! ACLs and AVUs: msiSetACL / msiSudoObjAclSet, msiModAVUMetadata and
//! msi_atomic_apply_metadata_operations.

use rods_core::irods::err;
use rods_core::{PermissionLevel, SessionClaims};
use serde_json::json;

use super::{done, reply, AtomicMetaP, ModAvuP, Reply, SetAclP};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::ops::metadata::{ApplyReq, AvuOp, AvuTarget};
use crate::path::LogicalPath;
use crate::{ops, AppState};

pub(super) async fn set_acl(state: &AppState, claims: &SessionClaims, p: SetAclP) -> Reply {
    use ops::acl::{AclChange, SetAclReq};
    let not_found = || {
        reply(
            err::USER_FILE_DOES_NOT_EXIST,
            json!({ "error": "path not found" }),
        )
    };
    let Ok(path) = LogicalPath::parse(&p.path) else {
        return not_found();
    };
    // inherit/noinherit name no principal (msiSudoObjAclSet passes ""). An unknown level
    // revokes, as it always has here.
    let change = match p.permission.as_str() {
        "inherit" => AclChange::Inherit(true),
        "noinherit" => AclChange::Inherit(false),
        _ => AclChange::Level {
            principal: p.principal,
            level: p
                .permission
                .parse::<PermissionLevel>()
                .unwrap_or(PermissionLevel::Null),
        },
    };
    let ctx = OpCtx::from_internal(state, claims, claims.is_admin, super::pep_depth());
    match ops::acl::set(
        &ctx,
        SetAclReq {
            path,
            change,
            recursive: p.recursive,
            access_level: p.permission,
        },
    )
    .await
    {
        Ok(()) => done(),
        Err(OpError::NotFound(_) | OpError::Invalid(_)) => not_found(),
        Err(e) if e.irods_code() == err::CAT_INVALID_USER => reply(
            err::CAT_INVALID_USER,
            json!({ "error": "principal not found" }),
        ),
        Err(e) => Err(e.into()),
    }
}

pub(super) async fn mod_avu(state: &AppState, claims: &SessionClaims, p: ModAvuP) -> Reply {
    let ModAvuP {
        action,
        attr,
        val: value,
        unit,
        obj_type,
        target,
    } = p;
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
    let op = match action.as_str() {
        "add" | "adda" => AvuOp::Add { attr, value, unit },
        "set" => AvuOp::Set { attr, value, unit },
        "rm" | "rmi" => AvuOp::Remove {
            attr,
            value: opt(&value),
            unit: opt(&unit),
            like: false,
        },
        other => {
            return reply(
                err::CAT_INVALID_ARGUMENT,
                json!({ "error": format!("unsupported mod_avu action: {other:?}") }),
            );
        }
    };
    apply(
        state,
        claims,
        &obj_type,
        &target,
        vec![op],
        "target not found",
    )
    .await
}

pub(super) async fn atomic_apply_metadata(
    state: &AppState,
    claims: &SessionClaims,
    p: AtomicMetaP,
) -> Reply {
    let mut ops = Vec::with_capacity(p.operations.len());
    for item in &p.operations {
        let f = |k: &str| {
            item.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let (attr, value, unit) = (f("attribute"), f("value"), f("units"));
        ops.push(match f("operation").as_str() {
            "add" => AvuOp::Add { attr, value, unit },
            "remove" => AvuOp::Remove {
                attr,
                value: Some(value),
                unit: Some(unit),
                like: false,
            },
            other => {
                return reply(
                    err::CAT_INVALID_ARGUMENT,
                    json!({ "error": format!("unsupported metadata operation: {other:?}") }),
                );
            }
        });
    }
    apply(
        state,
        claims,
        &p.entity_type,
        &p.entity_name,
        ops,
        "entity not found",
    )
    .await
}

/// Apply `ops` to `target`, whose kind `kind_flag` gives as an imeta flag (`-d`, `-C`,
/// `-u`, `-R`) or a word; anything else is a path of either kind.
async fn apply(
    state: &AppState,
    claims: &SessionClaims,
    kind_flag: &str,
    target: &str,
    ops: Vec<AvuOp>,
    missing: &str,
) -> Reply {
    let t = target.trim_end_matches('/');
    let path = LogicalPath::parse(t);
    let target = match (kind_flag, path) {
        ("-d" | "-D" | "data_object" | "object", Ok(p)) => Some(AvuTarget::Object(p)),
        ("-C" | "-c" | "collection", Ok(p)) => Some(AvuTarget::Collection(p)),
        ("-u" | "-U" | "user" | "principal", _) => Some(AvuTarget::Principal {
            name: t.split('#').next().unwrap_or(t).to_string(),
            zone: None,
        }),
        ("-R" | "-r" | "resource", _) => Some(AvuTarget::Resource(t.to_string())),
        ("-d" | "-D" | "data_object" | "object" | "-C" | "-c" | "collection", Err(_)) => None,
        (_, Ok(p)) => Some(AvuTarget::Path(p)),
        (_, Err(_)) => None,
    };
    let not_found = || reply(err::USER_FILE_DOES_NOT_EXIST, json!({ "error": missing }));
    let Some(target) = target else {
        return not_found();
    };
    let ctx = OpCtx::from_internal(state, claims, claims.is_admin, super::pep_depth());
    match ops::metadata::apply(
        &ctx,
        ApplyReq {
            target,
            ops,
            pep: Default::default(),
        },
    )
    .await
    {
        Ok(()) => done(),
        Err(OpError::NotFound(_)) => not_found(),
        Err(e) => Err(e.into()),
    }
}
