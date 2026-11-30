//! `acl::set` (`ichmod`, `POST /v1/acls`, msiSetACL / msiSudoObjAclSet).

use rods_core::{PermissionLevel, TargetKind};

use super::require_permission;
use crate::catalog::{self, acls, collections, principals, Target};
use crate::ctx::{OpCtx, PrincipalZone};
use crate::error::{code, OpError};
use crate::path::LogicalPath;
use crate::pep::PepId;

pub(crate) enum AclChange {
    /// Grant `level` to the principal `name` or `name#zone`; `Null` revokes.
    Level { principal: String, level: PermissionLevel },
    /// Set (`inherit`) or clear (`noinherit`) a collection's inheritance flag.
    Inherit(bool),
}

pub(crate) struct SetAclReq {
    pub path: LogicalPath,
    pub change: AclChange,
    /// On a collection: the collections below it and every data object in them too.
    pub recursive: bool,
    /// The access level as the client wrote it, for the pre-PEP.
    pub access_level: String,
}

/// Change an ACL. The caller needs `own` on the target, and on everything a recursive grant
/// touches; a recursive inheritance change checks the collections below only under
/// `Profile::inherit_checks_subtree`. All rows change in one transaction.
pub(crate) async fn set(ctx: &OpCtx<'_>, req: SetAclReq) -> Result<(), OpError> {
    let (user, zone) = match &req.change {
        AclChange::Level { principal, .. } => match principal.split_once('#') {
            Some((n, z)) => (n.to_string(), z.to_string()),
            None => (principal.clone(), String::new()),
        },
        AclChange::Inherit(_) => (String::new(), String::new()),
    };
    ctx.pre(PepId::ApiModAccessControlPre, |p| {
        p.access_level = req.access_level.clone();
        p.target_user = user;
        p.target_zone = zone;
        p.recursive = req.recursive;
        p.path = req.path.to_string();
        p.obj_path = req.path.to_string();
    })
    .await?;

    let mut c = ctx.state.pool.acquire().await?;
    let target = catalog::resolve::require(&mut c, &req.path).await?;
    let kind = match target {
        Target::Collection(_) => TargetKind::Collection,
        Target::Object(_) => TargetKind::Object,
    };
    let subtree = req.recursive && kind == TargetKind::Collection;
    match req.change {
        AclChange::Inherit(on) => {
            if kind != TargetKind::Collection {
                return Err(OpError::Invalid("inherit/noinherit can only be applied to collections".into()));
            }
            require_permission(ctx, &mut c, kind, target.id(), PermissionLevel::Own).await?;
            if subtree && ctx.profile.inherit_checks_subtree && !ctx.claims.is_admin {
                for id in collections::descendant_ids(&mut c, &req.path).await? {
                    require_permission(ctx, &mut c, TargetKind::Collection, id, PermissionLevel::Own).await?;
                }
            }
            collections::set_inheritance(&mut c, &req.path, req.recursive, on).await?;
        }
        AclChange::Level { principal, level } => {
            require_permission(ctx, &mut c, kind, target.id(), PermissionLevel::Own).await?;
            let pid = match ctx.profile.principal_zone {
                PrincipalZone::Given => {
                    let (name, zone) = match principal.split_once('#') {
                        Some((n, z)) if !n.is_empty() && !z.is_empty() => (n.trim(), z.trim()),
                        _ => (principal.trim(), ctx.claims.zone_name.as_str()),
                    };
                    principals::find_id(&mut c, name, zone).await?
                }
                PrincipalZone::Any => {
                    principals::find_id_any_zone(&mut c, principal.split('#').next().unwrap_or_default()).await?
                }
            }
            .ok_or_else(|| OpError::irods(code::CAT_INVALID_USER, format!("principal not found: {principal}")))?;
            if subtree && !ctx.claims.is_admin {
                for id in collections::descendant_ids(&mut c, &req.path).await? {
                    require_permission(ctx, &mut c, TargetKind::Collection, id, PermissionLevel::Own).await?;
                }
                for id in acls::subtree_object_ids(&mut c, &req.path).await? {
                    require_permission(ctx, &mut c, TargetKind::Object, id, PermissionLevel::Own).await?;
                }
            }
            if subtree {
                acls::set_subtree(&mut c, &req.path, pid, level).await?;
            } else {
                acls::set(&mut c, kind, target.id(), pid, level).await?;
            }
        }
    }
    Ok(())
}
