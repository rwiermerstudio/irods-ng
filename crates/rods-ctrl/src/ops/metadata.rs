//! `metadata::apply` (`imeta`, `POST`/`DELETE /v1/avus`, msiModAVUMetadata /
//! msi_atomic_apply_metadata_operations).

use rods_core::{PermissionLevel, TargetKind};
use uuid::Uuid;

use super::require_permission;
use crate::catalog::{self, avus, collections, objects, principals, resources};
use crate::ctx::OpCtx;
use crate::error::{code, OpError};
use crate::path::LogicalPath;
use crate::pep::PepId;

/// What carries the AVUs.
pub(crate) enum AvuTarget {
    Object(LogicalPath),
    Collection(LogicalPath),
    /// A collection if there is one, else a data object.
    Path(LogicalPath),
    /// A user or group: `name` in `zone`, or the first principal called `name`.
    Principal {
        name: String,
        zone: Option<String>,
    },
    Resource(String),
}

pub(crate) enum AvuOp {
    Add {
        attr: String,
        value: String,
        unit: String,
    },
    /// Replace every AVU with this attribute by this one.
    Set {
        attr: String,
        value: String,
        unit: String,
    },
    /// Remove the matching AVUs; `None` matches any value or unit. With `like`, the three
    /// are SQL `LIKE` patterns.
    Remove {
        attr: String,
        value: Option<String>,
        unit: Option<String>,
        like: bool,
    },
    /// Change one AVU in place; `CAT_SUCCESS_BUT_WITH_NO_INFO` if there is none.
    Modify {
        attr: String,
        value: String,
        unit: String,
        new: (String, String, String),
    },
}

impl AvuOp {
    fn attr(&self) -> &str {
        match self {
            AvuOp::Add { attr, .. }
            | AvuOp::Set { attr, .. }
            | AvuOp::Remove { attr, .. }
            | AvuOp::Modify { attr, .. } => attr,
        }
    }

    fn need(&self) -> PermissionLevel {
        match self {
            AvuOp::Add { .. } => PermissionLevel::CreateMetadata,
            AvuOp::Set { .. } | AvuOp::Modify { .. } => PermissionLevel::ModifyMetadata,
            AvuOp::Remove { .. } => PermissionLevel::DeleteMetadata,
        }
    }

    /// Attributes this op may have touched.
    fn attrs(&self) -> Vec<&str> {
        match self {
            AvuOp::Modify { attr, new, .. } => vec![attr, &new.0],
            other => vec![other.attr()],
        }
    }
}

/// How the client named the operation and target, for the AVU PEPs (`imeta add -d …`).
#[derive(Default)]
pub(crate) struct AvuPepNames {
    pub option: String,
    pub target_type: String,
    pub target: String,
}

pub(crate) struct ApplyReq {
    pub target: AvuTarget,
    pub ops: Vec<AvuOp>,
    pub pep: AvuPepNames,
}

/// Apply `ops` to one target, in order and in one transaction. A data object or collection
/// needs the highest metadata permission the ops need (create, modify or delete); AVUs on
/// users and resources are rodsadmin-only. After the commit, AVU observers hear which
/// attributes changed.
pub(crate) async fn apply(ctx: &OpCtx<'_>, req: ApplyReq) -> Result<(), OpError> {
    let names = if req.pep.option.is_empty() {
        pep_names(ctx, &req).await?
    } else {
        req.pep
    };
    let fill = |p: &mut crate::pep::PepContext| {
        p.option = names.option.clone();
        p.target_type = names.target_type.clone();
        p.obj_path = names.target.clone();
        if let Some(op) = req.ops.first() {
            let (v, u) = match op {
                AvuOp::Add { value, unit, .. }
                | AvuOp::Set { value, unit, .. }
                | AvuOp::Modify { value, unit, .. } => (value.clone(), unit.clone()),
                AvuOp::Remove { value, unit, .. } => (
                    value.clone().unwrap_or_default(),
                    unit.clone().unwrap_or_default(),
                ),
            };
            p.attr = op.attr().to_string();
            p.val = v;
            p.unit = u;
        }
    };
    ctx.pre(PepId::AcPreProcForModifyAVUMetadata, fill).await?;

    let mut tx = ctx.state.pool.begin().await?;
    let (kind, id) = resolve(&mut tx, &req.target)
        .await?
        .ok_or_else(|| OpError::NotFound("metadata target".into()))?;
    let need = req
        .ops
        .iter()
        .map(AvuOp::need)
        .max()
        .unwrap_or(PermissionLevel::CreateMetadata);
    match kind.parse::<TargetKind>() {
        Ok(k) => require_permission(ctx, &mut tx, k, id, need).await?,
        Err(_) if ctx.claims.is_admin => {}
        Err(_) => {
            return Err(OpError::Denied(format!(
                "metadata on a {kind} requires rodsadmin"
            )))
        }
    }
    for op in &req.ops {
        match op {
            AvuOp::Add { attr, value, unit } => {
                avus::add(&mut tx, kind, id, attr, value, unit).await?
            }
            AvuOp::Set { attr, value, unit } => {
                avus::remove_attr(&mut tx, kind, id, attr).await?;
                avus::add(&mut tx, kind, id, attr, value, unit).await?;
            }
            AvuOp::Remove {
                attr,
                value,
                unit,
                like,
            } => {
                avus::remove(
                    &mut tx,
                    kind,
                    id,
                    attr,
                    value.as_deref(),
                    unit.as_deref(),
                    *like,
                )
                .await?
            }
            AvuOp::Modify {
                attr,
                value,
                unit,
                new,
            } => {
                let n = avus::modify(
                    &mut tx,
                    kind,
                    id,
                    (attr, value, unit),
                    (&new.0, &new.1, &new.2),
                )
                .await?;
                if n == 0 {
                    return Err(OpError::irods(
                        code::CAT_SUCCESS_BUT_WITH_NO_INFO,
                        "no matching AVU",
                    ));
                }
            }
        }
    }
    tx.commit().await?;

    let attrs: Vec<&str> = req.ops.iter().flat_map(AvuOp::attrs).collect();
    ctx.state.pep.avus_changed(&ctx.state.pool, &attrs).await;
    ctx.post(PepId::AcPostProcForModifyAVUMetadata, fill).await;
    Ok(())
}

/// The `imeta` names of a request that came without them (HTTP, the internal RPC), so that
/// the AVU PEPs see what iRODS would pass: `add`/`set`/`rm`/`mod`, `-d`/`-C`/`-u`/`-R`.
async fn pep_names(ctx: &OpCtx<'_>, req: &ApplyReq) -> Result<AvuPepNames, OpError> {
    let option = match req.ops.first() {
        Some(AvuOp::Add { .. }) | None => "add",
        Some(AvuOp::Set { .. }) => "set",
        Some(AvuOp::Remove { like: false, .. }) => "rm",
        Some(AvuOp::Remove { like: true, .. }) => "rmw",
        Some(AvuOp::Modify { .. }) => "mod",
    };
    let (target_type, target) = match &req.target {
        AvuTarget::Object(p) => ("-d", p.to_string()),
        AvuTarget::Collection(p) => ("-C", p.to_string()),
        AvuTarget::Path(p) => {
            let mut c = ctx.state.pool.acquire().await?;
            let coll = collections::find_id(&mut c, p).await?.is_some();
            (if coll { "-C" } else { "-d" }, p.to_string())
        }
        AvuTarget::Principal { name, .. } => ("-u", name.clone()),
        AvuTarget::Resource(name) => ("-R", name.clone()),
    };
    Ok(AvuPepNames {
        option: option.into(),
        target_type: target_type.into(),
        target,
    })
}

async fn resolve(
    c: &mut sqlx::PgConnection,
    t: &AvuTarget,
) -> Result<Option<(&'static str, Uuid)>, OpError> {
    Ok(match t {
        AvuTarget::Object(p) => objects::find_by_path(c, p).await?.map(|o| ("object", o.id)),
        AvuTarget::Collection(p) => collections::find_id(c, p)
            .await?
            .map(|id| ("collection", id)),
        AvuTarget::Path(p) => catalog::resolve(c, p)
            .await?
            .map(|t| (t.kind_str(), t.id())),
        AvuTarget::Principal {
            name,
            zone: Some(z),
        } => principals::find_id(c, name, z)
            .await?
            .map(|id| ("principal", id)),
        AvuTarget::Principal { name, zone: None } => principals::find_id_any_zone(c, name)
            .await?
            .map(|id| ("principal", id)),
        AvuTarget::Resource(name) => resources::find_id(c, name)
            .await?
            .map(|id| ("resource", id)),
    })
}
