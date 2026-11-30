//! Resource administration: `iadmin mkresc / modresc / rmresc / addchildtoresc /
//! rmchildfromresc` and `POST|PATCH|DELETE /v1/resources`. Admin only.

use std::collections::HashSet;

use rods_core::{normalize_mover_url, RebalanceResponse, ResourceInfo};
use uuid::Uuid;

use crate::catalog::resources::{self as cat, Field, ResourceRow};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::resc::{
    collect_descendant_leaves, is_coordinating_kind, is_leaf_kind, load_all_resources,
    would_create_cycle,
};

fn require_admin(ctx: &OpCtx<'_>) -> Result<(), OpError> {
    if ctx.claims.is_admin {
        Ok(())
    } else {
        Err(OpError::Denied("admin required".into()))
    }
}

fn not_found(what: &str, name: &str) -> OpError {
    OpError::NotFound(format!("{what} {name}"))
}

fn info(r: ResourceRow) -> ResourceInfo {
    ResourceInfo {
        resource_id: r.resource_id,
        name: r.name,
        kind: r.kind,
        mover_url: r.mover_url,
        vault_path: r.vault_path,
        status: r.status,
        parent_id: r.parent_id,
        parent_name: r.parent_name,
    }
}

/// Every resource, by name (any authenticated user may list them).
pub(crate) async fn list(ctx: &OpCtx<'_>) -> Result<Vec<ResourceInfo>, OpError> {
    let rows = cat::list(&mut *ctx.state.pool.acquire().await?).await?;
    Ok(rows.into_iter().map(info).collect())
}

pub(crate) struct CreateReq<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub mover_url: &'a str,
    pub vault_path: &'a str,
}

/// A new `up` resource without a parent. Coordinating kinds get no mover or vault.
pub(crate) async fn create(ctx: &OpCtx<'_>, req: CreateReq<'_>) -> Result<ResourceInfo, OpError> {
    require_admin(ctx)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(OpError::Invalid("resource name must not be empty".into()));
    }
    let kind = req.kind.trim().to_ascii_lowercase();
    if !is_leaf_kind(&kind) && !is_coordinating_kind(&kind) {
        return Err(OpError::Invalid(format!(
            "unsupported resource kind '{kind}'"
        )));
    }
    let (mover_url, vault_path) = if is_coordinating_kind(&kind) {
        (String::new(), String::new())
    } else {
        (
            normalize_mover_url(req.mover_url),
            req.vault_path.trim().to_string(),
        )
    };
    let mut c = ctx.state.pool.acquire().await?;
    if cat::find_id(&mut c, name).await?.is_some() {
        return Err(OpError::AlreadyExists(format!("resource '{name}'")));
    }
    let id = Uuid::new_v4();
    cat::insert(&mut c, id, name, &kind, &mover_url, &vault_path).await?;
    ctx.state.resc_cache.invalidate().await;
    Ok(ResourceInfo {
        resource_id: id,
        name: name.to_string(),
        kind,
        mover_url,
        vault_path,
        status: "up".into(),
        parent_id: None,
        parent_name: None,
    })
}

/// Change one property (`iadmin modresc NAME FIELD VALUE`). `rebalance` rebalances the
/// resource as `rods`, as it always has.
pub(crate) async fn modify(
    ctx: &OpCtx<'_>,
    name: &str,
    field: &str,
    value: &str,
) -> Result<ResourceInfo, OpError> {
    require_admin(ctx)?;
    let name = name.trim();
    let mut c = ctx.state.pool.acquire().await?;
    let mut r = cat::find(&mut c, name)
        .await?
        .ok_or_else(|| not_found("resource", name))?;
    let id = r.resource_id;
    match field.trim().to_ascii_lowercase().as_str() {
        "status" => {
            let st = value.trim().to_ascii_lowercase();
            if st != "up" && st != "down" {
                return Err(OpError::Invalid(format!(
                    "invalid resource status '{st}' (expected 'up' or 'down')"
                )));
            }
            cat::set(&mut c, id, Field::Status, &st).await?;
            r.status = st;
        }
        "host" | "mover_url" => {
            let url = normalize_mover_url(value);
            cat::set(&mut c, id, Field::MoverUrl, &url).await?;
            r.mover_url = url;
        }
        "path" | "vault_path" => {
            let vp = value.trim().to_string();
            cat::set(&mut c, id, Field::VaultPath, &vp).await?;
            r.vault_path = vp;
        }
        "type" | "kind" => {
            let k = value.trim().to_ascii_lowercase();
            if !is_leaf_kind(&k) && !is_coordinating_kind(&k) {
                return Err(OpError::Invalid(format!("unsupported resource kind '{k}'")));
            }
            cat::set(&mut c, id, Field::Kind, &k).await?;
            r.kind = k;
        }
        "name" => {
            let candidate = value.trim();
            if candidate.is_empty() {
                return Err(OpError::Invalid(
                    "new resource name must not be empty".into(),
                ));
            }
            if cat::name_taken(&mut c, candidate, id).await? {
                return Err(OpError::AlreadyExists(format!("resource '{candidate}'")));
            }
            cat::set(&mut c, id, Field::Name, candidate).await?;
            r.name = candidate.to_string();
        }
        "context" => {
            // The mover URL can also come in an iRODS context string ("mover_url=http://...").
            for pair in value.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    if k.trim().eq_ignore_ascii_case("mover_url") {
                        let url = normalize_mover_url(v);
                        cat::set(&mut c, id, Field::MoverUrl, &url).await?;
                        r.mover_url = url;
                    }
                }
            }
        }
        "rebalance" => {
            drop(c);
            rebalance(ctx, &r.name, "rods").await?;
        }
        other => {
            return Err(OpError::Invalid(format!(
                "unsupported resource field '{other}' (expected status|host|mover_url|path|vault_path|type|kind|name|context|rebalance)"
            )));
        }
    }
    ctx.state.resc_cache.invalidate().await;
    Ok(info(r))
}

/// iRODS 5.1 rebalance: every object with a good replica under `name` is replicated to each
/// active descendant leaf that lacks one. Failures are counted and reported, not fatal.
pub(crate) async fn rebalance(
    ctx: &OpCtx<'_>,
    name: &str,
    actor: &str,
) -> Result<RebalanceResponse, OpError> {
    require_admin(ctx)?;
    let state = ctx.state;
    let nodes = load_all_resources(&state.pool).await?;
    let root = nodes
        .values()
        .find(|n| n.name == name)
        .ok_or_else(|| not_found("resource", name))?;
    let mut leaves = Vec::new();
    collect_descendant_leaves(&nodes, root.resource_id, &mut HashSet::new(), &mut leaves);
    let mut summary = RebalanceResponse {
        resource_name: root.name.clone(),
        replicated: 0,
        failed: 0,
        errors: Vec::new(),
    };
    if leaves.len() < 2 {
        return Ok(summary);
    }
    let leaf_ids: Vec<Uuid> = leaves.iter().map(|l| l.resource_id).collect();
    let objects =
        cat::objects_with_good_replicas(&mut *state.pool.acquire().await?, &leaf_ids).await?;
    for oid in objects {
        for leaf in &leaves {
            match super::replica::replicate_to_leaf(state, oid, leaf, actor, false).await {
                Ok(Some(_)) => summary.replicated += 1,
                Ok(None) => {}
                Err(e) => {
                    summary.failed += 1;
                    summary.errors.push(format!("{oid} -> {}: {e}", leaf.name));
                }
            }
        }
    }
    Ok(summary)
}

/// Remove a resource that has no children and holds no replicas.
pub(crate) async fn delete(ctx: &OpCtx<'_>, name: &str) -> Result<(), OpError> {
    require_admin(ctx)?;
    let name = name.trim();
    let mut c = ctx.state.pool.acquire().await?;
    let id = cat::find_id(&mut c, name)
        .await?
        .ok_or_else(|| not_found("resource", name))?;
    let children = cat::child_count(&mut c, id).await?;
    if children > 0 {
        return Err(OpError::Conflict(format!(
            "resource '{name}' still has {children} child resource(s)"
        )));
    }
    let replicas = cat::replica_count(&mut c, id).await?;
    if replicas > 0 {
        return Err(OpError::Conflict(format!(
            "resource '{name}' is not empty ({replicas} replica(s) remain)"
        )));
    }
    cat::delete(&mut c, id).await?;
    ctx.state.resc_cache.invalidate().await;
    Ok(())
}

/// Attach `child` (which has no parent yet) to the coordinating resource `parent`.
pub(crate) async fn add_child(ctx: &OpCtx<'_>, parent: &str, child: &str) -> Result<(), OpError> {
    require_admin(ctx)?;
    let nodes = load_all_resources(&ctx.state.pool).await?;
    let p = nodes
        .values()
        .find(|n| n.name == parent)
        .ok_or_else(|| not_found("parent resource", parent))?;
    let ch = nodes
        .values()
        .find(|n| n.name == child)
        .ok_or_else(|| not_found("child resource", child))?;
    if p.resource_id == ch.resource_id {
        return Err(OpError::Invalid(
            "a resource cannot be its own parent".into(),
        ));
    }
    if !is_coordinating_kind(&p.kind) {
        return Err(OpError::Invalid(format!(
            "parent resource '{}' has kind '{}' which cannot have children",
            p.name, p.kind
        )));
    }
    if ch.parent_id.is_some() {
        return Err(OpError::Conflict(format!(
            "child resource '{}' already has a parent",
            ch.name
        )));
    }
    if p.kind == "passthru" && nodes.values().any(|n| n.parent_id == Some(p.resource_id)) {
        return Err(OpError::Conflict(format!(
            "passthru resource '{}' can have at most one child",
            p.name
        )));
    }
    if would_create_cycle(&nodes, p.resource_id, ch.resource_id) {
        return Err(OpError::Invalid(
            "adding this child would create a cycle in the resource hierarchy".into(),
        ));
    }
    cat::set_parent(
        &mut *ctx.state.pool.acquire().await?,
        ch.resource_id,
        Some(p.resource_id),
    )
    .await?;
    ctx.state.resc_cache.invalidate().await;
    Ok(())
}

/// Detach `child` from its direct parent `parent`.
pub(crate) async fn remove_child(
    ctx: &OpCtx<'_>,
    parent: &str,
    child: &str,
) -> Result<(), OpError> {
    require_admin(ctx)?;
    let nodes = load_all_resources(&ctx.state.pool).await?;
    let p = nodes
        .values()
        .find(|n| n.name == parent)
        .ok_or_else(|| not_found("parent resource", parent))?;
    let ch = nodes
        .values()
        .find(|n| n.name == child)
        .ok_or_else(|| not_found("child resource", child))?;
    if ch.parent_id != Some(p.resource_id) {
        return Err(OpError::Invalid(format!(
            "resource '{}' is not a direct child of '{}'",
            ch.name, p.name
        )));
    }
    cat::set_parent(&mut *ctx.state.pool.acquire().await?, ch.resource_id, None).await?;
    ctx.state.resc_cache.invalidate().await;
    Ok(())
}
