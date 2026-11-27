use std::collections::{HashMap, HashSet};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rand::seq::SliceRandom;
use rods_core::ResourceChildRequest;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{authenticate, ApiError, AppState};

#[derive(Debug, Clone)]
pub(crate) struct RescNode {
    pub resource_id: Uuid,
    pub name: String,
    pub kind: String,
    pub parent_id: Option<Uuid>,
    pub mover_url: String,
    pub status: String,
}

pub(crate) fn is_coordinating_kind(kind: &str) -> bool {
    matches!(kind, "passthru" | "random" | "replication")
}

pub(crate) fn is_leaf_kind(kind: &str) -> bool {
    matches!(
        kind,
        "posix"
            | "unixfilesystem"
            | "s3"
            | "gcs"
            | "azblob"
            | "azdls"
            | "azfile"
            | "swift"
            | "sftp"
            | "webdav"
            | "ftp"
            | "webhdfs"
            | "oss"
            | "b2"
            | "memory"
    )
}

pub(crate) async fn load_all_resources(pool: &PgPool) -> Result<HashMap<Uuid, RescNode>, ApiError> {
    let rows = sqlx::query(
        "SELECT resource_id, name, kind, parent_id, mover_url, status \
         FROM resources",
    )
    .fetch_all(pool)
    .await?;

    let mut map = HashMap::with_capacity(rows.len());
    for r in rows {
        let node = RescNode {
            resource_id: r.get("resource_id"),
            name: r.get("name"),
            kind: r.get("kind"),
            parent_id: r.get("parent_id"),
            mover_url: r.get("mover_url"),
            status: r.get("status"),
        };
        map.insert(node.resource_id, node);
    }
    Ok(map)
}

/// In-memory cache of the resource hierarchy to avoid querying PostgreSQL on every
/// upload, download, and replication. Invalidated automatically on resource mutations.
#[derive(Clone, Default)]
pub(crate) struct RescCache {
    inner: std::sync::Arc<tokio::sync::RwLock<Option<HashMap<Uuid, RescNode>>>>,
}

impl RescCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get_or_load(&self, pool: &PgPool) -> Result<HashMap<Uuid, RescNode>, ApiError> {
        if let Some(cached) = self.inner.read().await.as_ref() {
            return Ok(cached.clone());
        }
        let fresh = load_all_resources(pool).await?;
        let mut guard = self.inner.write().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    pub async fn invalidate(&self) {
        let mut guard = self.inner.write().await;
        *guard = None;
    }
}

/// Returns true if setting `child_id.parent_id = Some(parent_id)` would form a cycle.
pub(crate) fn would_create_cycle(
    nodes: &HashMap<Uuid, RescNode>,
    parent_id: Uuid,
    child_id: Uuid,
) -> bool {
    if parent_id == child_id {
        return true;
    }
    let mut cur = Some(parent_id);
    let mut seen = HashSet::new();
    while let Some(id) = cur {
        if id == child_id {
            return true;
        }
        if !seen.insert(id) {
            return true;
        }
        cur = nodes.get(&id).and_then(|n| n.parent_id);
    }
    false
}

fn children_sorted<'a>(nodes: &'a HashMap<Uuid, RescNode>, parent_id: Uuid) -> Vec<&'a RescNode> {
    let mut kids: Vec<&RescNode> = nodes
        .values()
        .filter(|n| n.parent_id == Some(parent_id))
        .collect();
    kids.sort_by(|a, b| a.name.cmp(&b.name));
    kids
}

/// Recursively resolve a resource node to a single `'up'` leaf storage resource for upload.
pub(crate) fn resolve_upload_leaf_in_tree(
    nodes: &HashMap<Uuid, RescNode>,
    root_id: Uuid,
    visited: &mut HashSet<Uuid>,
) -> Option<RescNode> {
    if !visited.insert(root_id) {
        return None;
    }
    let node = nodes.get(&root_id)?;
    if node.status != "up" {
        return None;
    }

    match node.kind.as_str() {
        k if is_leaf_kind(k) => Some(node.clone()),
        "passthru" => {
            for child in children_sorted(nodes, root_id) {
                if child.status == "up" {
                    let mut branch_visited = visited.clone();
                    if let Some(leaf) =
                        resolve_upload_leaf_in_tree(nodes, child.resource_id, &mut branch_visited)
                    {
                        return Some(leaf);
                    }
                }
            }
            None
        }
        "random" => {
            let mut candidates = Vec::new();
            for child in children_sorted(nodes, root_id) {
                if child.status == "up" {
                    let mut branch_visited = visited.clone();
                    if let Some(leaf) =
                        resolve_upload_leaf_in_tree(nodes, child.resource_id, &mut branch_visited)
                    {
                        candidates.push(leaf);
                    }
                }
            }
            let mut rng = rand::thread_rng();
            candidates.choose(&mut rng).cloned()
        }
        "replication" => {
            for child in children_sorted(nodes, root_id) {
                if child.status == "up" {
                    let mut branch_visited = visited.clone();
                    if let Some(leaf) =
                        resolve_upload_leaf_in_tree(nodes, child.resource_id, &mut branch_visited)
                    {
                        return Some(leaf);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Collect all `'up'` descendant leaf storage resources under `root_id` (deduplicated).
pub(crate) fn collect_descendant_leaves(
    nodes: &HashMap<Uuid, RescNode>,
    root_id: Uuid,
    visited: &mut HashSet<Uuid>,
    out: &mut Vec<RescNode>,
) {
    if !visited.insert(root_id) {
        return;
    }
    let Some(node) = nodes.get(&root_id) else {
        return;
    };
    if node.status != "up" {
        return;
    }
    if is_leaf_kind(&node.kind) {
        if !out.iter().any(|existing| existing.resource_id == node.resource_id) {
            out.push(node.clone());
        }
        return;
    }
    for child in children_sorted(nodes, root_id) {
        collect_descendant_leaves(nodes, child.resource_id, visited, out);
    }
}

/// Resolve replication targets for a single sibling branch under a `replication` ancestor.
/// Nested `replication`/`passthru` nodes fan out across their `'up'` children; other nodes
/// (`posix`, `s3`, `random`) resolve to a single `'up'` leaf via `resolve_upload_leaf_in_tree`.
fn collect_branch_replication_targets(
    nodes: &HashMap<Uuid, RescNode>,
    root_id: Uuid,
    visited: &mut HashSet<Uuid>,
    out: &mut Vec<RescNode>,
) {
    let Some(node) = nodes.get(&root_id) else {
        return;
    };
    if node.status != "up" {
        return;
    }

    match node.kind.as_str() {
        "replication" | "passthru" => {
            if !visited.insert(root_id) {
                return;
            }
            for child in children_sorted(nodes, root_id) {
                if child.status == "up" {
                    let mut branch_visited = visited.clone();
                    collect_branch_replication_targets(
                        nodes,
                        child.resource_id,
                        &mut branch_visited,
                        out,
                    );
                }
            }
        }
        _ => {
            let mut branch_visited = visited.clone();
            if let Some(leaf) = resolve_upload_leaf_in_tree(nodes, root_id, &mut branch_visited) {
                if !out
                    .iter()
                    .any(|existing| existing.resource_id == leaf.resource_id)
                {
                    out.push(leaf);
                }
            }
        }
    }
}

/// Walk `parent_id` ancestors of `committed_leaf_id`; for any `'up'` ancestor with
/// `kind == "replication"`, resolve one replication target leaf per sibling child branch
/// (excluding the child branch from which `committed_leaf_id` ascended).
pub(crate) fn find_replication_siblings(
    nodes: &HashMap<Uuid, RescNode>,
    committed_leaf_id: Uuid,
) -> Vec<RescNode> {
    let mut targets = Vec::new();
    let mut seen_ancestors = HashSet::new();
    let mut prev_id = committed_leaf_id;
    let mut cur = nodes.get(&committed_leaf_id).and_then(|n| n.parent_id);

    while let Some(anc_id) = cur {
        if !seen_ancestors.insert(anc_id) {
            break;
        }
        let Some(anc) = nodes.get(&anc_id) else {
            break;
        };
        if anc.kind == "replication" && anc.status == "up" {
            for child in children_sorted(nodes, anc_id) {
                if child.resource_id == prev_id || child.status != "up" {
                    continue;
                }
                let mut visited = HashSet::new();
                visited.insert(anc_id);
                let mut branch_leaves = Vec::new();
                collect_branch_replication_targets(
                    nodes,
                    child.resource_id,
                    &mut visited,
                    &mut branch_leaves,
                );
                for leaf in branch_leaves {
                    if leaf.resource_id != committed_leaf_id
                        && !targets
                            .iter()
                            .any(|t: &RescNode| t.resource_id == leaf.resource_id)
                    {
                        targets.push(leaf);
                    }
                }
            }
        }
        prev_id = anc_id;
        cur = anc.parent_id;
    }
    targets
}

/// Resolve an optional resource name into an active `'up'` leaf storage resource for upload.
pub(crate) async fn resolve_upload_leaf(
    state: &AppState,
    resource_name: Option<&str>,
) -> Result<RescNode, ApiError> {
    let nodes = state.resc_cache.get_or_load(&state.pool).await?;

    if let Some(name) = resource_name {
        let root = nodes
            .values()
            .find(|n| n.name == name)
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("resource not found: {name}")))?;
        let mut visited = HashSet::new();
        return resolve_upload_leaf_in_tree(&nodes, root.resource_id, &mut visited).ok_or_else(
            || {
                ApiError(
                    StatusCode::BAD_REQUEST,
                    format!("no active leaf storage resource under '{name}'"),
                )
            },
        );
    }

    // Prefer top-level 'up' resources first (sorted by name), then fall back to any 'up' leaf.
    let mut roots: Vec<&RescNode> = nodes
        .values()
        .filter(|n| n.parent_id.is_none() && n.status == "up")
        .collect();
    roots.sort_by(|a, b| a.name.cmp(&b.name));
    for r in roots {
        let mut visited = HashSet::new();
        if let Some(leaf) = resolve_upload_leaf_in_tree(&nodes, r.resource_id, &mut visited) {
            return Ok(leaf);
        }
    }

    let mut leaves: Vec<&RescNode> = nodes
        .values()
        .filter(|n| is_leaf_kind(&n.kind) && n.status == "up")
        .collect();
    leaves.sort_by(|a, b| a.name.cmp(&b.name));
    leaves.into_iter().next().cloned().ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "no active storage resource found".into(),
        )
    })
}

/// Resolve a named resource into `(root_kind, descendant_leaf_ids)` for download / trim.
pub(crate) async fn resolve_descendant_leaves(
    state: &AppState,
    resource_name: &str,
) -> Result<(String, Vec<Uuid>), ApiError> {
    let nodes = state.resc_cache.get_or_load(&state.pool).await?;
    let root = nodes
        .values()
        .find(|n| n.name == resource_name)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("resource not found: {resource_name}"),
            )
        })?;
    let mut visited = HashSet::new();
    let mut leaves = Vec::new();
    collect_descendant_leaves(&nodes, root.resource_id, &mut visited, &mut leaves);
    let ids = leaves.into_iter().map(|l| l.resource_id).collect();
    Ok((root.kind.clone(), ids))
}

/// Find sibling leaf resources that should receive automatic replication fan-out
/// after a replica is committed on `committed_resource_id`.
pub(crate) async fn find_replication_targets(
    state: &AppState,
    committed_resource_id: Uuid,
) -> Result<Vec<RescNode>, ApiError> {
    let nodes = state.resc_cache.get_or_load(&state.pool).await?;
    Ok(find_replication_siblings(&nodes, committed_resource_id))
}

/// `POST /v1/resources/children` (admin-only) — attach a child resource to a coordinating parent.
pub(crate) async fn add_child_to_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResourceChildRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }

    let nodes = load_all_resources(&state.pool).await?;
    let parent = nodes
        .values()
        .find(|n| n.name == req.parent_name)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("parent resource not found: {}", req.parent_name),
            )
        })?;
    let child = nodes
        .values()
        .find(|n| n.name == req.child_name)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("child resource not found: {}", req.child_name),
            )
        })?;

    if parent.resource_id == child.resource_id {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "a resource cannot be its own parent".into(),
        ));
    }
    if !is_coordinating_kind(&parent.kind) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "parent resource '{}' has kind '{}' which cannot have children",
                parent.name, parent.kind
            ),
        ));
    }
    if child.parent_id.is_some() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("child resource '{}' already has a parent", child.name),
        ));
    }
    if parent.kind == "passthru" {
        let existing_children = nodes
            .values()
            .filter(|n| n.parent_id == Some(parent.resource_id))
            .count();
        if existing_children > 0 {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!(
                    "passthru resource '{}' can have at most one child",
                    parent.name
                ),
            ));
        }
    }
    if would_create_cycle(&nodes, parent.resource_id, child.resource_id) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "adding this child would create a cycle in the resource hierarchy".into(),
        ));
    }

    sqlx::query("UPDATE resources SET parent_id = $1 WHERE resource_id = $2")
        .bind(parent.resource_id)
        .bind(child.resource_id)
        .execute(&state.pool)
        .await?;
    state.resc_cache.invalidate().await;

    Ok(StatusCode::OK)
}

/// `DELETE /v1/resources/children` (admin-only) — detach a child resource from its parent.
pub(crate) async fn remove_child_from_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResourceChildRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }

    let nodes = load_all_resources(&state.pool).await?;
    let parent = nodes
        .values()
        .find(|n| n.name == req.parent_name)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("parent resource not found: {}", req.parent_name),
            )
        })?;
    let child = nodes
        .values()
        .find(|n| n.name == req.child_name)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("child resource not found: {}", req.child_name),
            )
        })?;

    if child.parent_id != Some(parent.resource_id) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "resource '{}' is not a direct child of '{}'",
                child.name, parent.name
            ),
        ));
    }

    sqlx::query("UPDATE resources SET parent_id = NULL WHERE resource_id = $1")
        .bind(child.resource_id)
        .execute(&state.pool)
        .await?;
    state.resc_cache.invalidate().await;

    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(name: &str, kind: &str, parent_id: Option<Uuid>, status: &str) -> RescNode {
        RescNode {
            resource_id: Uuid::new_v4(),
            name: name.into(),
            kind: kind.into(),
            parent_id,
            mover_url: if is_leaf_kind(kind) {
                format!("http://{name}:8443")
            } else {
                String::new()
            },
            status: status.into(),
        }
    }

    #[test]
    fn cycle_detection_catches_direct_and_indirect_cycles() {
        let a = mk_node("a", "replication", None, "up");
        let b = mk_node("b", "passthru", Some(a.resource_id), "up");
        let c = mk_node("c", "random", Some(b.resource_id), "up");
        let mut map = HashMap::new();
        map.insert(a.resource_id, a.clone());
        map.insert(b.resource_id, b.clone());
        map.insert(c.resource_id, c.clone());

        assert!(would_create_cycle(&map, a.resource_id, a.resource_id));
        assert!(would_create_cycle(&map, c.resource_id, a.resource_id));
        assert!(would_create_cycle(&map, b.resource_id, a.resource_id));
        assert!(!would_create_cycle(&map, a.resource_id, c.resource_id));
    }

    #[test]
    fn passthru_random_and_replication_resolution_and_siblings() {
        let repl = mk_node("repl_root", "replication", None, "up");
        let pt = mk_node("pt_left", "passthru", Some(repl.resource_id), "up");
        let leaf1 = mk_node("leaf1", "posix", Some(pt.resource_id), "up");
        let leaf2 = mk_node("leaf2", "posix", Some(repl.resource_id), "up");
        let leaf_down = mk_node("leaf_down", "posix", Some(repl.resource_id), "down");

        let mut map = HashMap::new();
        for n in [&repl, &pt, &leaf1, &leaf2, &leaf_down] {
            map.insert(n.resource_id, n.clone());
        }

        // Upload to replication resolves to first sorted child branch (leaf2 vs pt_left -> leaf2 comes before pt_left)
        let mut visited = HashSet::new();
        let chosen = resolve_upload_leaf_in_tree(&map, repl.resource_id, &mut visited).unwrap();
        assert_eq!(chosen.resource_id, leaf2.resource_id);

        // Passthru resolves to leaf1
        let mut visited = HashSet::new();
        let pt_leaf = resolve_upload_leaf_in_tree(&map, pt.resource_id, &mut visited).unwrap();
        assert_eq!(pt_leaf.resource_id, leaf1.resource_id);

        // Descendant leaves excludes down leaf
        let mut visited = HashSet::new();
        let mut leaves = Vec::new();
        collect_descendant_leaves(&map, repl.resource_id, &mut visited, &mut leaves);
        let ids: HashSet<Uuid> = leaves.iter().map(|l| l.resource_id).collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&leaf1.resource_id));
        assert!(ids.contains(&leaf2.resource_id));
        assert!(!ids.contains(&leaf_down.resource_id));

        // Replication siblings of leaf1 should be [leaf2]
        let siblings = find_replication_siblings(&map, leaf1.resource_id);
        assert_eq!(siblings.len(), 1);
        assert_eq!(siblings[0].resource_id, leaf2.resource_id);
    }

    #[test]
    fn replication_over_random_resolves_one_leaf_per_sibling_branch() {
        let repl = mk_node("repl_root", "replication", None, "up");
        let rand_pool = mk_node("rand_pool", "random", Some(repl.resource_id), "up");
        let leaf1 = mk_node("leaf1", "posix", Some(rand_pool.resource_id), "up");
        let leaf2 = mk_node("leaf2", "posix", Some(rand_pool.resource_id), "up");
        let leaf3 = mk_node("leaf3", "posix", Some(repl.resource_id), "up");

        let mut map = HashMap::new();
        for n in [&repl, &rand_pool, &leaf1, &leaf2, &leaf3] {
            map.insert(n.resource_id, n.clone());
        }

        // Committed on leaf3: sibling branch is rand_pool(leaf1, leaf2) -> must pick exactly 1 leaf, never both
        for _ in 0..20 {
            let siblings = find_replication_siblings(&map, leaf3.resource_id);
            assert_eq!(siblings.len(), 1);
            assert!(
                siblings[0].resource_id == leaf1.resource_id
                    || siblings[0].resource_id == leaf2.resource_id,
                "expected either leaf1 or leaf2, got {}",
                siblings[0].name
            );
        }

        // Committed on leaf1 (inside rand_pool): must ascend past rand_pool without replicating to leaf2,
        // and replicate only to sibling branch leaf3.
        let siblings = find_replication_siblings(&map, leaf1.resource_id);
        assert_eq!(siblings.len(), 1);
        assert_eq!(siblings[0].resource_id, leaf3.resource_id);
    }
}
