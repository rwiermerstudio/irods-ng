use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{
    AclEntry, CreateGroupRequest, GroupInfo, GroupMemberRequest, ListAclsResponse,
    ModifyUserRequest, PermissionLevel, SessionClaims, SetAclRequest, TargetKind, UserInfo,
};
use sqlx::PgPool;

use crate::catalog::{acls, principals};
use uuid::Uuid;

use crate::{authenticate, normalize_path, ApiError, AppState, PathQuery};

/// Compute the caller's effective 10-level permission on a collection or data object
/// using an existing PostgreSQL connection or transaction.
/// - Admins always have `PermissionLevel::Own`.
/// - Owners implicitly have `PermissionLevel::Own`.
/// - Otherwise, the maximum permission granted directly or via `principal_memberships`.
pub(crate) async fn effective_permission_conn(
    conn: &mut sqlx::PgConnection,
    claims: &SessionClaims,
    target_kind: TargetKind,
    target_id: Uuid,
) -> Result<PermissionLevel, ApiError> {
    if claims.is_admin {
        return Ok(PermissionLevel::Own);
    }

    let owner_id = acls::owner_of(&mut *conn, target_kind, target_id).await?;
    if owner_id == Some(claims.principal_id) {
        return Ok(PermissionLevel::Own);
    }
    let max_level = acls::max_level(conn, target_kind, target_id, claims.principal_id).await?;
    Ok(permission_from_i16_floor(max_level))
}

/// Compute the caller's effective 10-level permission on a collection or data object.
/// - Admins always have `PermissionLevel::Own`.
/// - Owners implicitly have `PermissionLevel::Own`.
/// - Otherwise, the maximum permission granted directly or via `principal_memberships`.
pub(crate) async fn effective_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: TargetKind,
    target_id: Uuid,
) -> Result<PermissionLevel, ApiError> {
    if claims.is_admin {
        return Ok(PermissionLevel::Own);
    }
    let mut conn = pool.acquire().await?;
    effective_permission_conn(&mut conn, claims, target_kind, target_id).await
}

/// Map a stored `SMALLINT` level to the corresponding `PermissionLevel`.
pub(crate) fn permission_from_i16_floor(level: i16) -> PermissionLevel {
    if let Some(exact) = PermissionLevel::from_i16(level) {
        return exact;
    }
    let mut best = PermissionLevel::Null;
    for candidate in PermissionLevel::ALL {
        if candidate.as_i16() <= level {
            best = candidate;
        }
    }
    best
}

/// Enforce that the caller holds at least `required` permission on the target.
pub(crate) async fn require_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: TargetKind,
    target_id: Uuid,
    required: PermissionLevel,
) -> Result<(), ApiError> {
    let eff = effective_permission(pool, claims, target_kind, target_id).await?;
    if eff < required {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            format!(
                "permission denied: requires '{}' (have '{}')",
                required.canonical_name(),
                eff.canonical_name()
            ),
        ));
    }
    Ok(())
}

/// Resolve a logical path to `(kind, target_id, owner_name)`.
pub(crate) async fn resolve_target_path(
    pool: &PgPool,
    path: &str,
) -> Result<(TargetKind, Uuid, String), ApiError> {
    let norm = normalize_path(path)?;
    let mut c = pool.acquire().await?;
    if let Ok(lp) = crate::path::LogicalPath::parse(&norm) {
        if let Some(t) = crate::catalog::resolve::resolve(&mut c, &lp).await? {
            let kind = match t {
                crate::catalog::resolve::Target::Collection(_) => TargetKind::Collection,
                crate::catalog::resolve::Target::Object(_) => TargetKind::Object,
            };
            let owner = principals::name_of(&mut c, t.owner_id())
                .await?
                .unwrap_or_default();
            return Ok((kind, t.id(), owner));
        }
    }

    Err(ApiError(
        StatusCode::NOT_FOUND,
        format!("path not found: {norm}"),
    ))
}

/// Resolve a principal spec (`name` or `name#zone`) into a `principal_id`.
pub(crate) async fn resolve_principal(
    pool: &PgPool,
    spec: &str,
    default_zone: &str,
) -> Result<Uuid, ApiError> {
    let (name, zone) = match spec.split_once('#') {
        Some((n, z)) if !n.is_empty() && !z.is_empty() => (n.trim(), z.trim()),
        _ => (spec.trim(), default_zone),
    };
    principals::find_id(&mut *pool.acquire().await?, name, zone)
        .await?
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("principal not found: {name}#{zone}"),
            )
        })
}

/// `POST /v1/acls` — grant, update, or revoke an ACL on a collection or data object, or
/// set its inheritance flag (`inherit` / `noinherit`).
pub(crate) async fn set_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetAclRequest>,
) -> Result<StatusCode, ApiError> {
    use crate::ops::acl::{AclChange, SetAclReq};
    let claims = authenticate(&headers, &state)?;
    let ctx = crate::ctx::OpCtx::from_http(&state, &claims);
    let change = match req.permission.trim().to_ascii_lowercase().as_str() {
        "inherit" => AclChange::Inherit(true),
        "noinherit" => AclChange::Inherit(false),
        _ => AclChange::Level {
            principal: req.principal.clone(),
            level: PermissionLevel::parse(&req.permission)
                .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?,
        },
    };
    let path = crate::path::LogicalPath::parse(&req.path)?;
    crate::ops::acl::set(
        &ctx,
        SetAclReq {
            path,
            change,
            recursive: req.recursive,
            access_level: req.permission,
        },
    )
    .await?;
    Ok(StatusCode::OK)
}

/// `GET /v1/acls?path=...` — list owner and explicit ACL entries on a collection or object.
pub(crate) async fn list_acls(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListAclsResponse>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let norm = normalize_path(&q.path)?;
    let (target_kind, target_id, owner) = resolve_target_path(&state.pool, &norm).await?;
    require_permission(
        &state.pool,
        &claims,
        target_kind,
        target_id,
        PermissionLevel::ReadMetadata,
    )
    .await?;

    let rows = acls::entries(&mut *state.pool.acquire().await?, target_kind, target_id).await?;

    let acls = rows
        .into_iter()
        .map(|r| {
            let name = permission_from_i16_floor(r.permission_level)
                .canonical_name()
                .to_string();
            AclEntry {
                principal_name: r.principal_name,
                principal_kind: r.principal_kind,
                zone_name: r.zone_name,
                permission_level: r.permission_level,
                permission_name: name,
            }
        })
        .collect();

    Ok(Json(ListAclsResponse {
        path: norm,
        target_kind: target_kind.to_string(),
        owner,
        acls,
    }))
}

/// `POST /v1/groups` (admin-only) — create a group principal in the caller's zone.
pub(crate) async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !is_groupadmin_or_admin(&state.pool, &claims).await {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "admin or groupadmin required".into(),
        ));
    }
    let group_name = req.name.trim();
    if group_name.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "group name cannot be empty".into(),
        ));
    }
    let mut c = state.pool.acquire().await?;
    let zone_id = principals::zone_id(&mut c, &claims.zone_name).await?;
    if principals::insert(&mut c, zone_id, group_name, "group")
        .await?
        .is_none()
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("principal already exists: {group_name}"),
        ));
    }
    Ok(StatusCode::CREATED)
}

async fn resolve_group_and_member(
    pool: &PgPool,
    zone_name: &str,
    group_name: &str,
    username: &str,
) -> Result<(Uuid, Uuid), ApiError> {
    let group_id =
        principals::find_group_id(&mut *pool.acquire().await?, group_name.trim(), zone_name)
            .await?
            .ok_or_else(|| {
                ApiError(
                    StatusCode::NOT_FOUND,
                    format!("group not found: {group_name}"),
                )
            })?;

    let member_id = resolve_principal(pool, username, zone_name).await?;
    Ok((group_id, member_id))
}

/// `POST /v1/groups/members` (admin-only) — add a member to a group.
pub(crate) async fn add_group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GroupMemberRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !is_groupadmin_or_admin(&state.pool, &claims).await {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "admin or groupadmin required".into(),
        ));
    }
    let (group_id, member_id) = resolve_group_and_member(
        &state.pool,
        &claims.zone_name,
        &req.group_name,
        &req.username,
    )
    .await?;

    principals::add_member(&mut *state.pool.acquire().await?, group_id, member_id).await?;

    Ok(StatusCode::OK)
}

/// `DELETE /v1/groups/members` (admin or groupadmin) — remove a member from a group.
pub(crate) async fn remove_group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GroupMemberRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !is_groupadmin_or_admin(&state.pool, &claims).await {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "admin or groupadmin required".into(),
        ));
    }
    let (group_id, member_id) = resolve_group_and_member(
        &state.pool,
        &claims.zone_name,
        &req.group_name,
        &req.username,
    )
    .await?;

    principals::remove_member(&mut *state.pool.acquire().await?, group_id, member_id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// If `parent_coll_id` has `coll_inheritance = '1'`, copy its ACLs to the newly created
/// child collection or data object (and propagate `coll_inheritance = '1'` to child collections).
pub(crate) async fn inherit_parent_acls(
    pool: &PgPool,
    parent_coll_id: Uuid,
    target_kind: TargetKind,
    target_id: Uuid,
) -> Result<(), crate::error::OpError> {
    let mut c = pool.acquire().await?;
    crate::catalog::acls::inherit_from_collection(&mut c, parent_coll_id, target_kind, target_id)
        .await
}

/// Returns true if the caller is an admin or has the `groupadmin` role.
pub(crate) async fn is_groupadmin_or_admin(pool: &PgPool, claims: &SessionClaims) -> bool {
    if claims.is_admin {
        return true;
    }
    let kind = match pool.acquire().await {
        Ok(mut c) => principals::kind_of(&mut c, claims.principal_id)
            .await
            .ok()
            .flatten(),
        Err(_) => None,
    };
    kind.as_deref() == Some("groupadmin")
}

/// Ensure `/<zone>/home/<username>` exists for a newly created non-group user.
pub(crate) async fn ensure_home_collection(
    pool: &PgPool,
    zone_name: &str,
    principal_id: Uuid,
    username: &str,
) -> Result<(), crate::error::OpError> {
    use crate::catalog::collections;
    use crate::path::LogicalPath;
    let mut c = pool.acquire().await?;
    let homes = LogicalPath::root().join(zone_name).join("home");
    if let Some(pid) = collections::find_id(&mut c, &homes).await? {
        collections::insert_if_absent(&mut c, &homes.join(username), Some(pid), principal_id)
            .await?;
    }
    Ok(())
}

/// `GET /v1/users` — list all users (non-group principals).
pub(crate) async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let rows = principals::list_users(&mut *state.pool.acquire().await?).await?;
    let users = rows
        .into_iter()
        .map(|r| UserInfo {
            principal_id: r.principal_id,
            name: r.name,
            kind: r.kind,
            zone: r.zone,
        })
        .collect();
    Ok(Json(users))
}

/// `PATCH /v1/users/{name}` — modify a user's password or type.
/// Admins may modify any user; non-admins may only change their own password (`ipasswd`).
pub(crate) async fn modify_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<ModifyUserRequest>,
) -> Result<Json<UserInfo>, ApiError> {
    let claims = authenticate(&headers, &state)?;
    let is_self_password =
        claims.username == name && req.field.trim().eq_ignore_ascii_case("password");
    if !claims.is_admin && !is_self_password {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let updated = crate::ops::user::modify(
        &crate::ctx::OpCtx::from_http(&state, &claims),
        &name,
        &req.field,
        &req.value,
    )
    .await?;
    Ok(Json(updated))
}

/// `DELETE /v1/users/{name}` (admin-only) — delete a user principal.
pub(crate) async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let uname = name.split('#').next().unwrap_or(&name).trim();
    if uname == "rods" || uname == claims.username {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("cannot delete protected or current user '{uname}'"),
        ));
    }
    let removed = principals::remove_user(&mut *state.pool.acquire().await?, uname).await?;
    if removed == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("user not found: {uname}"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/groups` — list all groups and their member usernames.
pub(crate) async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<GroupInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let mut c = state.pool.acquire().await?;
    let group_rows = principals::list_groups(&mut c).await?;
    let member_rows = principals::all_memberships(&mut c).await?;

    let mut members_by_group: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    for (gid, uname) in member_rows {
        members_by_group.entry(gid).or_default().push(uname);
    }

    let groups = group_rows
        .into_iter()
        .map(|(gid, name)| GroupInfo {
            principal_id: gid,
            name,
            members: members_by_group.remove(&gid).unwrap_or_default(),
        })
        .collect();
    Ok(Json(groups))
}

/// `DELETE /v1/groups/{name}` (admin-only) — delete a group principal.
pub(crate) async fn delete_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    if !claims.is_admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "admin required".into()));
    }
    let removed = principals::remove_group(&mut *state.pool.acquire().await?, name.trim()).await?;
    if removed == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("group not found: {name}"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_floor_maps_exact_and_intermediate_values() {
        assert_eq!(permission_from_i16_floor(0), PermissionLevel::Null);
        assert_eq!(
            permission_from_i16_floor(1020),
            PermissionLevel::ReadMetadata
        );
        assert_eq!(
            permission_from_i16_floor(1040),
            PermissionLevel::ReadMetadata
        );
        assert_eq!(permission_from_i16_floor(1050), PermissionLevel::ReadObject);
        assert_eq!(permission_from_i16_floor(1200), PermissionLevel::Own);
        assert_eq!(permission_from_i16_floor(9999), PermissionLevel::Own);
        assert_eq!(permission_from_i16_floor(-5), PermissionLevel::Null);
    }
}
