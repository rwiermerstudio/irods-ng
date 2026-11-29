use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rods_core::{
    AclEntry, CreateGroupRequest, GroupInfo, GroupMemberRequest, ListAclsResponse,
    ModifyUserRequest, PermissionLevel, SessionClaims, SetAclRequest, UserInfo,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{
    authenticate, hash_password, normalize_path, split_logical_path, ApiError, AppState, PathQuery,
};

/// Compute the caller's effective 10-level permission on a collection or data object
/// using an existing PostgreSQL connection or transaction.
/// - Admins always have `PermissionLevel::Own`.
/// - Owners implicitly have `PermissionLevel::Own`.
/// - Otherwise, the maximum permission granted directly or via `principal_memberships`.
pub(crate) async fn effective_permission_conn(
    conn: &mut sqlx::PgConnection,
    claims: &SessionClaims,
    target_kind: &str,
    target_id: Uuid,
) -> Result<PermissionLevel, ApiError> {
    if claims.is_admin {
        return Ok(PermissionLevel::Own);
    }

    let owner_id: Option<Uuid> = match target_kind {
        "collection" => {
            sqlx::query_scalar("SELECT owner_id FROM collections WHERE collection_id = $1")
                .bind(target_id)
                .fetch_optional(&mut *conn)
                .await?
        }
        "object" => {
            sqlx::query_scalar("SELECT owner_id FROM data_objects WHERE object_id = $1")
                .bind(target_id)
                .fetch_optional(&mut *conn)
                .await?
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported ACL target kind: {other}"),
            ));
        }
    };

    if owner_id == Some(claims.principal_id) {
        return Ok(PermissionLevel::Own);
    }

    let max_level: i16 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(permission_level), 0)::smallint \
         FROM acls \
         WHERE target_kind = $1 AND target_id = $2 \
           AND (principal_id = $3 \
                OR principal_id IN (SELECT group_id FROM principal_memberships WHERE member_id = $3))",
    )
    .bind(target_kind)
    .bind(target_id)
    .bind(claims.principal_id)
    .fetch_one(&mut *conn)
    .await?;

    Ok(permission_from_i16_floor(max_level))
}

/// Compute the caller's effective 10-level permission on a collection or data object.
/// - Admins always have `PermissionLevel::Own`.
/// - Owners implicitly have `PermissionLevel::Own`.
/// - Otherwise, the maximum permission granted directly or via `principal_memberships`.
pub(crate) async fn effective_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: &str,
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

/// Enforce that the caller holds at least `required` permission on the target
/// using an existing PostgreSQL connection or transaction.
pub(crate) async fn require_permission_conn(
    conn: &mut sqlx::PgConnection,
    claims: &SessionClaims,
    target_kind: &str,
    target_id: Uuid,
    required: PermissionLevel,
) -> Result<(), ApiError> {
    let eff = effective_permission_conn(conn, claims, target_kind, target_id).await?;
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

/// Enforce that the caller holds at least `required` permission on the target.
pub(crate) async fn require_permission(
    pool: &PgPool,
    claims: &SessionClaims,
    target_kind: &str,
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

/// Resolve a logical path to `("collection" | "object", target_id, owner_name)`.
pub(crate) async fn resolve_target_path(
    pool: &PgPool,
    path: &str,
) -> Result<(&'static str, Uuid, String), ApiError> {
    let norm = normalize_path(path)?;

    if let Some(row) = sqlx::query(
        "SELECT c.collection_id, p.name AS owner \
         FROM collections c JOIN principals p ON c.owner_id = p.principal_id \
         WHERE c.path = $1",
    )
    .bind(&norm)
    .fetch_optional(pool)
    .await?
    {
        return Ok(("collection", row.get("collection_id"), row.get("owner")));
    }

    if let Ok((coll_path, obj_name)) = split_logical_path(&norm) {
        if let Some(row) = sqlx::query(
            "SELECT o.object_id, p.name AS owner \
             FROM data_objects o \
             JOIN collections c ON o.collection_id = c.collection_id \
             JOIN principals p ON o.owner_id = p.principal_id \
             WHERE c.path = $1 AND o.name = $2",
        )
        .bind(&coll_path)
        .bind(&obj_name)
        .fetch_optional(pool)
        .await?
        {
            return Ok(("object", row.get("object_id"), row.get("owner")));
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
    sqlx::query_scalar(
        "SELECT p.principal_id \
         FROM principals p JOIN zones z ON p.zone_id = z.zone_id \
         WHERE z.name = $1 AND p.name = $2",
    )
    .bind(zone)
    .bind(name)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("principal not found: {name}#{zone}"),
        )
    })
}

async fn apply_acl_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target_kind: &str,
    target_id: Uuid,
    principal_id: Uuid,
    level: PermissionLevel,
) -> Result<(), ApiError> {
    if level == PermissionLevel::Null {
        sqlx::query(
            "DELETE FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3",
        )
        .bind(target_kind)
        .bind(target_id)
        .bind(principal_id)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (target_kind, target_id, principal_id) \
             DO UPDATE SET permission_level = EXCLUDED.permission_level",
        )
        .bind(target_kind)
        .bind(target_id)
        .bind(principal_id)
        .bind(level.as_i16())
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// `POST /v1/acls` — grant, update, or revoke an ACL on a collection or data object.
pub(crate) async fn set_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetAclRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticate(&headers, &state)?;
    apply_set_acl(&state, &claims, &req).await?;
    Ok(StatusCode::OK)
}

/// Shared by `POST /v1/acls` and the native MOD_ACCESS_CONTROL_AN (`ichmod`): the caller
/// needs `own` on the target (and on every child when recursive) unless it is an admin.
pub(crate) async fn apply_set_acl(
    state: &AppState,
    claims: &SessionClaims,
    req: &SetAclRequest,
) -> Result<(), ApiError> {
    let claims = claims.clone();
    let norm = normalize_path(&req.path)?;
    let (target_kind, target_id, _owner) = resolve_target_path(&state.pool, &norm).await?;
    require_permission(
        &state.pool,
        &claims,
        target_kind,
        target_id,
        PermissionLevel::Own,
    )
    .await?;

    let perm_lower = req.permission.trim().to_ascii_lowercase();
    if perm_lower == "inherit" || perm_lower == "noinherit" {
        if target_kind != "collection" {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "inherit/noinherit can only be applied to collections".into(),
            ));
        }
        let flag = if perm_lower == "inherit" { "1" } else { "" };
        if req.recursive {
            sqlx::query(
                "UPDATE collections SET coll_inheritance = $1 \
                 WHERE path = $2 OR left(path, length($2) + 1) = $2 || '/'",
            )
            .bind(flag)
            .bind(&norm)
            .execute(&state.pool)
            .await?;
        } else {
            sqlx::query("UPDATE collections SET coll_inheritance = $1 WHERE collection_id = $2")
                .bind(flag)
                .bind(target_id)
                .execute(&state.pool)
                .await?;
        }
        return Ok(());
    }

    let level = PermissionLevel::parse(&req.permission)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let subject_id = resolve_principal(&state.pool, &req.principal, &claims.zone_name).await?;

    let mut tx = state.pool.begin().await?;
    if req.recursive && target_kind == "collection" {
        let coll_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT collection_id FROM collections \
             WHERE path = $1 OR left(path, length($1) + 1) = $1 || '/'",
        )
        .bind(&norm)
        .fetch_all(&mut *tx)
        .await?;

        let obj_ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT object_id FROM data_objects WHERE collection_id = ANY($1)")
                .bind(&coll_ids)
                .fetch_all(&mut *tx)
                .await?;

        if !claims.is_admin {
            for cid in &coll_ids {
                require_permission_conn(
                    &mut tx,
                    &claims,
                    "collection",
                    *cid,
                    PermissionLevel::Own,
                )
                .await?;
            }
            for oid in &obj_ids {
                require_permission_conn(&mut tx, &claims, "object", *oid, PermissionLevel::Own)
                    .await?;
            }
        }

        for cid in &coll_ids {
            apply_acl_tx(&mut tx, "collection", *cid, subject_id, level).await?;
        }

        for oid in &obj_ids {
            apply_acl_tx(&mut tx, "object", *oid, subject_id, level).await?;
        }
    } else {
        apply_acl_tx(&mut tx, target_kind, target_id, subject_id, level).await?;
    }

    tx.commit().await?;
    Ok(())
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

    let rows = sqlx::query(
        "SELECT p.name AS principal_name, p.kind AS principal_kind, \
                z.name AS zone_name, a.permission_level \
         FROM acls a \
         JOIN principals p ON a.principal_id = p.principal_id \
         JOIN zones z ON p.zone_id = z.zone_id \
         WHERE a.target_kind = $1 AND a.target_id = $2 \
         ORDER BY p.name",
    )
    .bind(target_kind)
    .bind(target_id)
    .fetch_all(&state.pool)
    .await?;

    let acls = rows
        .into_iter()
        .map(|r| {
            let lvl: i16 = r.get("permission_level");
            let name = permission_from_i16_floor(lvl).canonical_name().to_string();
            AclEntry {
                principal_name: r.get("principal_name"),
                principal_kind: r.get("principal_kind"),
                zone_name: r.get("zone_name"),
                permission_level: lvl,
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
    let zone_id: Uuid = sqlx::query_scalar("SELECT zone_id FROM zones WHERE name = $1")
        .bind(&claims.zone_name)
        .fetch_one(&state.pool)
        .await?;

    let res = sqlx::query(
        "INSERT INTO principals (principal_id, zone_id, name, kind) \
         VALUES ($1, $2, $3, 'group')",
    )
    .bind(Uuid::new_v4())
    .bind(zone_id)
    .bind(group_name)
    .execute(&state.pool)
    .await;

    match res {
        Ok(_) => Ok(StatusCode::CREATED),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
            Err(ApiError(
                StatusCode::CONFLICT,
                format!("principal already exists: {group_name}"),
            ))
        }
        Err(e) => Err(e.into()),
    }
}

async fn resolve_group_and_member(
    pool: &PgPool,
    zone_name: &str,
    group_name: &str,
    username: &str,
) -> Result<(Uuid, Uuid), ApiError> {
    let group_id: Uuid = sqlx::query_scalar(
        "SELECT p.principal_id \
         FROM principals p JOIN zones z ON p.zone_id = z.zone_id \
         WHERE z.name = $1 AND p.name = $2 AND p.kind = 'group'",
    )
    .bind(zone_name)
    .bind(group_name.trim())
    .fetch_optional(pool)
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
    let (group_id, member_id) =
        resolve_group_and_member(&state.pool, &claims.zone_name, &req.group_name, &req.username)
            .await?;

    sqlx::query(
        "INSERT INTO principal_memberships (group_id, member_id) \
         VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(group_id)
    .bind(member_id)
    .execute(&state.pool)
    .await?;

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
    let (group_id, member_id) =
        resolve_group_and_member(&state.pool, &claims.zone_name, &req.group_name, &req.username)
            .await?;

    sqlx::query("DELETE FROM principal_memberships WHERE group_id = $1 AND member_id = $2")
        .bind(group_id)
        .bind(member_id)
        .execute(&state.pool)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// If `parent_coll_id` has `coll_inheritance = '1'`, copy its ACLs to the newly created
/// child collection or data object (and propagate `coll_inheritance = '1'` to child collections).
pub(crate) async fn inherit_parent_acls(
    pool: &PgPool,
    parent_coll_id: Uuid,
    target_kind: &str,
    target_id: Uuid,
) {
    let inherited: Option<String> =
        sqlx::query_scalar("SELECT coll_inheritance FROM collections WHERE collection_id = $1")
            .bind(parent_coll_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if inherited.as_deref() != Some("1") {
        return;
    }
    if target_kind == "collection" {
        let _ = sqlx::query(
            "UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1",
        )
        .bind(target_id)
        .execute(pool)
        .await;
    }
    let _ = sqlx::query(
        "INSERT INTO acls (target_kind, target_id, principal_id, permission_level) \
         SELECT $1, $2, principal_id, permission_level \
         FROM acls WHERE target_kind = 'collection' AND target_id = $3 \
         ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING",
    )
    .bind(target_kind)
    .bind(target_id)
    .bind(parent_coll_id)
    .execute(pool)
    .await;
}

/// Returns true if the caller is an admin or has the `groupadmin` role.
pub(crate) async fn is_groupadmin_or_admin(pool: &PgPool, claims: &SessionClaims) -> bool {
    if claims.is_admin {
        return true;
    }
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM principals WHERE principal_id = $1")
            .bind(claims.principal_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    kind.as_deref() == Some("groupadmin")
}

/// Ensure `/<zone>/home/<username>` exists for a newly created non-group user.
pub(crate) async fn ensure_home_collection(
    pool: &PgPool,
    zone_name: &str,
    principal_id: Uuid,
    username: &str,
) {
    let home_parent: Option<Uuid> =
        sqlx::query_scalar("SELECT collection_id FROM collections WHERE path = $1")
            .bind(format!("/{zone_name}/home"))
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if let Some(pid) = home_parent {
        let _ = sqlx::query(
            "INSERT INTO collections (collection_id, parent_id, path, owner_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(pid)
        .bind(format!("/{zone_name}/home/{username}"))
        .bind(principal_id)
        .execute(pool)
        .await;
    }
}

/// `GET /v1/users` — list all users (non-group principals).
pub(crate) async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserInfo>>, ApiError> {
    let _claims = authenticate(&headers, &state)?;
    let rows = sqlx::query(
        "SELECT p.principal_id, p.name, p.kind, z.name AS zone \
         FROM principals p \
         JOIN zones z ON z.zone_id = p.zone_id \
         WHERE p.kind <> 'group' \
         ORDER BY p.name",
    )
    .fetch_all(&state.pool)
    .await?;

    let users = rows
        .into_iter()
        .map(|r| UserInfo {
            principal_id: r.get("principal_id"),
            name: r.get("name"),
            kind: r.get("kind"),
            zone: r.get("zone"),
        })
        .collect();
    Ok(Json(users))
}

/// Shared user modification logic (`iadmin moduser` / `PATCH /v1/users/{name}`).
pub(crate) async fn modify_user_inner(
    state: &AppState,
    username: &str,
    field: &str,
    value: &str,
) -> Result<UserInfo, ApiError> {
    let uname = username.split('#').next().unwrap_or(username).trim();
    let row = sqlx::query(
        "SELECT p.principal_id, p.name, p.kind, z.name AS zone \
         FROM principals p \
         JOIN zones z ON z.zone_id = p.zone_id \
         WHERE p.name = $1 AND p.kind <> 'group' \
         LIMIT 1",
    )
    .bind(uname)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("user not found: {uname}")))?;

    let principal_id: Uuid = row.get("principal_id");
    let name: String = row.get("name");
    let mut kind: String = row.get("kind");
    let zone: String = row.get("zone");

    match field.trim().to_ascii_lowercase().as_str() {
        "password" => {
            if value.is_empty() {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "password must not be empty".into(),
                ));
            }
            let pw_hash = hash_password(value)
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            sqlx::query("UPDATE principals SET password_hash = $1 WHERE principal_id = $2")
                .bind(pw_hash)
                .bind(principal_id)
                .execute(&state.pool)
                .await?;
            crate::native_pw::store(&state.pool, state.native_pw_key.as_deref().map(|k| &**k), principal_id, value)
                .await?;
        }
        "type" | "kind" => {
            let normalized = match value.trim().to_ascii_lowercase().as_str() {
                "admin" | "rodsadmin" => "admin",
                "user" | "rodsuser" => "user",
                "groupadmin" => "groupadmin",
                other => {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        format!("unsupported user type '{other}' (expected rodsuser|rodsadmin|groupadmin|user|admin)"),
                    ));
                }
            };
            sqlx::query("UPDATE principals SET kind = $1 WHERE principal_id = $2")
                .bind(normalized)
                .bind(principal_id)
                .execute(&state.pool)
                .await?;
            kind = normalized.to_string();
        }
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported user field '{other}' (expected password|type)"),
            ));
        }
    }

    Ok(UserInfo {
        principal_id,
        name,
        kind,
        zone,
    })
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
    let updated = modify_user_inner(&state, &name, &req.field, &req.value).await?;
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
    let res = sqlx::query("DELETE FROM principals WHERE name = $1 AND kind <> 'group'")
        .bind(uname)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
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
    let group_rows = sqlx::query(
        "SELECT principal_id, name FROM principals WHERE kind = 'group' ORDER BY name",
    )
    .fetch_all(&state.pool)
    .await?;

    let member_rows = sqlx::query(
        "SELECT pm.group_id, u.name \
         FROM principal_memberships pm \
         JOIN principals u ON u.principal_id = pm.member_id \
         ORDER BY u.name",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut members_by_group: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    for r in member_rows {
        let gid: Uuid = r.get("group_id");
        let uname: String = r.get("name");
        members_by_group.entry(gid).or_default().push(uname);
    }

    let groups = group_rows
        .into_iter()
        .map(|r| {
            let gid: Uuid = r.get("principal_id");
            GroupInfo {
                principal_id: gid,
                name: r.get("name"),
                members: members_by_group.remove(&gid).unwrap_or_default(),
            }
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
    let res = sqlx::query("DELETE FROM principals WHERE name = $1 AND kind = 'group'")
        .bind(name.trim())
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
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
        assert_eq!(permission_from_i16_floor(1020), PermissionLevel::ReadMetadata);
        assert_eq!(permission_from_i16_floor(1040), PermissionLevel::ReadMetadata);
        assert_eq!(permission_from_i16_floor(1050), PermissionLevel::ReadObject);
        assert_eq!(permission_from_i16_floor(1200), PermissionLevel::Own);
        assert_eq!(permission_from_i16_floor(9999), PermissionLevel::Own);
        assert_eq!(permission_from_i16_floor(-5), PermissionLevel::Null);
    }
}
