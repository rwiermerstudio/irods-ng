//! User administration: `iadmin moduser` and `PATCH /v1/users/{name}`.

use rods_core::UserInfo;

use crate::catalog::principals;
use crate::ctx::OpCtx;
use crate::error::OpError;

/// Set a user's `password` or `type` (`kind`). Admins may change any user; anyone may
/// change their own password (`ipasswd`). `user#zone` names the user; the zone part is
/// ignored, as it always has been here.
pub(crate) async fn modify(
    ctx: &OpCtx<'_>,
    username: &str,
    field: &str,
    value: &str,
) -> Result<UserInfo, OpError> {
    let field = field.trim().to_ascii_lowercase();
    let self_password = ctx.claims.username == username && field == "password";
    if !ctx.claims.is_admin && !self_password {
        return Err(OpError::Denied("admin required".into()));
    }
    let uname = username.split('#').next().unwrap_or(username).trim();
    let mut c = ctx.state.pool.acquire().await?;
    let mut user = principals::find_user_any_zone(&mut c, uname)
        .await?
        .ok_or_else(|| OpError::NotFound(format!("user {uname}")))?;
    match field.as_str() {
        "password" => {
            if value.is_empty() {
                return Err(OpError::Invalid("password must not be empty".into()));
            }
            let hash = crate::hash_password(value)?;
            principals::set_password_hash(&mut c, user.principal_id, &hash).await?;
            let key = ctx.state.native_pw_key.as_deref().map(|k| &**k);
            crate::native_pw::store(&mut c, key, user.principal_id, value).await?;
        }
        "type" | "kind" => {
            let kind = match value.trim().to_ascii_lowercase().as_str() {
                "admin" | "rodsadmin" => "admin",
                "user" | "rodsuser" => "user",
                "groupadmin" => "groupadmin",
                other => {
                    return Err(OpError::Invalid(format!(
                        "unsupported user type '{other}' (expected rodsuser|rodsadmin|groupadmin|user|admin)"
                    )));
                }
            };
            principals::set_kind(&mut c, user.principal_id, kind).await?;
            user.kind = kind.to_string();
        }
        other => {
            return Err(OpError::Invalid(format!(
                "unsupported user field '{other}' (expected password|type)"
            )));
        }
    }
    Ok(UserInfo {
        principal_id: user.principal_id,
        name: user.name,
        kind: user.kind,
        zone: user.zone,
    })
}
