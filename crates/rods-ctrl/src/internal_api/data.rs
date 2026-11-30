//! Collections and data objects: the microservices that read, write and move them.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rods_core::irods::err;
use rods_core::{PermissionLevel, SessionClaims, TargetKind};
use serde_json::json;
use uuid::Uuid;

use super::{done, reply, CheckAccessP, ChksumP, ReadObjectP, Reply, SrcDst, WriteObjectP};
use crate::ctx::OpCtx;
use crate::error::OpError;
use crate::path::LogicalPath;
use crate::{acl, mover, ops, ApiError, AppState};

/// Largest object `read_object` returns in one piece (it travels as base64 JSON).
const READ_OBJECT_MAX: u64 = 64 * 1024 * 1024;

fn ctx<'a>(state: &'a AppState, claims: &'a SessionClaims) -> OpCtx<'a> {
    OpCtx::from_internal(state, claims, claims.is_admin, super::pep_depth())
}

fn missing() -> Reply {
    reply(err::USER_FILE_DOES_NOT_EXIST, json!({}))
}

/// What `path` names, collection or data object. A path that cannot name anything
/// (relative, `..` segments) resolves to nothing, as before.
pub(super) async fn resolve_path(
    state: &AppState,
    path: &str,
) -> Result<Option<(&'static str, Uuid)>, ApiError> {
    let Ok(path) = LogicalPath::parse(path.trim_end_matches('/')) else {
        return Ok(None);
    };
    let mut c = state.pool.acquire().await?;
    Ok(crate::catalog::resolve(&mut c, &path)
        .await?
        .map(|tg| (tg.kind_str(), tg.id())))
}

pub(super) async fn get_obj_type(state: &AppState, path: &str) -> Reply {
    match resolve_path(state, path).await? {
        Some(("collection", _)) => reply(0, json!({ "obj_type": "-c" })),
        Some(("object", _)) => reply(0, json!({ "obj_type": "-d" })),
        _ => reply(err::USER_FILE_DOES_NOT_EXIST, json!({ "obj_type": "" })),
    }
}

pub(super) async fn obj_stat(state: &AppState, claims: &SessionClaims, path: &str) -> Reply {
    let st = match LogicalPath::parse(path) {
        Ok(path) => ops::stat::stat(&ctx(state, claims), &path).await,
        Err(e) => Err(e),
    };
    match st {
        Ok(st) => {
            let r = st.row;
            reply(
                0,
                json!({
                    "objSize": r.size,
                    "objType": if st.kind == TargetKind::Collection { 2 } else { 1 },
                    "dataId": r.id_str,
                    "ownerName": r.owner,
                    "ownerZone": r.owner_zone,
                    "chksum": r.checksum,
                    "createTime": format!("{:011}", r.ctime),
                    "modifyTime": format!("{:011}", r.mtime),
                }),
            )
        }
        // iRODS hides what the caller may not see: USER_FILE_DOES_NOT_EXIST.
        Err(OpError::NotFound(_) | OpError::Invalid(_) | OpError::Denied(_)) => missing(),
        Err(e) => Err(e.into()),
    }
}

pub(super) async fn check_access(
    state: &AppState,
    claims: &SessionClaims,
    p: CheckAccessP,
) -> Reply {
    let needed = p
        .permission
        .parse::<PermissionLevel>()
        .unwrap_or(PermissionLevel::ReadObject);
    let allowed = match resolve_path(state, &p.path).await? {
        Some(_) if claims.is_admin => true,
        Some((tkind, tid)) => {
            let kind = tkind.parse().map_err(|e: rods_core::UnknownValue| {
                ApiError(StatusCode::BAD_REQUEST, e.to_string())
            })?;
            acl::effective_permission(&state.pool, claims, kind, tid).await? >= needed
        }
        None => false,
    };
    reply(0, json!({ "allowed": allowed }))
}

pub(super) async fn coll_create(
    state: &AppState,
    claims: &SessionClaims,
    path: &str,
    parents: bool,
) -> Reply {
    create_coll(state, claims, path, parents).await?;
    done()
}

/// Create the collection `path` as the caller (also used for a new group's home).
pub(super) async fn create_coll(
    state: &AppState,
    claims: &SessionClaims,
    path: &str,
    parents: bool,
) -> Result<Uuid, ApiError> {
    let path = LogicalPath::parse(path)?;
    Ok(ops::collection::create(
        &ctx(state, claims),
        ops::collection::CreateReq { path, parents },
    )
    .await?)
}

pub(super) async fn rm_coll(state: &AppState, claims: &SessionClaims, path: &str) -> Reply {
    use ops::collection::{remove, RemoveMode, RemoveReq};
    let path = LogicalPath::parse(path)?;
    match remove(
        &ctx(state, claims),
        RemoveReq {
            path,
            recursive: true,
            mode: RemoveMode::Purge,
        },
    )
    .await
    {
        // Removing nothing has always been a success here.
        Ok(()) | Err(OpError::NotFound(_)) => done(),
        Err(e) => Err(e.into()),
    }
}

/// Optional `offset`/`length` read a byte range, so rules can read big objects piecewise
/// instead of moving the whole object as one base64 string. Without them the whole
/// object is returned, up to READ_OBJECT_MAX.
pub(super) async fn read_object(state: &AppState, claims: &SessionClaims, p: ReadObjectP) -> Reply {
    let Ok(path) = LogicalPath::parse(&p.path) else {
        return missing();
    };
    let src = match ops::read::open(
        &ctx(state, claims),
        ops::read::ReadReq {
            path,
            resource: None,
        },
    )
    .await
    {
        Ok(h) => h,
        Err(OpError::NotFound(_)) => return missing(),
        Err(e) => return Err(e.into()),
    };
    if p.length.is_none() && src.size > READ_OBJECT_MAX {
        return reply(
            err::SYS_INTERNAL_ERR,
            json!({
                "error": format!("object is {} bytes; read it in ranges (offset/length)", src.size),
                "size": src.size,
            }),
        );
    }
    let len = p.length.unwrap_or(src.size).min(READ_OBJECT_MAX);
    let bytes = state
        .mover
        .read_range(&src.replica, p.offset, len)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    reply(
        0,
        json!({ "content_b64": B64.encode(&bytes), "size": src.size }),
    )
}

/// Writes the whole object, creating missing parent collections as this op always has.
pub(super) async fn write_object(
    state: &AppState,
    claims: &SessionClaims,
    p: WriteObjectP,
) -> Reply {
    let Ok(data) = B64.decode(&p.content_b64) else {
        return reply(
            err::SYS_INTERNAL_ERR,
            json!({ "error": "content_b64 is not valid base64" }),
        );
    };
    let Ok(path) = LogicalPath::parse(&p.path) else {
        return missing();
    };
    let ctx = ctx(state, claims);
    let req = ops::write::WriteReq {
        path,
        purpose: ops::write::Purpose::Write,
        resource: None,
        create: true,
        truncate: false,
        parents: true,
        open_flags: 0,
        force: true,
        size_hint: 0,
    };
    let h = ops::write::begin(&ctx, req).await?;
    let written = match mover::write_all(&*state.mover, &h.replica, bytes::Bytes::from(data)).await
    {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(path = %p.path, error = %format!("{e:#}"), "write_object failed");
            ops::write::abandon(&ctx, &h).await;
            return reply(err::SYS_INTERNAL_ERR, json!({ "error": format!("{e:#}") }));
        }
    };
    let out = ops::write::commit(&ctx, &h, &written, None).await?;
    reply(0, json!({ "bytes_written": out.bytes }))
}

/// msiDataObjCopy: a streaming mover-to-mover copy. The data never goes through the rule
/// engine and is never held in memory as a whole.
pub(super) async fn copy_object(state: &AppState, claims: &SessionClaims, p: SrcDst) -> Reply {
    let (Ok(src), Ok(dst)) = (LogicalPath::parse(&p.src), LogicalPath::parse(&p.dst)) else {
        return missing();
    };
    let req = ops::copy::CopyReq {
        src,
        dst,
        resource: None,
        force: true,
        parents: true,
    };
    match ops::copy::copy(&ctx(state, claims), req).await {
        Ok(out) => reply(0, json!({ "bytes_written": out.bytes })),
        Err(OpError::NotFound(_)) => missing(),
        Err(OpError::Invalid(msg)) => reply(err::SYS_INTERNAL_ERR, json!({ "error": msg })),
        Err(OpError::Mover(e)) => {
            reply(err::SYS_INTERNAL_ERR, json!({ "error": format!("{e:#}") }))
        }
        Err(e) => Err(e.into()),
    }
}

/// msiDataObjChksum: the catalog checksum, or (when missing or `force`) one the mover
/// computes over the stored bytes.
pub(super) async fn chksum_object(state: &AppState, claims: &SessionClaims, p: ChksumP) -> Reply {
    use ops::checksum::{checksum, ChecksumReq};
    let sum = match LogicalPath::parse(&p.path) {
        Ok(path) => {
            checksum(
                &ctx(state, claims),
                ChecksumReq {
                    path,
                    force: p.force,
                    verify: false,
                },
            )
            .await
        }
        Err(e) => Err(e),
    };
    match sum {
        Ok(sum) => reply(0, json!({ "checksum": sum })),
        Err(OpError::NotFound(_) | OpError::Invalid(_)) => missing(),
        Err(e) => Err(e.into()),
    }
}

pub(super) async fn unlink_object(state: &AppState, claims: &SessionClaims, path: &str) -> Reply {
    use ops::unlink::{unlink, UnlinkMode, UnlinkReq};
    let path = LogicalPath::parse(path)?;
    match unlink(
        &ctx(state, claims),
        UnlinkReq {
            path,
            mode: UnlinkMode::Purge,
        },
    )
    .await
    {
        // Removing nothing has always been a success here.
        Ok(())
        | Err(OpError::Irods {
            code: err::CAT_NO_ROWS_FOUND,
            ..
        }) => done(),
        Err(e) => Err(e.into()),
    }
}

/// Missing paths and moves into itself are answered with a status, as before; permission
/// and catalog failures are errors.
pub(super) async fn rename(state: &AppState, claims: &SessionClaims, p: SrcDst) -> Reply {
    let src = LogicalPath::parse(&p.src)?;
    let dst = LogicalPath::parse(&p.dst)?;
    match ops::rename::rename(&ctx(state, claims), ops::rename::RenameReq { src, dst }).await {
        Ok(()) => done(),
        Err(e @ (OpError::NotFound(_) | OpError::Invalid(_))) => {
            reply(e.irods_code(), json!({ "error": e.to_string() }))
        }
        Err(e) => Err(e.into()),
    }
}
