//! "Collection, else object": resolve a path to what it names.

use sqlx::PgConnection;
use uuid::Uuid;

use super::collections::{self, CollRow};
use super::objects::{self, ObjRow};
use crate::error::OpError;
use crate::path::LogicalPath;

#[derive(Clone, Debug)]
pub(crate) enum Target {
    Collection(CollRow),
    Object(ObjRow),
}

impl Target {
    pub(crate) fn id(&self) -> Uuid {
        match self {
            Target::Collection(c) => c.id,
            Target::Object(o) => o.id,
        }
    }

    pub(crate) fn owner_id(&self) -> Uuid {
        match self {
            Target::Collection(c) => c.owner_id,
            Target::Object(o) => o.owner_id,
        }
    }

    /// The `acls.target_kind` / `avus.target_kind` value.
    pub(crate) fn kind_str(&self) -> &'static str {
        match self {
            Target::Collection(_) => "collection",
            Target::Object(_) => "object",
        }
    }
}

/// What `path` names: a collection if one exists, else a data object, else `None`.
/// A collection wins when both exist, as every front end does today.
pub(crate) async fn resolve(
    c: &mut PgConnection,
    path: &LogicalPath,
) -> Result<Option<Target>, OpError> {
    if let Some(coll) = collections::find(c, path).await? {
        return Ok(Some(Target::Collection(coll)));
    }
    Ok(objects::find_by_path(c, path).await?.map(Target::Object))
}

/// Like `resolve`, but `NotFound` when nothing is there.
pub(crate) async fn require(c: &mut PgConnection, path: &LogicalPath) -> Result<Target, OpError> {
    resolve(c, path)
        .await?
        .ok_or_else(|| OpError::NotFound(path.to_string()))
}
