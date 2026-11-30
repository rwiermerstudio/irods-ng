//! Yoda (the reference user of irods-ng): native policy that is only installed when
//! running Yoda's ruleset.
//!
//! The core knows nothing of what is here. `install` registers a `PepHandler` (the fast
//! path for Yoda's hottest `policies.py` PEPs) and an `AvuObserver` that keeps the
//! `org_lock` cache current, both through `pep::PepExtensions`.
//! `RODS_YODA_FAST_PEPS=0` leaves it out.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use rods_core::irods::err;

use crate::pep::{AvuObserver, PepContext, PepExtensions, PepHandler, PepId, PepResolution};

/// Register the fast-path handler and the `org_lock` observer, and load the cache.
pub async fn install(ext: &mut PepExtensions, pool: &sqlx::PgPool) -> Arc<YodaLockCache> {
    let cache = Arc::new(YodaLockCache::new());
    match cache.refresh_from_db(pool).await {
        Ok(locks_loaded) => tracing::info!(locks_loaded, "Hydrated Yoda org_lock fast-path cache"),
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "Yoda org_lock cache not loaded"),
    }
    ext.handlers
        .push(Arc::new(YodaFastPepHandler::new(cache.clone())));
    ext.avu_observers.push(cache.clone());
    cache
}

impl AvuObserver for YodaLockCache {
    fn avus_changed<'a>(
        &'a self,
        pool: &'a sqlx::PgPool,
        attributes: &'a [&'a str],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if attributes.contains(&"org_lock") {
                crate::best_effort::log_and_continue(
                    self.refresh_from_db(pool).await,
                    "org_lock cache refresh",
                );
            }
        })
    }
}

/// In-memory cache of Yoda `org_lock` root paths, invalidated immediately on
/// any `org_lock` AVU mutation in `rods-ctrl`.
pub struct YodaLockCache {
    locks: RwLock<HashSet<String>>,
}

impl YodaLockCache {
    pub fn new() -> Self {
        Self {
            locks: RwLock::new(HashSet::new()),
        }
    }

    pub async fn refresh_from_db(&self, pool: &sqlx::PgPool) -> anyhow::Result<usize> {
        let rows =
            crate::catalog::avus::distinct_values(&mut *pool.acquire().await?, "org_lock").await?;
        let count = rows.len();
        let mut guard = self.locks.write().unwrap();
        guard.clear();
        for r in rows {
            guard.insert(r.trim_end_matches('/').to_string());
        }
        Ok(count)
    }

    #[cfg(test)]
    pub fn add_lock(&self, root: &str) {
        let norm = root.trim_end_matches('/');
        if !norm.is_empty() {
            self.locks.write().unwrap().insert(norm.to_string());
        }
    }

    #[cfg(test)]
    pub fn remove_lock(&self, root: &str) {
        let norm = root.trim_end_matches('/');
        self.locks.write().unwrap().remove(norm);
    }

    /// True if `path` itself or any ancestor of `path` is locked.
    pub fn is_locked(&self, path: &str) -> bool {
        let norm = path.trim_end_matches('/');
        let guard = self.locks.read().unwrap();
        if guard.is_empty() {
            return false;
        }
        guard.iter().any(|root| {
            norm == root
                || (norm.starts_with(root.as_str())
                    && norm.as_bytes().get(root.len()) == Some(&b'/'))
        })
    }

    /// True if `path`, any ancestor, or any descendant of `path` is locked.
    pub fn has_locks(&self, path: &str) -> bool {
        let norm = path.trim_end_matches('/');
        let guard = self.locks.read().unwrap();
        if guard.is_empty() {
            return false;
        }
        guard.iter().any(|root| {
            norm == root
                || (norm.starts_with(root.as_str())
                    && norm.as_bytes().get(root.len()) == Some(&b'/'))
                || (root.starts_with(norm) && root.as_bytes().get(norm.len()) == Some(&b'/'))
        })
    }
}

/// Native Rust fast-path implementation of Yoda's hottest `policies.py` PEPs.
/// Resolves research/deposit lock & ichmod checks in ~10 µs with zero Python IPC,
/// while deferring intake or custom rules to the Python worker pool.
pub struct YodaFastPepHandler {
    lock_cache: Arc<YodaLockCache>,
}

impl YodaFastPepHandler {
    pub fn new(lock_cache: Arc<YodaLockCache>) -> Self {
        Self { lock_cache }
    }

    fn space_of(path: &str) -> &'static str {
        // /<zone>/home/<group>/...
        let mut parts = path.trim_start_matches('/').split('/');
        let _zone = parts.next();
        let home = parts.next();
        let group = parts.next().unwrap_or("");
        if home != Some("home") {
            return "other";
        }
        if group.starts_with("research-") {
            "research"
        } else if group.starts_with("deposit-") {
            "deposit"
        } else if group.starts_with("grp-intake-") || group.starts_with("intake-") {
            "intake"
        } else if group.starts_with("vault-") {
            "vault"
        } else {
            "other"
        }
    }

    fn parent_of(path: &str) -> &str {
        path.trim_end_matches('/')
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("/")
    }

    fn is_direct_home_child(path: &str) -> bool {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        parts.len() == 3 && parts[1] == "home"
    }

    fn check_sync(&self, id: PepId, ctx: &PepContext) -> PepResolution {
        match id {
            PepId::ApiDataObjPutPre | PepId::ApiDataObjCopyPre => {
                if ctx.cond_input.contains_key("filePath") {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Physical path specification is not allowed".into(),
                    };
                }
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if id == PepId::ApiDataObjCopyPre {
                    &ctx.dst_path
                } else {
                    &ctx.obj_path
                };
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(target))
                            || self.lock_cache.is_locked(target)
                        {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::ApiDataObjCreatePre
            | PepId::ApiDataObjCreateAndStatPre
            | PepId::AcPreprocForDataObjOpen
            | PepId::ApiDataObjTruncatePre => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                match Self::space_of(&ctx.obj_path) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path))
                            || self.lock_cache.is_locked(&ctx.obj_path)
                        {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreprocForCollCreate => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.coll_path.is_empty() {
                    &ctx.coll_path
                } else {
                    &ctx.obj_path
                };
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(Self::parent_of(target)) {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Parent folder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreprocForRmColl => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.coll_path.is_empty() {
                    &ctx.coll_path
                } else {
                    &ctx.obj_path
                };
                if Self::is_direct_home_child(target) {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Cannot delete or move collections directly under /home".into(),
                    };
                }
                match Self::space_of(target) {
                    "research" | "deposit" => {
                        if self.lock_cache.has_locks(target) {
                            PepResolution::Deny {
                                code: err::SYS_INVALID_INPUT_PARAM,
                                reason: "Folder or subfolder is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcDataDeletePolicy => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                match Self::space_of(&ctx.obj_path) {
                    "research" | "deposit" => {
                        if self.lock_cache.is_locked(&ctx.obj_path)
                            || self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path))
                        {
                            PepResolution::Deny {
                                code: err::CAT_NO_ACCESS_PERMISSION,
                                reason: "Data object is locked".into(),
                            }
                        } else {
                            PepResolution::AllowFast
                        }
                    }
                    "intake" => PepResolution::DeferToEngine,
                    _ => PepResolution::AllowFast,
                }
            }
            PepId::AcPreProcForObjRename => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let src_space = Self::space_of(&ctx.obj_path);
                let dst_space = Self::space_of(&ctx.dst_path);
                if src_space == "intake" || dst_space == "intake" {
                    return PepResolution::DeferToEngine;
                }
                if ctx.opr_type == 12 && Self::is_direct_home_child(&ctx.obj_path) {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Cannot delete or move collections directly under /home".into(),
                    };
                }
                if matches!(src_space, "research" | "deposit")
                    && (self.lock_cache.has_locks(&ctx.obj_path)
                        || self.lock_cache.is_locked(Self::parent_of(&ctx.obj_path)))
                {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Source is locked".into(),
                    };
                }
                if matches!(dst_space, "research" | "deposit")
                    && (self.lock_cache.is_locked(Self::parent_of(&ctx.dst_path))
                        || self.lock_cache.is_locked(&ctx.dst_path))
                {
                    return PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Destination is locked".into(),
                    };
                }
                PepResolution::AllowFast
            }
            PepId::ApiModAccessControlPre => {
                if ctx.is_admin {
                    return PepResolution::AllowFast;
                }
                let target = if !ctx.path.is_empty() {
                    &ctx.path
                } else {
                    &ctx.obj_path
                };
                if matches!(Self::space_of(target), "research" | "deposit") {
                    PepResolution::Deny {
                        code: err::SYS_INVALID_INPUT_PARAM,
                        reason: "Mod access control not allowed".into(),
                    }
                } else {
                    PepResolution::AllowFast
                }
            }
            _ => PepResolution::DeferToEngine,
        }
    }
}

impl PepHandler for YodaFastPepHandler {
    fn handles(&self, id: PepId) -> bool {
        matches!(
            id,
            PepId::ApiDataObjPutPre
                | PepId::ApiDataObjCreatePre
                | PepId::ApiDataObjCreateAndStatPre
                | PepId::ApiDataObjCopyPre
                | PepId::ApiDataObjTruncatePre
                | PepId::AcPreprocForCollCreate
                | PepId::AcPreprocForRmColl
                | PepId::AcPreprocForDataObjOpen
                | PepId::AcDataDeletePolicy
                | PepId::AcPreProcForObjRename
                | PepId::ApiModAccessControlPre
        )
    }

    fn evaluate<'a>(
        &'a self,
        id: PepId,
        ctx: &'a PepContext,
    ) -> Pin<Box<dyn Future<Output = PepResolution> + Send + 'a>> {
        let res = self.check_sync(id, ctx);
        Box::pin(async move { res })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn yoda_fast_pep_handler_enforces_locks_and_ichmod() {
        let cache = Arc::new(YodaLockCache::new());
        let handler = YodaFastPepHandler::new(cache.clone());
        let mut ctx = PepContext {
            obj_path: "/tempZone/home/research-initial/proj/file.txt".into(),
            ..Default::default()
        };

        // Unlocked research folder -> AllowFast
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );

        // Lock folder -> Deny for researcher, AllowFast for admin
        cache.add_lock("/tempZone/home/research-initial/proj");
        assert!(matches!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::Deny {
                code: err::SYS_INVALID_INPUT_PARAM,
                ..
            }
        ));
        assert!(matches!(
            handler.evaluate(PepId::AcDataDeletePolicy, &ctx).await,
            PepResolution::Deny {
                code: err::CAT_NO_ACCESS_PERMISSION,
                ..
            }
        ));
        ctx.is_admin = true;
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );

        // ichmod in research space -> Deny for non-admin
        ctx.is_admin = false;
        ctx.path = "/tempZone/home/research-initial/proj".into();
        assert!(matches!(
            handler.evaluate(PepId::ApiModAccessControlPre, &ctx).await,
            PepResolution::Deny {
                code: err::SYS_INVALID_INPUT_PARAM,
                ..
            }
        ));

        // Intake space -> DeferToEngine
        ctx.obj_path = "/tempZone/home/grp-intake-test/file.txt".into();
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::DeferToEngine
        );

        // Unlock -> AllowFast again
        cache.remove_lock("/tempZone/home/research-initial/proj");
        ctx.obj_path = "/tempZone/home/research-initial/proj/file.txt".into();
        assert_eq!(
            handler.evaluate(PepId::ApiDataObjCreatePre, &ctx).await,
            PepResolution::AllowFast
        );
    }
}
