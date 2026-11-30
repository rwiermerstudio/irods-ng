//! The ops as each front end calls them (`--features db-tests`, `DATABASE_URL`). No rule
//! engine unless a test installs one: PEPs are not registered, so `ctx.pre` allows.
//! Replica files live in the `FakeMover` of the test `AppState`.

use rods_core::{SessionClaims, TargetKind};
use sqlx::PgPool;
use uuid::Uuid;

use super::collection::{create, remove, CreateReq, RemoveMode, RemoveReq};
use crate::catalog::collections;
use crate::ctx::{Frontend, OpCtx, PepScope};
use crate::db_tests::{env, Env, ADMIN, ALICE, ZONE};
use crate::error::OpError;
use crate::path::LogicalPath;

/// A front end the ops are called from. They behave the same for all three, as in iRODS;
/// the tests that run an op under each keep it that way.
#[derive(PartialEq)]
struct Fe {
    name: &'static str,
    frontend: Frontend,
}

const HTTP: Fe = Fe {
    name: "http",
    frontend: Frontend::Http,
};
const IRODS_WIRE: Fe = Fe {
    name: "irods_wire",
    frontend: Frontend::IrodsWire { native: false },
};
const INTERNAL: Fe = Fe {
    name: "internal",
    frontend: Frontend::Internal { privileged: false },
};
const FRONTENDS: [&Fe; 3] = [&HTTP, &IRODS_WIRE, &INTERNAL];

fn p(s: &str) -> LogicalPath {
    LogicalPath::parse(s).unwrap()
}

async fn claims(e: &Env, user: &str) -> SessionClaims {
    let (pid, kind): (Uuid, String) =
        sqlx::query_as("SELECT principal_id, kind FROM principals WHERE name = $1")
            .bind(user)
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
    SessionClaims {
        principal_id: pid,
        username: user.into(),
        zone_name: ZONE.into(),
        is_admin: kind == "admin",
        exp: chrono::Utc::now().timestamp() + 3600,
    }
}

fn ctx<'a>(e: &'a Env, c: &'a SessionClaims, fe: &'static Fe) -> OpCtx<'a> {
    let depth = if matches!(fe.frontend, Frontend::Internal { .. }) {
        1
    } else {
        0
    };
    OpCtx::new(
        &e.state,
        c,
        fe.frontend,
        PepScope::for_claims(c, depth),
        None,
    )
}

async fn exists(e: &Env, path: &str) -> bool {
    collections::find_id(&mut e.state.pool.acquire().await.unwrap(), &p(path))
        .await
        .unwrap()
        .is_some()
}

async fn mkdir(e: &Env, c: &SessionClaims, path: &str, parents: bool) -> Result<Uuid, OpError> {
    create(
        &ctx(e, c, &IRODS_WIRE),
        CreateReq {
            path: p(path),
            parents,
        },
    )
    .await
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_under_every_front_end(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    for (i, fe) in FRONTENDS.iter().enumerate() {
        let base = format!("/{ZONE}/home/{ALICE}/p{i}");
        // Names with LIKE metacharacters and non-ASCII characters.
        let leaf = format!("{base}/run_1/50%/ü");
        let ctx = ctx(&e, &alice, fe);
        assert!(matches!(
            create(
                &ctx,
                CreateReq {
                    path: p(&leaf),
                    parents: false
                }
            )
            .await,
            Err(OpError::NotFound(_))
        ));
        let id = create(
            &ctx,
            CreateReq {
                path: p(&leaf),
                parents: true,
            },
        )
        .await
        .unwrap();
        assert!(exists(&e, &format!("{base}/run_1")).await);
        let row = collections::by_id(&mut e.state.pool.acquire().await.unwrap(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.path.as_str(), leaf);
        assert_eq!(row.owner_id, alice.principal_id);

        // Again with parents: fine everywhere.
        assert_eq!(
            create(
                &ctx,
                CreateReq {
                    path: p(&leaf),
                    parents: true
                }
            )
            .await
            .unwrap(),
            id
        );
        // Again without: CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, as in iRODS.
        let again = create(
            &ctx,
            CreateReq {
                path: p(&leaf),
                parents: false,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(again, OpError::AlreadyExists(_)), "{}", fe.name);
        assert_eq!(
            again.irods_code(),
            crate::error::code::CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_needs_create_object_on_the_deepest_existing_ancestor(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let r = create(
            &ctx,
            CreateReq {
                path: p(&format!("/{ZONE}/home/{ADMIN}/x/y")),
                parents: true,
            },
        )
        .await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: {r:?}", fe.name);
        let r = create(
            &ctx,
            CreateReq {
                path: p("/otherZone"),
                parents: false,
            },
        )
        .await;
        assert!(
            matches!(r, Err(OpError::Denied(_))),
            "{}: top level needs admin, got {r:?}",
            fe.name
        );
    }
    assert!(!exists(&e, "/otherZone").await);
    let ctx = ctx(&e, &admin, &IRODS_WIRE);
    create(
        &ctx,
        CreateReq {
            path: p("/otherZone"),
            parents: false,
        },
    )
    .await
    .unwrap();
    assert!(exists(&e, "/otherZone").await);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_inherits_acls_by_flag(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let parent = mkdir(&e, &alice, &format!("/{ZONE}/home/{ALICE}/shared"), false)
        .await
        .unwrap();
    sqlx::query("UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1")
        .bind(parent)
        .execute(&e.state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ('collection', $1, $2, 1050)")
        .bind(parent)
        .bind(admin.principal_id)
        .execute(&e.state.pool)
        .await
        .unwrap();
    for fe in FRONTENDS {
        let leaf = format!("/{ZONE}/home/{ALICE}/shared/{}/deep", fe.name);
        let ctx = ctx(&e, &alice, fe);
        let id = create(
            &ctx,
            CreateReq {
                path: p(&leaf),
                parents: true,
            },
        )
        .await
        .unwrap();
        let row = collections::by_id(&mut e.state.pool.acquire().await.unwrap(), id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            row.inherit,
            "{}: flag propagates down the new chain",
            fe.name
        );
        let level: i16 = sqlx::query_scalar(
            "SELECT permission_level FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3",
        )
        .bind(TargetKind::Collection)
        .bind(id)
        .bind(admin.principal_id)
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
        assert_eq!(level, 1050, "{}", fe.name);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn remove_trashes_purges_and_protects(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let trash_home = format!("/{ZONE}/trash/home/{ALICE}");
    mkdir(&e, &alice, &format!("{home}/a_1/b"), true)
        .await
        .unwrap();
    let wctx = ctx(&e, &alice, &IRODS_WIRE);
    let rm = |path: &str, recursive, mode| RemoveReq {
        path: p(path),
        recursive,
        mode,
    };

    assert!(matches!(
        remove(&wctx, rm(&format!("{home}/a_1"), false, RemoveMode::Trash)).await,
        Err(OpError::NotEmpty)
    ));
    assert!(matches!(
        remove(&wctx, rm(&format!("{home}/nope"), true, RemoveMode::Trash)).await,
        Err(OpError::NotFound(_))
    ));

    // Trash keeps the relative path, with the subtree.
    remove(&wctx, rm(&format!("{home}/a_1"), true, RemoveMode::Trash))
        .await
        .unwrap();
    assert!(!exists(&e, &format!("{home}/a_1")).await);
    assert!(exists(&e, &format!("{trash_home}/a_1/b")).await);

    // The same name again gets a suffix instead of colliding.
    mkdir(&e, &alice, &format!("{home}/a_1"), false)
        .await
        .unwrap();
    remove(&wctx, rm(&format!("{home}/a_1"), true, RemoveMode::Trash))
        .await
        .unwrap();
    let in_trash: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM collections WHERE path LIKE $1")
        .bind(format!("{trash_home}/a\\_1%"))
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(in_trash, 3, "a_1, a_1/b and a_1.<suffix>");

    // Removing something in the trash purges it; removing the trash home empties it.
    remove(
        &wctx,
        rm(&format!("{trash_home}/a_1"), true, RemoveMode::Trash),
    )
    .await
    .unwrap();
    assert!(!exists(&e, &format!("{trash_home}/a_1/b")).await);
    remove(&wctx, rm(&trash_home, true, RemoveMode::Trash))
        .await
        .unwrap();
    assert!(exists(&e, &trash_home).await);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM collections WHERE path LIKE $1")
        .bind(format!("{trash_home}/%"))
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    // Purge deletes outright.
    mkdir(&e, &alice, &format!("{home}/gone"), false)
        .await
        .unwrap();
    remove(&wctx, rm(&format!("{home}/gone"), false, RemoveMode::Purge))
        .await
        .unwrap();
    assert!(!exists(&e, &format!("{home}/gone")).await);
    assert!(!exists(&e, &format!("{trash_home}/gone")).await);

    // Zone collections stay, even for an admin.
    let admin = claims(&e, ADMIN).await;
    let actx = ctx(&e, &admin, &IRODS_WIRE);
    for prot in [
        format!("/{ZONE}"),
        format!("/{ZONE}/home"),
        format!("/{ZONE}/trash"),
        format!("/{ZONE}/trash/home"),
    ] {
        let r = remove(&actx, rm(&prot, true, RemoveMode::Purge)).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{prot}: {r:?}");
    }
    // Someone else's collection needs DeleteObject.
    let r = remove(
        &wctx,
        rm(&format!("/{ZONE}/home/{ADMIN}"), true, RemoveMode::Trash),
    )
    .await;
    assert!(matches!(r, Err(OpError::Denied(_))), "{r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn trash_object_layouts(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let coll = mkdir(&e, &alice, &format!("{home}/d"), false)
        .await
        .unwrap();
    let obj = |name: &'static str| {
        let pool = e.state.pool.clone();
        let owner = alice.principal_id;
        async move {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO data_objects (object_id, collection_id, name, owner_id) VALUES ($1, $2, $3, $4)")
                .bind(id)
                .bind(coll)
                .bind(name)
                .bind(owner)
                .execute(&pool)
                .await
                .unwrap();
            id
        }
    };
    let where_is = |id: Uuid| {
        let pool = e.state.pool.clone();
        async move {
            let (c, n): (String, String) = sqlx::query_as(
                "SELECT c.path, d.name FROM data_objects d JOIN collections c ON c.collection_id = d.collection_id \
                 WHERE d.object_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            format!("{c}/{n}")
        }
    };
    let trash_home = format!("/{ZONE}/trash/home/{ALICE}");

    // The path below the home is kept, as in iRODS, under every front end.
    for (i, fe) in FRONTENDS.into_iter().enumerate() {
        let name = format!("{i}.txt");
        let id = new_obj(&e, &alice, &format!("{home}/d"), &name).await;
        super::unlink::trash_object(&ctx(&e, &alice, fe), id, &p(&format!("{home}/d/{name}")))
            .await
            .unwrap();
        assert_eq!(
            where_is(id).await,
            format!("{trash_home}/d/{name}"),
            "{}",
            fe.name
        );
    }
    let a = obj("a.txt").await;
    super::unlink::trash_object(&ctx(&e, &alice, &HTTP), a, &p(&format!("{home}/d/a.txt")))
        .await
        .unwrap();
    // A taken name gets a suffix.
    let a2 = obj("a.txt").await;
    super::unlink::trash_object(&ctx(&e, &alice, &HTTP), a2, &p(&format!("{home}/d/a.txt")))
        .await
        .unwrap();
    let moved = where_is(a2).await;
    assert!(
        moved.starts_with(&format!("{trash_home}/d/a.txt.")),
        "{moved}"
    );

    super::unlink::purge_object(&ctx(&e, &alice, &IRODS_WIRE), a)
        .await
        .unwrap();
    let left: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM data_objects WHERE object_id = $1)")
            .bind(a)
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
    assert!(!left);
}

async fn new_obj(e: &Env, owner: &SessionClaims, coll: &str, name: &str) -> Uuid {
    let cid = collections::find_id(&mut e.state.pool.acquire().await.unwrap(), &p(coll))
        .await
        .unwrap()
        .unwrap();
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO data_objects (object_id, collection_id, name, owner_id) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(cid)
        .bind(name)
        .bind(owner.principal_id)
        .execute(&e.state.pool)
        .await
        .unwrap();
    id
}

async fn obj_at(e: &Env, path: &str) -> Option<Uuid> {
    crate::catalog::objects::find_by_path(&mut e.state.pool.acquire().await.unwrap(), &p(path))
        .await
        .unwrap()
        .map(|o| o.id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn rename_objects_and_collections(pool: PgPool) {
    use super::rename::{rename, RenameReq};
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    for fe in FRONTENDS {
        let base = format!("{home}/{}", fe.name);
        mkdir(&e, &alice, &format!("{base}/src_1/sub"), true)
            .await
            .unwrap();
        mkdir(&e, &alice, &format!("{base}/srcX1/sub"), true)
            .await
            .unwrap();
        mkdir(&e, &alice, &format!("{base}/dst"), true)
            .await
            .unwrap();
        let o = new_obj(&e, &alice, &format!("{base}/src_1/sub"), "ü.txt").await;
        let ctx = ctx(&e, &alice, fe);
        let mv = |s: &str, d: &str| RenameReq {
            src: p(s),
            dst: p(d),
        };

        // A collection moves with its subtree; the LIKE twin `srcX1` stays.
        rename(
            &ctx,
            mv(&format!("{base}/src_1"), &format!("{base}/dst/moved_1")),
        )
        .await
        .unwrap();
        assert_eq!(
            obj_at(&e, &format!("{base}/dst/moved_1/sub/ü.txt")).await,
            Some(o),
            "{}",
            fe.name
        );
        assert!(exists(&e, &format!("{base}/srcX1/sub")).await);
        assert!(!exists(&e, &format!("{base}/src_1")).await);

        // An object.
        rename(
            &ctx,
            mv(
                &format!("{base}/dst/moved_1/sub/ü.txt"),
                &format!("{base}/dst/b.txt"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(obj_at(&e, &format!("{base}/dst/b.txt")).await, Some(o));

        // An object onto an existing collection: the name is taken, as in iRODS (`imv` moves
        // it into the collection on the client side).
        let r = rename(
            &ctx,
            mv(&format!("{base}/dst/b.txt"), &format!("{base}/srcX1")),
        )
        .await;
        assert!(
            matches!(r, Err(OpError::AlreadyExists(_))),
            "{}: {r:?}",
            fe.name
        );

        // Errors.
        let r = rename(
            &ctx,
            mv(&format!("{base}/dst/b.txt"), &format!("{base}/dst/b.txt")),
        )
        .await;
        assert!(
            matches!(r, Err(OpError::AlreadyExists(_))),
            "{}: onto itself: {r:?}",
            fe.name
        );
        let r = rename(
            &ctx,
            mv(&format!("{base}/dst"), &format!("{base}/dst/inner")),
        )
        .await;
        assert!(matches!(r, Err(OpError::Invalid(_))), "{}: {r:?}", fe.name);
        let r = rename(&ctx, mv(&format!("{base}/nope"), &format!("{base}/x"))).await;
        assert!(matches!(r, Err(OpError::NotFound(_))), "{}: {r:?}", fe.name);
        let r = rename(
            &ctx,
            mv(&format!("{base}/dst/b.txt"), &format!("{base}/no/where")),
        )
        .await;
        assert!(matches!(r, Err(OpError::NotFound(_))), "{}: {r:?}", fe.name);
        let r = rename(
            &ctx,
            mv(
                &format!("{base}/dst/b.txt"),
                &format!("/{ZONE}/home/{ADMIN}/b.txt"),
            ),
        )
        .await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: {r:?}", fe.name);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn unlink_modes(pool: PgPool) {
    use super::unlink::{unlink, UnlinkMode, UnlinkReq};
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let trash_home = format!("/{ZONE}/trash/home/{ALICE}");
    mkdir(&e, &alice, &format!("{home}/u"), false)
        .await
        .unwrap();
    let rm = |path: &str, mode| UnlinkReq {
        path: p(path),
        mode,
    };

    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let name = format!("{}.dat", fe.name);
        let o = new_obj(&e, &alice, &format!("{home}/u"), &name).await;
        sqlx::query("INSERT INTO avus (avu_id, target_kind, target_id, attribute, value) VALUES ($1, 'object', $2, 'k', 'v')")
            .bind(Uuid::new_v4())
            .bind(o)
            .execute(&e.state.pool)
            .await
            .unwrap();

        // Missing: CAT_NO_ROWS_FOUND everywhere.
        let r = unlink(&ctx, rm(&format!("{home}/u/missing"), UnlinkMode::Trash)).await;
        assert!(
            matches!(r, Err(OpError::Irods { code: -808_000, .. })),
            "{}: {r:?}",
            fe.name
        );

        // Trash, then the trashed copy is purged.
        unlink(&ctx, rm(&format!("{home}/u/{name}"), UnlinkMode::Trash))
            .await
            .unwrap();
        let trashed = format!("{trash_home}/u/{name}");
        assert_eq!(obj_at(&e, &trashed).await, Some(o), "{}", fe.name);
        unlink(&ctx, rm(&trashed, UnlinkMode::Trash)).await.unwrap();
        assert_eq!(obj_at(&e, &trashed).await, None);
        let avus: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM avus WHERE target_id = $1")
            .bind(o)
            .fetch_one(&e.state.pool)
            .await
            .unwrap();
        assert_eq!(avus, 0, "{}: AVUs go with the object", fe.name);

        // Unregister and purge delete outright.
        for mode in [UnlinkMode::Unregister, UnlinkMode::Purge] {
            new_obj(&e, &alice, &format!("{home}/u"), &name).await;
            unlink(&ctx, rm(&format!("{home}/u/{name}"), mode))
                .await
                .unwrap();
            assert_eq!(obj_at(&e, &format!("{home}/u/{name}")).await, None);
        }
    }

    // Someone else's object needs DeleteObject; a locked one is refused where locks apply.
    let admin = claims(&e, ADMIN).await;
    new_obj(&e, &admin, &format!("/{ZONE}/home/{ADMIN}"), "theirs").await;
    let r = unlink(
        &ctx(&e, &alice, &IRODS_WIRE),
        rm(&format!("/{ZONE}/home/{ADMIN}/theirs"), UnlinkMode::Purge),
    )
    .await;
    assert!(matches!(r, Err(OpError::Denied(_))), "{r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn purging_a_collection_drops_its_avus(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let cid = mkdir(&e, &alice, &format!("{home}/m/n"), true)
        .await
        .unwrap();
    let o = new_obj(&e, &alice, &format!("{home}/m/n"), "f").await;
    for (kind, id) in [("collection", cid), ("object", o)] {
        sqlx::query("INSERT INTO avus (avu_id, target_kind, target_id, attribute, value) VALUES ($1, $2, $3, 'k', 'v')")
            .bind(Uuid::new_v4())
            .bind(kind)
            .bind(id)
            .execute(&e.state.pool)
            .await
            .unwrap();
    }
    let ctx = ctx(&e, &alice, &IRODS_WIRE);
    remove(
        &ctx,
        RemoveReq {
            path: p(&format!("{home}/m")),
            recursive: true,
            mode: RemoveMode::Purge,
        },
    )
    .await
    .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM avus WHERE target_id = ANY($1)")
        .bind(vec![cid, o])
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

// ---------------------------------------------------------------------------------------
// write::begin / commit / abandon (against the FakeMover)
// ---------------------------------------------------------------------------------------

use super::write::{abandon, begin, commit, WriteReq};
use rods_core::ReplicaStatus;

async fn add_resource(e: &Env, name: &str) {
    sqlx::query(
        "INSERT INTO resources (resource_id, name, kind, mover_url, vault_path) VALUES ($1, $2, 'unixfilesystem', $3, '/tmp/v')",
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(format!("http://{name}.invalid"))
    .execute(&e.state.pool)
    .await
    .unwrap();
    e.state.resc_cache.invalidate().await;
}

fn wreq(path: &str, truncate: bool, parents: bool) -> WriteReq {
    WriteReq {
        path: p(path),
        purpose: super::write::Purpose::Write,
        resource: None,
        create: true,
        truncate,
        parents,
        open_flags: 0,
        force: true,
        size_hint: 0,
    }
}

async fn replica_row(e: &Env, rid: Uuid) -> (ReplicaStatus, i64, Option<String>, String) {
    sqlx::query_as(
        "SELECT status, size_bytes, checksum, physical_path FROM replicas WHERE replica_id = $1",
    )
    .bind(rid)
    .fetch_one(&e.state.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn write_lifecycle_under_wire_and_internal(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    for (i, fe) in [&IRODS_WIRE, &INTERNAL].into_iter().enumerate() {
        let ctx = ctx(&e, &alice, fe);
        let coll = format!("/{ZONE}/home/{ALICE}/w{i}");
        let path = format!("{coll}/f.txt");
        // Only the internal RPC creates missing collections.
        assert!(matches!(
            begin(&ctx, wreq(&path, true, false)).await,
            Err(OpError::NotFound(_))
        ));

        let h = begin(&ctx, wreq(&path, true, true)).await.unwrap();
        assert!(h.created_object && h.was_truncated && h.size == 0);
        assert_eq!(h.replica.mover_url, "http://aResc.invalid");
        assert_eq!(
            e.mover.get(&h.replica).unwrap(),
            b"",
            "the empty file exists before any data"
        );
        let (status, _, _, ppath) = replica_row(&e, h.replica.replica_id).await;
        assert_eq!(status, ReplicaStatus::Intermediate);
        assert_eq!(ppath, format!("home/{ALICE}/w{i}/f.txt"));
        assert_eq!(h.pep_resc_name, "aResc");

        e.state
            .mover
            .put_chunk(&h.replica, 0, bytes::Bytes::from_static(b"hello"))
            .await
            .unwrap();
        let written = e.state.mover.finalize(&h.replica).await.unwrap();
        assert_eq!(commit(&ctx, &h, &written, None).await.unwrap().bytes, 5);
        let (status, size, sum, _) = replica_row(&e, h.replica.replica_id).await;
        assert_eq!(
            (status, size, sum),
            (ReplicaStatus::Good, 5, Some(written.irods_checksum()))
        );

        // An existing object: the same replica, emptied only on request.
        let again = begin(&ctx, wreq(&path, false, true)).await.unwrap();
        assert_eq!(again.replica.replica_id, h.replica.replica_id);
        assert!(!again.created_object && !again.was_truncated);
        assert_eq!(again.size, 5);
        assert_eq!(e.mover.get(&h.replica).unwrap(), b"hello");
        // In flight it is intermediate and refuses a second writer; closed unchanged it is
        // good again.
        assert_eq!(
            replica_row(&e, h.replica.replica_id).await.0,
            ReplicaStatus::Intermediate
        );
        assert!(matches!(
            begin(&ctx, wreq(&path, true, true)).await,
            Err(OpError::Locked)
        ));
        super::write::release(&e.state, &again).await;
        assert_eq!(
            replica_row(&e, h.replica.replica_id).await.0,
            ReplicaStatus::Good
        );
        let trunc = begin(&ctx, wreq(&path, true, true)).await.unwrap();
        assert_eq!((trunc.size, trunc.was_truncated), (0, true));
        assert_eq!(e.mover.get(&h.replica).unwrap(), b"");

        // iput -K: a different checksum is reported, after the commit.
        e.state
            .mover
            .put_chunk(&h.replica, 0, bytes::Bytes::from_static(b"x"))
            .await
            .unwrap();
        let written = e.state.mover.finalize(&h.replica).await.unwrap();
        assert!(matches!(
            commit(&ctx, &trunc, &written, Some("sha2:nope")).await,
            Err(OpError::ChecksumMismatch)
        ));
        assert_eq!(replica_row(&e, h.replica.replica_id).await.1, 1);

        // Abandoning a write to an existing object marks its replica stale.
        abandon(&ctx, &trunc).await;
        assert_eq!(
            replica_row(&e, h.replica.replica_id).await.0,
            ReplicaStatus::Stale
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn write_permissions_inheritance_and_failed_create(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let internal = ctx(&e, &alice, &INTERNAL);

    // No CreateObject on someone else's home, no ModifyObject on someone else's object.
    let admin_home = format!("/{ZONE}/home/{ADMIN}");
    assert!(matches!(
        begin(&wire, wreq(&format!("{admin_home}/x"), true, false)).await,
        Err(OpError::Denied(_))
    ));
    let theirs = begin(
        &ctx(&e, &admin, &IRODS_WIRE),
        wreq(&format!("{admin_home}/y"), true, false),
    )
    .await
    .unwrap();
    assert!(matches!(
        begin(&wire, wreq(theirs.path.as_str(), false, false)).await,
        Err(OpError::Denied(_))
    ));

    // A new object takes the collection's ACLs only when its inheritance flag is set, as in
    // iRODS.
    let home = format!("/{ZONE}/home/{ALICE}");
    let home_id = collections::find_id(&mut e.state.pool.acquire().await.unwrap(), &p(&home))
        .await
        .unwrap()
        .unwrap();
    sqlx::query("INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ('collection', $1, $2, $3)")
        .bind(home_id)
        .bind(admin.principal_id)
        .bind(rods_core::PermissionLevel::ReadObject as i16)
        .execute(&e.state.pool)
        .await
        .unwrap();
    let acl_count = |oid: Uuid| {
        let pool = e.state.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM acls WHERE target_kind = 'object' AND target_id = $1 AND principal_id = $2")
                .bind(oid)
                .bind(admin.principal_id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let w = begin(&wire, wreq(&format!("{home}/wire.txt"), true, false))
        .await
        .unwrap();
    let i = begin(
        &internal,
        wreq(&format!("{home}/internal.txt"), true, false),
    )
    .await
    .unwrap();
    assert_eq!(
        (acl_count(w.object_id).await, acl_count(i.object_id).await),
        (0, 0)
    );
    sqlx::query("UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1")
        .bind(home_id)
        .execute(&e.state.pool)
        .await
        .unwrap();
    let w = begin(&wire, wreq(&format!("{home}/wire2.txt"), true, false))
        .await
        .unwrap();
    let i = begin(
        &internal,
        wreq(&format!("{home}/internal2.txt"), true, false),
    )
    .await
    .unwrap();
    assert_eq!(
        (acl_count(w.object_id).await, acl_count(i.object_id).await),
        (1, 1)
    );

    // A new file the mover cannot create leaves nothing behind.
    e.mover.fail_next("truncate");
    let failed = format!("{home}/failed.txt");
    assert!(matches!(
        begin(&wire, wreq(&failed, true, false)).await,
        Err(OpError::Mover(_))
    ));
    assert!(obj_at(&e, &failed).await.is_none());
}

// ---------------------------------------------------------------------------------------
// read::open / copy::copy
// ---------------------------------------------------------------------------------------

use super::copy::{copy, CopyReq};
use super::read::{open, ReadReq};

async fn write_file(
    e: &Env,
    ctx: &OpCtx<'_>,
    path: &str,
    data: &'static [u8],
) -> super::write::WriteHandle {
    let h = begin(ctx, wreq(path, true, true)).await.unwrap();
    e.state
        .mover
        .put_chunk(&h.replica, 0, bytes::Bytes::from_static(data))
        .await
        .unwrap();
    let written = e.state.mover.finalize(&h.replica).await.unwrap();
    commit(ctx, &h, &written, None).await.unwrap();
    h
}

fn creq(src: &str, dst: &str) -> CopyReq {
    CopyReq {
        src: p(src),
        dst: p(dst),
        resource: None,
        force: false,
        parents: false,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_reads_a_good_replica_on_an_up_resource(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let http = ctx(&e, &alice, &HTTP);
    let path = format!("/{ZONE}/home/{ALICE}/r.txt");
    let first = write_file(&e, &wire, &path, b"one").await;

    // A second good replica on another resource.
    add_resource(&e, "bResc").await;
    let second = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, size_bytes, status) \
         SELECT $1, $2, resource_id, 1, 'b/r.txt', 3, 'good' FROM resources WHERE name = 'bResc'",
    )
    .bind(second)
    .bind(first.object_id)
    .execute(&e.state.pool)
    .await
    .unwrap();
    async fn pick(c: &OpCtx<'_>, path: &str) -> Result<Uuid, OpError> {
        open(
            c,
            ReadReq {
                path: p(path),
                resource: None,
            },
        )
        .await
        .map(|h| h.replica.replica_id)
    }
    let set = |sql: &'static str| {
        let pool = e.state.pool.clone();
        async move { sqlx::query(sql).execute(&pool).await.unwrap() }
    };

    // Both good and up: the lowest replica number.
    for fe in FRONTENDS {
        assert_eq!(
            pick(&ctx(&e, &alice, fe), &path).await.unwrap(),
            first.replica.replica_id,
            "{}",
            fe.name
        );
    }
    let h = open(
        &http,
        ReadReq {
            path: p(&path),
            resource: None,
        },
    )
    .await
    .unwrap();
    assert_eq!((h.size, h.irods_checksum.is_some()), (3, true));

    // The first resource down: it is skipped. A reader can be pointed at a resource.
    set("UPDATE resources SET status = 'down' WHERE name = 'aResc'").await;
    for fe in FRONTENDS {
        assert_eq!(
            pick(&ctx(&e, &alice, fe), &path).await.unwrap(),
            second,
            "{}",
            fe.name
        );
    }
    set("UPDATE resources SET status = 'up' WHERE name = 'aResc'").await;
    for fe in FRONTENDS {
        let on_b = open(
            &ctx(&e, &alice, fe),
            ReadReq {
                path: p(&path),
                resource: Some("bResc".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(on_b.replica.replica_id, second, "{}", fe.name);
    }

    // No good replica: nothing to read, as in iRODS.
    set("UPDATE replicas SET status = 'stale'").await;
    for fe in FRONTENDS {
        assert!(
            matches!(
                pick(&ctx(&e, &alice, fe), &path).await,
                Err(OpError::NotFound(_))
            ),
            "{}",
            fe.name
        );
    }

    // A missing object, and no ReadObject on someone else's object.
    assert!(matches!(
        open(
            &wire,
            ReadReq {
                path: p(&format!("{path}.no")),
                resource: None
            }
        )
        .await,
        Err(OpError::NotFound(_))
    ));
    let admin = claims(&e, ADMIN).await;
    let theirs = format!("/{ZONE}/home/{ADMIN}/r.txt");
    write_file(&e, &ctx(&e, &admin, &IRODS_WIRE), &theirs, b"x").await;
    assert!(matches!(
        pick(&http, &theirs).await,
        Err(OpError::Denied(_))
    ));
}

#[sqlx::test(migrations = "../../migrations")]
async fn copy_under_wire_and_internal(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let src = format!("{home}/src.txt");
    write_file(&e, &ctx(&e, &alice, &IRODS_WIRE), &src, b"payload").await;

    for (i, fe) in [&IRODS_WIRE, &INTERNAL].into_iter().enumerate() {
        let ctx = ctx(&e, &alice, fe);
        // Onto itself: refused before anything is touched.
        assert!(matches!(
            copy(&ctx, creq(&src, &src)).await,
            Err(OpError::Invalid(_))
        ));

        let dst = format!("{home}/c{i}/dst.txt");
        // A missing collection is an error; the internal RPC asks for it to be created.
        assert!(matches!(
            copy(&ctx, creq(&src, &dst)).await,
            Err(OpError::NotFound(_))
        ));
        let parents = *fe == INTERNAL;
        if !parents {
            mkdir(&e, &alice, &format!("{home}/c{i}"), false)
                .await
                .unwrap();
        }
        let out = copy(
            &ctx,
            CopyReq {
                parents,
                ..creq(&src, &dst)
            },
        )
        .await
        .unwrap();
        assert_eq!(out.bytes, 7);
        let oid = obj_at(&e, &dst).await.unwrap();
        let (rid, status): (Uuid, ReplicaStatus) =
            sqlx::query_as("SELECT replica_id, status FROM replicas WHERE object_id = $1")
                .bind(oid)
                .fetch_one(&e.state.pool)
                .await
                .unwrap();
        assert_eq!(status, ReplicaStatus::Good);
        assert_eq!(e.mover.get_id(rid).unwrap(), b"payload");

        // A failed transfer leaves no destination behind.
        let failed = format!("{home}/c{i}/failed.txt");
        e.mover.fail_next("copy");
        assert!(matches!(
            copy(&ctx, creq(&src, &failed)).await,
            Err(OpError::Mover(_))
        ));
        assert!(obj_at(&e, &failed).await.is_none());

        // A missing source.
        assert!(matches!(
            copy(&ctx, creq(&format!("{home}/nope"), &failed)).await,
            Err(OpError::NotFound(_))
        ));
    }

    // A new destination needs CreateObject on its collection, an existing one only
    // ModifyObject on the object itself (as in iRODS), under every front end.
    let admin = claims(&e, ADMIN).await;
    let admin_home = format!("/{ZONE}/home/{ADMIN}");
    let theirs = format!("{admin_home}/shared.txt");
    write_file(&e, &ctx(&e, &admin, &IRODS_WIRE), &theirs, b"old").await;
    sqlx::query("INSERT INTO acls (target_kind, target_id, principal_id, permission_level) VALUES ('object', $1, $2, $3)")
        .bind(obj_at(&e, &theirs).await.unwrap())
        .bind(alice.principal_id)
        .bind(rods_core::PermissionLevel::ModifyObject as i16)
        .execute(&e.state.pool)
        .await
        .unwrap();
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let r = copy(&ctx, creq(&src, &format!("{admin_home}/x.txt"))).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: {r:?}", fe.name);
        let out = copy(
            &ctx,
            CopyReq {
                force: true,
                ..creq(&src, &theirs)
            },
        )
        .await
        .unwrap();
        assert_eq!(out.bytes, 7, "{}", fe.name);
    }
}

// ---------------------------------------------------------------------------------------
// stat / truncate / checksum
// ---------------------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn stat_collections_and_objects(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let path = format!("{home}/s.txt");
    write_file(&e, &ctx(&e, &alice, &IRODS_WIRE), &path, b"12345").await;

    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let coll = super::stat::stat(&wire, &p(&home)).await.unwrap();
    assert_eq!(
        (coll.kind, coll.row.size, coll.row.checksum.as_str()),
        (TargetKind::Collection, 0, "")
    );
    assert_eq!(coll.row.owner, ALICE);
    let obj = super::stat::stat(&wire, &p(&path)).await.unwrap();
    assert_eq!((obj.kind, obj.row.size), (TargetKind::Object, 5));
    assert!(obj.row.checksum.starts_with("sha2:"));
    assert!(matches!(
        super::stat::stat(&wire, &p(&format!("/{ZONE}"))).await,
        Err(OpError::Denied(_))
    ));
    assert!(matches!(
        super::stat::stat(&wire, &p(&format!("{home}/none"))).await,
        Err(OpError::NotFound(_))
    ));

    // Without a good replica an object has size 0 and no checksum.
    sqlx::query("UPDATE replicas SET status = 'stale'")
        .execute(&e.state.pool)
        .await
        .unwrap();
    let stale = super::stat::stat(&wire, &p(&path)).await.unwrap();
    assert_eq!((stale.row.size, stale.row.checksum.as_str()), (0, ""));

    // Someone else's object is Denied under every front end (msiObjStat too, as in iRODS);
    // lookup still finds it, and an admin sees it.
    let theirs = format!("/{ZONE}/home/{ADMIN}/t.txt");
    write_file(&e, &ctx(&e, &admin, &IRODS_WIRE), &theirs, b"x").await;
    for fe in FRONTENDS {
        let r = super::stat::stat(&ctx(&e, &alice, fe), &p(&theirs)).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: {r:?}", fe.name);
    }
    assert!(super::stat::lookup(&wire, &p(&theirs))
        .await
        .unwrap()
        .is_some());
    let internal = ctx(&e, &admin, &INTERNAL);
    assert_eq!(
        super::stat::stat(&internal, &p(&theirs))
            .await
            .unwrap()
            .row
            .size,
        1
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn truncate_and_checksum(pool: PgPool) {
    use super::checksum::{checksum, ChecksumReq};
    use super::truncate::truncate;
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let home = format!("/{ZONE}/home/{ALICE}");
    let path = format!("{home}/t.txt");
    let h = write_file(&e, &wire, &path, b"hello world").await;
    let rid = h.replica.replica_id;

    // A missing object is CAT_NO_ROWS_FOUND; someone else's needs ModifyObject.
    let missing = truncate(&wire, &p(&format!("{home}/none")), 1)
        .await
        .unwrap_err();
    assert_eq!(missing.irods_code(), crate::error::code::CAT_NO_ROWS_FOUND);
    let theirs = format!("/{ZONE}/home/{ADMIN}/x.txt");
    write_file(&e, &ctx(&e, &admin, &IRODS_WIRE), &theirs, b"x").await;
    assert!(matches!(
        truncate(&wire, &p(&theirs), 0).await,
        Err(OpError::Denied(_))
    ));

    truncate(&wire, &p(&path), 5).await.unwrap();
    assert_eq!(e.mover.get_id(rid).unwrap(), b"hello");
    assert_eq!(replica_row(&e, rid).await.1, 5);
    e.mover.fail_next("truncate");
    let failed = truncate(&wire, &p(&path), 1).await.unwrap_err();
    assert_eq!(
        failed.irods_code(),
        crate::error::code::UNIX_FILE_TRUNCATE_ERR
    );
    assert_eq!(
        replica_row(&e, rid).await.1,
        5,
        "the size follows the stored bytes"
    );

    // The stored checksum is now stale: plain returns it, -K catches it, -f fixes it.
    let req = |force, verify| ChecksumReq {
        path: p(&path),
        force,
        verify,
    };
    let stale = checksum(&wire, req(false, false)).await.unwrap();
    assert!(matches!(
        checksum(&wire, req(false, true)).await,
        Err(OpError::ChecksumMismatch)
    ));
    let fresh = checksum(&wire, req(true, false)).await.unwrap();
    assert_ne!(stale, fresh);
    assert_eq!(
        replica_row(&e, rid).await.2.as_deref(),
        Some(fresh.as_str())
    );
    assert_eq!(checksum(&wire, req(false, true)).await.unwrap(), fresh);

    // Without a stored checksum one is computed and recorded.
    sqlx::query("UPDATE replicas SET checksum = NULL WHERE replica_id = $1")
        .bind(rid)
        .execute(&e.state.pool)
        .await
        .unwrap();
    let internal = ctx(&e, &alice, &INTERNAL);
    assert_eq!(checksum(&internal, req(false, false)).await.unwrap(), fresh);
    assert_eq!(
        replica_row(&e, rid).await.2.as_deref(),
        Some(fresh.as_str())
    );
    e.mover.fail_next("checksum");
    assert!(matches!(
        checksum(&internal, req(true, false)).await,
        Err(OpError::Mover(_))
    ));
    assert!(matches!(
        checksum(
            &wire,
            ChecksumReq {
                path: p(&theirs),
                force: false,
                verify: false
            }
        )
        .await,
        Err(OpError::Denied(_))
    ));
}

// ---------------------------------------------------------------------------------------
// acl::set
// ---------------------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn acl_set_single_recursive_and_inherit(pool: PgPool) {
    use super::acl::{set, AclChange, SetAclReq};
    use rods_core::PermissionLevel::{self, *};
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let internal = ctx(&e, &alice, &INTERNAL);
    let home = format!("/{ZONE}/home/{ALICE}/acl");
    mkdir(&e, &alice, &format!("{home}/sub"), true)
        .await
        .unwrap();
    write_file(&e, &wire, &format!("{home}/f"), b"f").await;
    write_file(&e, &wire, &format!("{home}/sub/g"), b"g").await;
    let rows = |level: PermissionLevel| {
        let pool = e.state.pool.clone();
        let pid = admin.principal_id;
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM acls WHERE principal_id = $1 AND permission_level = $2",
            )
            .bind(pid)
            .bind(level as i16)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let grant = |path: &str, who: &str, level: PermissionLevel, recursive: bool| SetAclReq {
        path: p(path),
        change: AclChange::Level {
            principal: who.into(),
            level,
        },
        recursive,
        access_level: level.canonical_name().into(),
    };
    let inherit = |path: &str, on: bool, recursive: bool| SetAclReq {
        path: p(path),
        change: AclChange::Inherit(on),
        recursive,
        access_level: if on { "inherit" } else { "noinherit" }.into(),
    };

    // Recursive: the collection, the one below and both objects; revoking removes them all.
    set(&wire, grant(&home, ADMIN, ReadObject, true))
        .await
        .unwrap();
    assert_eq!(rows(ReadObject).await, 4);
    set(&wire, grant(&home, ADMIN, ModifyObject, true))
        .await
        .unwrap();
    assert_eq!((rows(ReadObject).await, rows(ModifyObject).await), (0, 4));
    set(&wire, grant(&home, ADMIN, Null, true)).await.unwrap();
    assert_eq!(rows(ModifyObject).await, 0);
    set(&wire, grant(&format!("{home}/f"), ADMIN, ReadObject, true))
        .await
        .unwrap();
    assert_eq!(rows(ReadObject).await, 1);

    // Principals: `name#zone`, or `name` in the caller's zone, under every front end.
    let other_zone = format!("{ADMIN}#elsewhere");
    for fe in FRONTENDS {
        let r = set(
            &ctx(&e, &alice, fe),
            grant(&home, &other_zone, ReadObject, false),
        )
        .await
        .unwrap_err();
        assert_eq!(
            r.irods_code(),
            crate::error::code::CAT_INVALID_USER,
            "{}",
            fe.name
        );
    }
    set(
        &internal,
        grant(&home, &format!("{ADMIN}#{ZONE}"), ReadObject, false),
    )
    .await
    .unwrap();
    assert_eq!(rows(ReadObject).await, 2);
    let r = set(&wire, grant(&home, "nobody", ReadObject, false))
        .await
        .unwrap_err();
    assert_eq!(r.irods_code(), crate::error::code::CAT_INVALID_USER);

    // Missing paths, someone else's target, inherit on an object.
    assert!(matches!(
        set(
            &wire,
            grant(&format!("{home}/none"), ADMIN, ReadObject, false)
        )
        .await,
        Err(OpError::NotFound(_))
    ));
    let theirs = format!("/{ZONE}/home/{ADMIN}");
    assert!(matches!(
        set(&wire, grant(&theirs, ALICE, Own, false)).await,
        Err(OpError::Denied(_))
    ));
    assert!(matches!(
        set(&wire, inherit(&format!("{home}/f"), true, false)).await,
        Err(OpError::Invalid(_))
    ));

    // Something below that alice does not own: a recursive grant changes nothing, while a
    // recursive inheritance change needs `own` on the top collection only (as in iRODS).
    let admin_ctx = ctx(&e, &admin, &IRODS_WIRE);
    mkdir(&e, &admin, &format!("{home}/sub/theirs"), false)
        .await
        .unwrap();
    write_file(&e, &admin_ctx, &format!("{home}/sub/h"), b"h").await;
    assert!(matches!(
        set(&wire, grant(&home, ADMIN, CreateObject, true)).await,
        Err(OpError::Denied(_))
    ));
    assert_eq!(rows(CreateObject).await, 0);
    for fe in FRONTENDS {
        set(&ctx(&e, &alice, fe), inherit(&home, true, true))
            .await
            .unwrap();
    }
    let flags: Vec<String> = sqlx::query_scalar(
        "SELECT coll_inheritance FROM collections WHERE path LIKE $1 || '%' ORDER BY path",
    )
    .bind(&home)
    .fetch_all(&e.state.pool)
    .await
    .unwrap();
    assert_eq!(flags, ["1", "1", "1"]);
    set(&wire, inherit(&home, false, false)).await.unwrap();
}

// ---------------------------------------------------------------------------------------
// metadata::apply
// ---------------------------------------------------------------------------------------

/// Records the attributes `metadata::apply` reports.
#[derive(Default)]
struct Observed(std::sync::Mutex<Vec<String>>);

impl crate::pep::AvuObserver for Observed {
    fn avus_changed<'a>(
        &'a self,
        _pool: &'a PgPool,
        attributes: &'a [&'a str],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.0
            .lock()
            .unwrap()
            .extend(attributes.iter().map(|a| a.to_string()));
        Box::pin(async {})
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn metadata_apply_ops_permissions_and_atomicity(pool: PgPool) {
    use super::metadata::{apply, ApplyReq, AvuOp, AvuTarget};
    let observed = std::sync::Arc::new(Observed::default());
    let mut ext = crate::pep::PepExtensions::default();
    ext.avu_observers.push(observed.clone());
    let e = crate::db_tests::env_with(pool, ext).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let wire = ctx(&e, &alice, &IRODS_WIRE);
    let home = format!("/{ZONE}/home/{ALICE}");
    let obj = format!("{home}/m.txt");
    write_file(&e, &wire, &obj, b"m").await;
    let avus = |path: String| {
        let pool = e.state.pool.clone();
        async move {
            let id = {
                let mut c = pool.acquire().await.unwrap();
                crate::catalog::resolve(&mut c, &p(&path))
                    .await
                    .unwrap()
                    .unwrap()
                    .id()
            };
            sqlx::query_as::<_, (String, String, String)>(
                "SELECT attribute, value, unit FROM avus WHERE target_id = $1 ORDER BY attribute, value, unit",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let s = |v: &str| v.to_string();
    let add = |a: &str, v: &str, u: &str| AvuOp::Add {
        attr: s(a),
        value: s(v),
        unit: s(u),
    };
    let req = |target: AvuTarget, ops: Vec<AvuOp>| ApplyReq {
        target,
        ops,
        pep: Default::default(),
    };
    let on_obj = || AvuTarget::Object(p(&obj));

    apply(
        &wire,
        req(
            on_obj(),
            vec![
                add("a", "1", ""),
                add("a", "2", "u"),
                add("b", "x", ""),
                add("a", "1", ""),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        avus(obj.clone()).await.len(),
        3,
        "an identical AVU is added once"
    );
    apply(
        &wire,
        req(
            on_obj(),
            vec![AvuOp::Set {
                attr: s("a"),
                value: s("9"),
                unit: s(""),
            }],
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        avus(obj.clone()).await,
        [(s("a"), s("9"), s("")), (s("b"), s("x"), s(""))]
    );
    let modify = |v: &str| AvuOp::Modify {
        attr: s("a"),
        value: s(v),
        unit: s(""),
        new: (s("c"), s("9"), s("")),
    };
    apply(&wire, req(on_obj(), vec![modify("9")]))
        .await
        .unwrap();
    let none = apply(&wire, req(on_obj(), vec![modify("9")]))
        .await
        .unwrap_err();
    assert_eq!(
        none.irods_code(),
        crate::error::code::CAT_SUCCESS_BUT_WITH_NO_INFO
    );
    let rm = |a: &str, v: Option<&str>, like| AvuOp::Remove {
        attr: s(a),
        value: v.map(s),
        unit: None,
        like,
    };
    apply(&wire, req(on_obj(), vec![rm("_", Some("%"), true)]))
        .await
        .unwrap();
    assert!(
        avus(obj.clone()).await.is_empty(),
        "rmw takes LIKE patterns"
    );

    // A failing op rolls back the ones before it.
    let r = apply(
        &wire,
        req(on_obj(), vec![add("kept", "no", ""), modify("absent")]),
    )
    .await;
    assert!(r.is_err());
    assert!(avus(obj.clone()).await.is_empty());

    // Path targets, missing targets; users and resources are rodsadmin-only.
    apply(
        &wire,
        req(AvuTarget::Path(p(&home)), vec![add("k", "v", "")]),
    )
    .await
    .unwrap();
    assert_eq!(avus(home.clone()).await.len(), 1);
    assert!(matches!(
        apply(
            &wire,
            req(
                AvuTarget::Object(p(&format!("{home}/none"))),
                vec![add("k", "v", "")]
            )
        )
        .await,
        Err(OpError::NotFound(_))
    ));
    let user = || AvuTarget::Principal {
        name: s(ALICE),
        zone: Some(s(ZONE)),
    };
    assert!(matches!(
        apply(&wire, req(user(), vec![add("k", "v", "")])).await,
        Err(OpError::Denied(_))
    ));
    apply(
        &ctx(&e, &admin, &HTTP),
        req(user(), vec![add("k", "v", "")]),
    )
    .await
    .unwrap();
    let other_zone = AvuTarget::Principal {
        name: s(ALICE),
        zone: Some(s("elsewhere")),
    };
    assert!(matches!(
        apply(
            &ctx(&e, &admin, &HTTP),
            req(other_zone, vec![add("k", "v", "")])
        )
        .await,
        Err(OpError::NotFound(_))
    ));
    assert!(matches!(
        apply(
            &wire,
            req(AvuTarget::Resource(s("aResc")), vec![add("k", "v", "")])
        )
        .await,
        Err(OpError::Denied(_))
    ));

    // Someone else's object: no metadata permission.
    let theirs = format!("/{ZONE}/home/{ADMIN}/m.txt");
    write_file(&e, &ctx(&e, &admin, &IRODS_WIRE), &theirs, b"m").await;
    assert!(matches!(
        apply(
            &wire,
            req(AvuTarget::Object(p(&theirs)), vec![add("k", "v", "")])
        )
        .await,
        Err(OpError::Denied(_))
    ));

    // Every front end tells the AVU observers which attributes changed, after the commit.
    let locked = format!("{home}/locked");
    mkdir(&e, &alice, &locked, false).await.unwrap();
    let lock = |ops| req(AvuTarget::Collection(p(&locked)), ops);
    apply(
        &ctx(&e, &alice, &HTTP),
        lock(vec![add("org_lock", &locked, "")]),
    )
    .await
    .unwrap();
    apply(
        &ctx(&e, &alice, &INTERNAL),
        lock(vec![rm("org_lock", None, false)]),
    )
    .await
    .unwrap();
    let seen = observed.0.lock().unwrap().clone();
    assert!(seen.ends_with(&[s("org_lock"), s("org_lock")]), "{seen:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn resource_admin(pool: PgPool) {
    use super::resource::{add_child, create, delete, list, modify, remove_child, CreateReq};
    let e = env(pool).await;
    let admin = claims(&e, ADMIN).await;
    let alice = claims(&e, ALICE).await;
    let ctx = ctx(&e, &admin, &HTTP);
    let mk = |name: &'static str, kind: &'static str| CreateReq {
        name,
        kind,
        mover_url: "mover:8443",
        vault_path: " /v ",
    };

    let denied = create(&super::tests::ctx(&e, &alice, &HTTP), mk("x", "posix")).await;
    assert!(matches!(denied, Err(OpError::Denied(_))));

    let leaf = create(&ctx, mk(" leafA ", "POSIX")).await.unwrap();
    assert_eq!(
        (
            leaf.name.as_str(),
            leaf.kind.as_str(),
            leaf.vault_path.as_str()
        ),
        ("leafA", "posix", "/v")
    );
    assert!(!leaf.mover_url.is_empty());
    let repl = create(&ctx, mk("replA", "replication")).await.unwrap();
    assert_eq!(
        (repl.mover_url.as_str(), repl.vault_path.as_str()),
        ("", ""),
        "coordinating kinds have no mover"
    );
    create(&ctx, mk("pt", "passthru")).await.unwrap();
    create(&ctx, mk("leafB", "posix")).await.unwrap();
    assert!(matches!(
        create(&ctx, mk("leafA", "posix")).await,
        Err(OpError::AlreadyExists(_))
    ));
    assert!(matches!(
        create(&ctx, mk("y", "floppy")).await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        create(&ctx, mk(" ", "posix")).await,
        Err(OpError::Invalid(_))
    ));

    // modify
    assert_eq!(
        modify(&ctx, "leafA", "Status", " DOWN ")
            .await
            .unwrap()
            .status,
        "down"
    );
    assert!(matches!(
        modify(&ctx, "leafA", "status", "sideways").await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        modify(&ctx, "leafA", "name", "leafB").await,
        Err(OpError::AlreadyExists(_))
    ));
    assert!(matches!(
        modify(&ctx, "leafA", "colour", "red").await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        modify(&ctx, "nope", "status", "up").await,
        Err(OpError::NotFound(_))
    ));
    assert_eq!(
        modify(&ctx, "leafA", "name", "leafC").await.unwrap().name,
        "leafC"
    );
    assert_eq!(
        modify(&ctx, "leafC", "path", " /w ")
            .await
            .unwrap()
            .vault_path,
        "/w"
    );
    assert_eq!(
        modify(&ctx, "leafC", "rebalance", "").await.unwrap().name,
        "leafC"
    );

    // hierarchy
    add_child(&ctx, "replA", "pt").await.unwrap();
    add_child(&ctx, "pt", "leafC").await.unwrap();
    assert!(
        matches!(
            add_child(&ctx, "pt", "leafB").await,
            Err(OpError::Conflict(_))
        ),
        "passthru takes one child"
    );
    assert!(
        matches!(
            add_child(&ctx, "leafB", "replA").await,
            Err(OpError::Invalid(_))
        ),
        "a leaf takes no children"
    );
    assert!(
        matches!(
            add_child(&ctx, "replA", "leafC").await,
            Err(OpError::Conflict(_))
        ),
        "already has a parent"
    );
    create(&ctx, mk("rr", "random")).await.unwrap();
    add_child(&ctx, "replA", "rr").await.unwrap();
    assert!(
        matches!(
            add_child(&ctx, "rr", "replA").await,
            Err(OpError::Invalid(_))
        ),
        "cycle"
    );
    remove_child(&ctx, "replA", "rr").await.unwrap();
    assert!(matches!(
        add_child(&ctx, "nope", "leafB").await,
        Err(OpError::NotFound(_))
    ));
    let rows = list(&ctx).await.unwrap();
    let pt = rows.iter().find(|r| r.name == "pt").unwrap();
    assert_eq!(pt.parent_name.as_deref(), Some("replA"));

    assert!(
        matches!(delete(&ctx, "pt").await, Err(OpError::Conflict(_))),
        "still has a child"
    );
    assert!(
        matches!(
            remove_child(&ctx, "replA", "leafC").await,
            Err(OpError::Invalid(_))
        ),
        "not a direct child"
    );
    remove_child(&ctx, "pt", "leafC").await.unwrap();
    // A childless resource goes, even while it has a parent itself.
    delete(&ctx, "pt").await.unwrap();
    assert!(matches!(
        delete(&ctx, "pt").await,
        Err(OpError::NotFound(_))
    ));
    assert!(!list(&ctx).await.unwrap().iter().any(|r| r.name == "pt"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn user_modify_rules(pool: PgPool) {
    use super::user::modify;
    let e = env(pool).await;
    let admin = claims(&e, ADMIN).await;
    let alice = claims(&e, ALICE).await;
    let as_admin = ctx(&e, &admin, &HTTP);
    let as_alice = ctx(&e, &alice, &HTTP);
    let hash = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT password_hash FROM principals WHERE name = $1",
        )
        .bind(ALICE)
        .fetch_one(&e.state.pool)
        .await
        .unwrap()
    };

    let before = hash().await;
    let u = modify(&as_alice, ALICE, " Password ", "n3w").await.unwrap();
    assert_eq!((u.name.as_str(), u.zone.as_str()), (ALICE, ZONE));
    assert_ne!(hash().await, before, "anyone may change their own password");
    assert!(matches!(
        modify(&as_alice, ALICE, "type", "admin").await,
        Err(OpError::Denied(_))
    ));
    assert!(matches!(
        modify(&as_alice, ADMIN, "password", "x").await,
        Err(OpError::Denied(_))
    ));

    assert_eq!(
        modify(&as_admin, &format!("{ALICE}#{ZONE}"), "type", "rodsadmin")
            .await
            .unwrap()
            .kind,
        "admin"
    );
    assert_eq!(
        modify(&as_admin, ALICE, "kind", " GroupAdmin ")
            .await
            .unwrap()
            .kind,
        "groupadmin"
    );
    assert!(matches!(
        modify(&as_admin, ALICE, "type", "wizard").await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        modify(&as_admin, ALICE, "shoe_size", "9").await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        modify(&as_admin, ALICE, "password", "").await,
        Err(OpError::Invalid(_))
    ));
    assert!(matches!(
        modify(&as_admin, "nobody", "type", "user").await,
        Err(OpError::NotFound(_))
    ));
    assert!(
        matches!(
            modify(&as_admin, "public", "type", "user").await,
            Err(OpError::NotFound(_))
        ),
        "groups are not users"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn quota_counts_and_limits_under_every_front_end(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "qResc").await;
    let alice = claims(&e, ALICE).await;
    let counters = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT q.current_objects, q.current_bytes FROM logical_quotas q JOIN collections c USING (collection_id) WHERE c.path = $1",
        )
        .bind(format!("/{ZONE}/home/{ALICE}"))
        .fetch_one(&e.state.pool)
        .await
        .unwrap()
    };
    let home = collections::find_id(
        &mut e.state.pool.acquire().await.unwrap(),
        &p(&format!("/{ZONE}/home/{ALICE}")),
    )
    .await
    .unwrap()
    .unwrap();
    sqlx::query("INSERT INTO logical_quotas (collection_id, max_objects) VALUES ($1, 3)")
        .bind(home)
        .execute(&e.state.pool)
        .await
        .unwrap();

    for (i, fe) in FRONTENDS.iter().enumerate() {
        sqlx::query("UPDATE logical_quotas SET current_objects = 0, current_bytes = 0")
            .execute(&e.state.pool)
            .await
            .unwrap();
        let ctx = ctx(&e, &alice, fe);
        let base = format!("/{ZONE}/home/{ALICE}/q{i}");
        write_file(&e, &ctx, &format!("{base}/a"), b"12345").await;
        assert_eq!(counters().await, (1, 5), "{}", fe.name);
        // An overwrite changes the byte count, not the object count.
        write_file(&e, &ctx, &format!("{base}/a"), b"12").await;
        assert_eq!(counters().await, (1, 2), "{}", fe.name);
        write_file(&e, &ctx, &format!("{base}/b"), b"x").await;
        write_file(&e, &ctx, &format!("{base}/c"), b"y").await;
        assert_eq!(counters().await, (3, 4), "{}", fe.name);
        let over = begin(&ctx, wreq(&format!("{base}/d"), true, true)).await;
        assert!(
            matches!(over, Err(OpError::Quota(_))),
            "{}: {over:?}",
            fe.name
        );
        // Overwriting an existing object is still allowed at the limit.
        write_file(&e, &ctx, &format!("{base}/c"), b"yy").await;
        assert_eq!(counters().await, (3, 5), "{}", fe.name);

        // Two writes that both pass the early check at 2 of 3: the second to commit is
        // refused, and its object is gone.
        sqlx::query("UPDATE logical_quotas SET current_objects = 2")
            .execute(&e.state.pool)
            .await
            .unwrap();
        let (one, two) = (format!("{base}/race1"), format!("{base}/race2"));
        let h1 = begin(&ctx, wreq(&one, true, true)).await.unwrap();
        let h2 = begin(&ctx, wreq(&two, true, true)).await.unwrap();
        for h in [&h1, &h2] {
            e.state
                .mover
                .put_chunk(&h.replica, 0, bytes::Bytes::from_static(b"z"))
                .await
                .unwrap();
        }
        let w1 = e.state.mover.finalize(&h1.replica).await.unwrap();
        let w2 = e.state.mover.finalize(&h2.replica).await.unwrap();
        commit(&ctx, &h1, &w1, None).await.unwrap();
        let late = commit(&ctx, &h2, &w2, None).await;
        assert!(
            matches!(late, Err(OpError::Quota(_))),
            "{}: {late:?}",
            fe.name
        );
        assert_eq!(counters().await.0, 3, "{}", fe.name);
        assert!(crate::catalog::objects::find_by_path(
            &mut e.state.pool.acquire().await.unwrap(),
            &p(&two)
        )
        .await
        .unwrap()
        .is_none());
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn locked_objects_refuse_writes_renames_and_unlinks_under_every_front_end(pool: PgPool) {
    use super::rename::{rename, RenameReq};
    use super::unlink::{unlink, UnlinkMode, UnlinkReq};
    let e = env(pool).await;
    add_resource(&e, "lResc").await;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let path = format!("/{ZONE}/home/{ALICE}/{}/f", fe.name);
        let h = write_file(&e, &ctx, &path, b"data").await;
        for status in [ReplicaStatus::Intermediate, ReplicaStatus::WriteLocked] {
            sqlx::query("UPDATE replicas SET status = $1 WHERE replica_id = $2")
                .bind(status)
                .bind(h.replica.replica_id)
                .execute(&e.state.pool)
                .await
                .unwrap();
            let r = begin(&ctx, wreq(&path, true, false)).await;
            assert!(
                matches!(r, Err(OpError::Locked)),
                "{} {status:?}: {r:?}",
                fe.name
            );
            let r = rename(
                &ctx,
                RenameReq {
                    src: p(&path),
                    dst: p(&format!("{path}2")),
                },
            )
            .await;
            assert!(
                matches!(r, Err(OpError::Locked)),
                "{} {status:?}: {r:?}",
                fe.name
            );
            let r = unlink(
                &ctx,
                UnlinkReq {
                    path: p(&path),
                    mode: UnlinkMode::Purge,
                },
            )
            .await;
            assert!(
                matches!(r, Err(OpError::Locked)),
                "{} {status:?}: {r:?}",
                fe.name
            );
        }
        assert_eq!(obj_at(&e, &path).await, Some(h.object_id));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_records_a_put_in_the_outbox(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "oResc").await;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let h = write_file(
            &e,
            &ctx,
            &format!("/{ZONE}/home/{ALICE}/{}/f", fe.name),
            b"abc",
        )
        .await;
        let (n, bytes): (i64, Option<i64>) = sqlx::query_as(
            "SELECT COUNT(*), MAX((payload->>'bytes_written')::BIGINT) FROM outbox_events \
             WHERE topic = 'object.put' AND payload->>'replica_id' = $1",
        )
        .bind(h.replica.replica_id.to_string())
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
        assert_eq!((n, bytes), (1, Some(3)), "{}", fe.name);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_write_under_a_replication_resource_fans_out_under_every_front_end(pool: PgPool) {
    use super::resource::{add_child, create as mkresc, CreateReq as RescReq};
    let e = env(pool).await;
    let admin = claims(&e, ADMIN).await;
    let actx = ctx(&e, &admin, &HTTP);
    mkresc(
        &actx,
        RescReq {
            name: "fanRepl",
            kind: "replication",
            mover_url: "",
            vault_path: "",
        },
    )
    .await
    .unwrap();
    for leaf in ["fanA", "fanB"] {
        let url = format!("http://{leaf}.invalid");
        mkresc(
            &actx,
            RescReq {
                name: leaf,
                kind: "unixfilesystem",
                mover_url: &url,
                vault_path: "/v",
            },
        )
        .await
        .unwrap();
        add_child(&actx, "fanRepl", leaf).await.unwrap();
    }
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let path = format!("/{ZONE}/home/{ALICE}/{}/f", fe.name);
        // A new object, then an overwrite: both end with a good, current replica on each leaf.
        for data in [&b"fan"[..], &b"fanned"[..]] {
            let mut req = wreq(&path, true, true);
            req.resource = Some("fanA".into());
            let h = begin(&ctx, req).await.unwrap();
            e.state
                .mover
                .put_chunk(&h.replica, 0, bytes::Bytes::copy_from_slice(data))
                .await
                .unwrap();
            let written = e.state.mover.finalize(&h.replica).await.unwrap();
            commit(&ctx, &h, &written, None).await.unwrap();
            let mut on: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT res.name, r.status, r.size_bytes FROM replicas r JOIN resources res USING (resource_id) \
                 WHERE r.object_id = $1",
            )
            .bind(h.object_id)
            .fetch_all(&e.state.pool)
            .await
            .unwrap();
            on.sort();
            let n = data.len() as i64;
            assert_eq!(
                on,
                [
                    ("fanA".into(), "good".into(), n),
                    ("fanB".into(), "good".into(), n)
                ],
                "{}",
                fe.name
            );
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_in_place_overwrite_marks_the_other_replicas_stale(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "sResc").await;
    add_resource(&e, "tResc").await;
    let alice = claims(&e, ALICE).await;
    for fe in [&IRODS_WIRE, &INTERNAL] {
        let ctx = ctx(&e, &alice, fe);
        let path = format!("/{ZONE}/home/{ALICE}/{}/f", fe.name);
        let h = write_file(&e, &ctx, &path, b"old").await;
        let other = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO replicas (replica_id, object_id, resource_id, replica_num, physical_path, status, size_bytes) \
             SELECT $1, $2, resource_id, 1, 'x', 'good', 3 FROM resources WHERE name = 'tResc'",
        )
        .bind(other)
        .bind(h.object_id)
        .execute(&e.state.pool)
        .await
        .unwrap();
        let again = write_file(&e, &ctx, &path, b"newer").await;
        assert_eq!(
            again.replica.replica_id, h.replica.replica_id,
            "{}",
            fe.name
        );
        assert_eq!(
            replica_row(&e, h.replica.replica_id).await.0,
            ReplicaStatus::Good
        );
        assert_eq!(
            replica_row(&e, other).await.0,
            ReplicaStatus::Stale,
            "{}",
            fe.name
        );
    }
}

/// A native policy that refuses every PEP it is asked about and records which ones.
struct DenyAndRecord(std::sync::Mutex<Vec<crate::pep::PepId>>);

impl crate::pep::PepHandler for DenyAndRecord {
    fn handles(&self, _: crate::pep::PepId) -> bool {
        true
    }
    fn evaluate<'a>(
        &'a self,
        id: crate::pep::PepId,
        _: &'a crate::pep::PepContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::pep::PepResolution> + Send + 'a>>
    {
        self.0.lock().unwrap().push(id);
        Box::pin(async {
            crate::pep::PepResolution::Deny {
                code: -818_000,
                reason: "test policy".into(),
            }
        })
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_pre_pep_policy_applies_under_every_front_end(pool: PgPool) {
    use crate::pep::{PepDispatcher, PepExtensions, PepId};
    let mut e = env(pool).await;
    let policy = std::sync::Arc::new(DenyAndRecord(Default::default()));
    let ext = PepExtensions {
        handlers: vec![policy.clone()],
        ..Default::default()
    };
    // An engine URL nobody listens on: the native handler answers first.
    let pep = PepDispatcher::new_with_audit(
        Some("http://127.0.0.1:9".into()),
        true,
        crate::audit::AuditEmitter::noop(),
        ext,
        Default::default(),
    );
    pep.load_manifest(&["py_acPreprocForCollCreate".into()], "test");
    e.state.pep = pep;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        policy.0.lock().unwrap().clear();
        let r = create(
            &ctx(&e, &alice, fe),
            CreateReq {
                path: p(&format!("/{ZONE}/home/{ALICE}/{}", fe.name)),
                parents: false,
            },
        )
        .await;
        assert!(
            matches!(r, Err(OpError::Policy { code: -818_000, .. })),
            "{}: {r:?}",
            fe.name
        );
        assert_eq!(
            *policy.0.lock().unwrap(),
            [PepId::AcPreprocForCollCreate],
            "{}",
            fe.name
        );
    }

    // A rule that calls back from deep inside nested PEPs is past the re-entrancy guard.
    policy.0.lock().unwrap().clear();
    let deep = OpCtx::from_internal(&e.state, &alice, false, 4);
    create(
        &deep,
        CreateReq {
            path: p(&format!("/{ZONE}/home/{ALICE}/deep")),
            parents: false,
        },
    )
    .await
    .unwrap();
    assert!(policy.0.lock().unwrap().is_empty());
    let shallow = OpCtx::from_internal(&e.state, &alice, false, 0);
    assert_eq!(shallow.pep.depth, 1, "the internal RPC is never at depth 0");
}

#[sqlx::test(migrations = "../../migrations")]
async fn physical_paths_leave_out_the_zone_under_every_front_end(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "pResc").await;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let h = write_file(
            &e,
            &ctx(&e, &alice, fe),
            &format!("/{ZONE}/home/{ALICE}/{}/f", fe.name),
            b"p",
        )
        .await;
        assert_eq!(
            h.replica.physical_path,
            format!("home/{ALICE}/{}/f", fe.name)
        );
        assert_eq!(
            replica_row(&e, h.replica.replica_id).await.3,
            h.replica.physical_path
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_http_upload_resumes_in_place_and_knows_whether_it_created_the_object(pool: PgPool) {
    use super::write::resume;
    let e = env(pool).await;
    add_resource(&e, "hResc").await;
    let alice = claims(&e, ALICE).await;
    let http = ctx(&e, &alice, &HTTP);
    let path = format!("/{ZONE}/home/{ALICE}/up");
    let put = |data: &'static [u8], force: bool| {
        let http = &http;
        let e = &e;
        let path = path.clone();
        async move {
            let mut req = wreq(&path, true, false);
            req.force = force;
            let h = begin(http, req).await?;
            e.state
                .mover
                .put_chunk(&h.replica, 0, bytes::Bytes::from_static(data))
                .await
                .unwrap();
            let written = e.state.mover.finalize(&h.replica).await.unwrap();
            let resumed = resume(http, h.replica.replica_id).await?;
            commit(http, &resumed, &written, None).await?;
            Ok::<_, OpError>((h, resumed))
        }
    };
    let (first, resumed) = put(b"one", false).await.unwrap();
    assert!(resumed.created_object);
    assert!(matches!(
        put(b"two", false).await,
        Err(OpError::AlreadyExists(_))
    ));
    let (second, resumed) = put(b"three", true).await.unwrap();
    assert_eq!(
        second.replica.replica_id, first.replica.replica_id,
        "rewritten in place"
    );
    assert!(!resumed.created_object);
    assert_eq!(e.mover.get(&first.replica).unwrap(), b"three");
    assert_eq!(
        replica_row(&e, first.replica.replica_id).await.0,
        ReplicaStatus::Good
    );
}

// ---------------------------------------------------------------------------------------
// post-PEPs
// ---------------------------------------------------------------------------------------

/// A rule engine that allows every PEP and records what it was sent, with post-PEPs fired
/// synchronously so that a test sees them as soon as the op returns.
struct RecordingEngine(std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>);

impl RecordingEngine {
    async fn install(e: &mut Env, peps: &[crate::pep::PepId]) -> Self {
        use crate::pep::{PepDispatcher, PepPostMode, PepSettings};
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let rec = seen.clone();
        let app = axum::Router::new().route(
            "/v1/exec_pep",
            axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let rec = rec.clone();
                async move {
                    rec.lock().unwrap().push(v);
                    axum::Json(serde_json::json!({ "allowed": true }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let settings = PepSettings {
            post_mode: PepPostMode::Sync,
            ..Default::default()
        };
        let pep = PepDispatcher::new_with_audit(
            Some(url),
            true,
            crate::audit::AuditEmitter::noop(),
            Default::default(),
            settings,
        );
        let names: Vec<String> = peps
            .iter()
            .map(|id| id.candidate_names().last().unwrap().to_string())
            .collect();
        pep.load_manifest(&names, "test");
        e.state.pep = pep;
        RecordingEngine(seen)
    }

    /// What the PEPs called since the last `take` were sent.
    fn take(&self) -> Vec<serde_json::Value> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_fires_the_avu_post_pep_with_imeta_names(pool: PgPool) {
    use super::metadata::{apply, ApplyReq, AvuOp, AvuTarget};
    use crate::pep::PepId;
    let mut e = env(pool).await;
    let engine = RecordingEngine::install(&mut e, &[PepId::AcPostProcForModifyAVUMetadata]).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    for fe in FRONTENDS {
        let op = AvuOp::Add {
            attr: "a".into(),
            value: "v".into(),
            unit: String::new(),
        };
        apply(
            &ctx(&e, &alice, fe),
            ApplyReq {
                target: AvuTarget::Path(p(&home)),
                ops: vec![op],
                pep: Default::default(),
            },
        )
        .await
        .unwrap();
        let seen = engine.take();
        assert_eq!(seen.len(), 1, "{}", fe.name);
        let c = &seen[0];
        assert_eq!(c["pep"], "acPostProcForModifyAVUMetadata", "{}", fe.name);
        assert_eq!(
            (
                c["option"].as_str(),
                c["target_type"].as_str(),
                c["obj_path"].as_str()
            ),
            (Some("add"), Some("-C"), Some(home.as_str()))
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_fires_the_put_post_pep_before_resource_modified(pool: PgPool) {
    use crate::pep::PepId;
    let mut e = env(pool).await;
    add_resource(&e, "aResc").await;
    let engine = RecordingEngine::install(
        &mut e,
        &[PepId::AcPostProcForPut, PepId::ResourceModifiedPost],
    )
    .await;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let path = format!("/{ZONE}/home/{ALICE}/{}.txt", fe.name);
        write_file(&e, &ctx(&e, &alice, fe), &path, b"put").await;
        let seen: Vec<(String, String)> = engine
            .take()
            .iter()
            .map(|c| {
                (
                    c["pep"].as_str().unwrap().to_string(),
                    c["obj_path"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("acPostProcForPut".to_string(), path.clone()),
                ("pep_resource_modified_post".to_string(), path.clone())
            ],
            "{}",
            fe.name
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_fires_the_copy_post_pep_before_resource_modified(pool: PgPool) {
    use crate::pep::PepId;
    let mut e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    let src = format!("/{ZONE}/home/{ALICE}/src.txt");
    write_file(&e, &ctx(&e, &alice, &IRODS_WIRE), &src, b"copy").await;
    let engine = RecordingEngine::install(
        &mut e,
        &[PepId::AcPostProcForCopy, PepId::ResourceModifiedPost],
    )
    .await;
    for fe in FRONTENDS {
        let dst = format!("/{ZONE}/home/{ALICE}/{}.txt", fe.name);
        copy(&ctx(&e, &alice, fe), creq(&src, &dst)).await.unwrap();
        let seen: Vec<(String, String, i64)> = engine
            .take()
            .iter()
            .map(|c| {
                (
                    c["pep"].as_str().unwrap().to_string(),
                    c["obj_path"].as_str().unwrap().to_string(),
                    c["data_size"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("acPostProcForCopy".to_string(), dst.clone(), 4),
                ("pep_resource_modified_post".to_string(), dst.clone(), 4)
            ],
            "{}",
            fe.name
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_resolves_a_new_replica_through_the_resource_hierarchy(pool: PgPool) {
    use super::resource::{add_child, create as mkresc, CreateReq as RescReq};
    let e = env(pool).await;
    let admin = claims(&e, ADMIN).await;
    let actx = ctx(&e, &admin, &HTTP);
    mkresc(
        &actx,
        RescReq {
            name: "aPass",
            kind: "passthru",
            mover_url: "",
            vault_path: "",
        },
    )
    .await
    .unwrap();
    mkresc(
        &actx,
        RescReq {
            name: "bLeaf",
            kind: "unixfilesystem",
            mover_url: "http://bLeaf.invalid",
            vault_path: "/v",
        },
    )
    .await
    .unwrap();
    mkresc(
        &actx,
        RescReq {
            name: "zLeaf",
            kind: "unixfilesystem",
            mover_url: "http://zLeaf.invalid",
            vault_path: "/v",
        },
    )
    .await
    .unwrap();
    add_child(&actx, "aPass", "bLeaf").await.unwrap();
    let alice = claims(&e, ALICE).await;
    let leaf_of = |rid: Uuid| {
        let pool = e.state.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT res.name FROM replicas r JOIN resources res USING (resource_id) WHERE r.replica_id = $1")
                .bind(rid)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    for fe in FRONTENDS {
        let ctx = ctx(&e, &alice, fe);
        let home = format!("/{ZONE}/home/{ALICE}");
        // A coordinating resource by name, and without a name the first root that is up:
        // both resolve to the leaf below.
        for (name, hint) in [("named", Some("aPass")), ("default", None)] {
            let mut req = wreq(&format!("{home}/{}-{name}", fe.name), true, false);
            req.resource = hint.map(Into::into);
            let h = begin(&ctx, req).await.unwrap();
            assert_eq!(
                leaf_of(h.replica.replica_id).await,
                "bLeaf",
                "{} {name}",
                fe.name
            );
            // The PEPs see the root of the hierarchy, as `$rescName` in iRODS.
            assert_eq!(h.pep_resc_name, "aPass", "{} {name}", fe.name);
            super::write::abandon(&ctx, &h).await;
        }
        let mut req = wreq(&format!("{home}/{}-unknown", fe.name), true, false);
        req.resource = Some("noSuchResc".into());
        let r = begin(&ctx, req).await.unwrap_err();
        assert_eq!(
            r.irods_code(),
            crate::error::code::SYS_RESC_DOES_NOT_EXIST,
            "{}",
            fe.name
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_front_end_stores_the_irods_checksum_form(pool: PgPool) {
    let e = env(pool).await;
    add_resource(&e, "aResc").await;
    let alice = claims(&e, ALICE).await;
    for fe in FRONTENDS {
        let h = write_file(
            &e,
            &ctx(&e, &alice, fe),
            &format!("/{ZONE}/home/{ALICE}/{}.txt", fe.name),
            b"sum",
        )
        .await;
        let (_, _, sum, _) = replica_row(&e, h.replica.replica_id).await;
        let want = crate::mover::sha2_irods_from_hex(&hex::encode(
            <sha2::Sha256 as sha2::Digest>::digest(b"sum"),
        ));
        assert_eq!(sum.as_deref(), Some(want.as_str()), "{}", fe.name);
    }
}
