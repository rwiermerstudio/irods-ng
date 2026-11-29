//! `ops::collection` and the trash helpers under each front end's `Profile`
//! (`--features db-tests`, `DATABASE_URL`). No rule engine and no mover: PEPs are not
//! registered, so `ctx.pre` allows, and the replicas here have no files.

use rods_core::{SessionClaims, TargetKind};
use sqlx::PgPool;
use uuid::Uuid;

use super::collection::{create, remove, CreateReq, RemoveMode, RemoveReq};
use crate::catalog::collections;
use crate::ctx::{Frontend, OpCtx, PepScope, Profile};
use crate::db_tests::{env, Env, ADMIN, ALICE, ZONE};
use crate::error::OpError;
use crate::path::LogicalPath;

const PROFILES: [&Profile; 3] = [&Profile::HTTP, &Profile::IRODS_WIRE, &Profile::INTERNAL];

fn p(s: &str) -> LogicalPath {
    LogicalPath::parse(s).unwrap()
}

async fn claims(e: &Env, user: &str) -> SessionClaims {
    let (pid, kind): (Uuid, String) = sqlx::query_as("SELECT principal_id, kind FROM principals WHERE name = $1")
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

fn ctx<'a>(e: &'a Env, c: &'a SessionClaims, profile: &'static Profile) -> OpCtx<'a> {
    OpCtx::new(&e.state, c, Frontend::Http, profile, PepScope::for_claims(c, 0), None)
}

async fn exists(e: &Env, path: &str) -> bool {
    collections::find_id(&mut e.state.pool.acquire().await.unwrap(), &p(path)).await.unwrap().is_some()
}

async fn mkdir(e: &Env, c: &SessionClaims, path: &str, parents: bool) -> Result<Uuid, OpError> {
    create(&ctx(e, c, &Profile::IRODS_WIRE), CreateReq { path: p(path), parents }).await
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_under_every_profile(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    for (i, prof) in PROFILES.iter().enumerate() {
        let base = format!("/{ZONE}/home/{ALICE}/p{i}");
        // Names with LIKE metacharacters and non-ASCII characters.
        let leaf = format!("{base}/run_1/50%/ü");
        let ctx = ctx(&e, &alice, prof);
        assert!(matches!(
            create(&ctx, CreateReq { path: p(&leaf), parents: false }).await,
            Err(OpError::NotFound(_))
        ));
        let id = create(&ctx, CreateReq { path: p(&leaf), parents: true }).await.unwrap();
        assert!(exists(&e, &format!("{base}/run_1")).await);
        let row = collections::by_id(&mut e.state.pool.acquire().await.unwrap(), id).await.unwrap().unwrap();
        assert_eq!(row.path.as_str(), leaf);
        assert_eq!(row.owner_id, alice.principal_id);

        // Again with parents: fine everywhere.
        assert_eq!(create(&ctx, CreateReq { path: p(&leaf), parents: true }).await.unwrap(), id);
        // Again without: an error only where the profile says so.
        let again = create(&ctx, CreateReq { path: p(&leaf), parents: false }).await;
        if prof.mkdir_existing_is_error {
            assert!(matches!(again, Err(OpError::AlreadyExists(_))), "{}", prof.name);
        } else {
            assert_eq!(again.unwrap(), id, "{}", prof.name);
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_needs_create_object_on_the_deepest_existing_ancestor(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    for prof in PROFILES {
        let ctx = ctx(&e, &alice, prof);
        let r = create(&ctx, CreateReq { path: p(&format!("/{ZONE}/home/{ADMIN}/x/y")), parents: true }).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: {r:?}", prof.name);
        let r = create(&ctx, CreateReq { path: p("/otherZone"), parents: false }).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{}: top level needs admin, got {r:?}", prof.name);
    }
    assert!(!exists(&e, "/otherZone").await);
    let ctx = ctx(&e, &admin, &Profile::IRODS_WIRE);
    create(&ctx, CreateReq { path: p("/otherZone"), parents: false }).await.unwrap();
    assert!(exists(&e, "/otherZone").await);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_inherits_acls_by_flag(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let admin = claims(&e, ADMIN).await;
    let parent = mkdir(&e, &alice, &format!("/{ZONE}/home/{ALICE}/shared"), false).await.unwrap();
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
    for prof in PROFILES {
        let leaf = format!("/{ZONE}/home/{ALICE}/shared/{}/deep", prof.name);
        let ctx = ctx(&e, &alice, prof);
        let id = create(&ctx, CreateReq { path: p(&leaf), parents: true }).await.unwrap();
        let row = collections::by_id(&mut e.state.pool.acquire().await.unwrap(), id).await.unwrap().unwrap();
        assert!(row.inherit, "{}: flag propagates down the new chain", prof.name);
        let level: i16 = sqlx::query_scalar(
            "SELECT permission_level FROM acls WHERE target_kind = $1 AND target_id = $2 AND principal_id = $3",
        )
        .bind(TargetKind::Collection)
        .bind(id)
        .bind(admin.principal_id)
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
        assert_eq!(level, 1050, "{}", prof.name);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn remove_trashes_purges_and_protects(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let trash_home = format!("/{ZONE}/trash/home/{ALICE}");
    mkdir(&e, &alice, &format!("{home}/a_1/b"), true).await.unwrap();
    let wctx = ctx(&e, &alice, &Profile::IRODS_WIRE);
    let rm = |path: &str, recursive, mode| RemoveReq { path: p(path), recursive, mode };

    assert!(matches!(remove(&wctx, rm(&format!("{home}/a_1"), false, RemoveMode::Trash)).await, Err(OpError::NotEmpty)));
    assert!(matches!(remove(&wctx, rm(&format!("{home}/nope"), true, RemoveMode::Trash)).await, Err(OpError::NotFound(_))));

    // Trash keeps the relative path, with the subtree.
    remove(&wctx, rm(&format!("{home}/a_1"), true, RemoveMode::Trash)).await.unwrap();
    assert!(!exists(&e, &format!("{home}/a_1")).await);
    assert!(exists(&e, &format!("{trash_home}/a_1/b")).await);

    // The same name again gets a suffix instead of colliding.
    mkdir(&e, &alice, &format!("{home}/a_1"), false).await.unwrap();
    remove(&wctx, rm(&format!("{home}/a_1"), true, RemoveMode::Trash)).await.unwrap();
    let in_trash: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM collections WHERE path LIKE $1")
        .bind(format!("{trash_home}/a\\_1%"))
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(in_trash, 3, "a_1, a_1/b and a_1.<suffix>");

    // Removing something in the trash purges it; removing the trash home empties it.
    remove(&wctx, rm(&format!("{trash_home}/a_1"), true, RemoveMode::Trash)).await.unwrap();
    assert!(!exists(&e, &format!("{trash_home}/a_1/b")).await);
    remove(&wctx, rm(&trash_home, true, RemoveMode::Trash)).await.unwrap();
    assert!(exists(&e, &trash_home).await);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM collections WHERE path LIKE $1")
        .bind(format!("{trash_home}/%"))
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    // Purge deletes outright.
    mkdir(&e, &alice, &format!("{home}/gone"), false).await.unwrap();
    remove(&wctx, rm(&format!("{home}/gone"), false, RemoveMode::Purge)).await.unwrap();
    assert!(!exists(&e, &format!("{home}/gone")).await);
    assert!(!exists(&e, &format!("{trash_home}/gone")).await);

    // Zone collections stay, even for an admin.
    let admin = claims(&e, ADMIN).await;
    let actx = ctx(&e, &admin, &Profile::IRODS_WIRE);
    for prot in [format!("/{ZONE}"), format!("/{ZONE}/home"), format!("/{ZONE}/trash"), format!("/{ZONE}/trash/home")] {
        let r = remove(&actx, rm(&prot, true, RemoveMode::Purge)).await;
        assert!(matches!(r, Err(OpError::Denied(_))), "{prot}: {r:?}");
    }
    // Someone else's collection needs DeleteObject.
    let r = remove(&wctx, rm(&format!("/{ZONE}/home/{ADMIN}"), true, RemoveMode::Trash)).await;
    assert!(matches!(r, Err(OpError::Denied(_))), "{r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn trash_object_layouts(pool: PgPool) {
    let e = env(pool).await;
    let alice = claims(&e, ALICE).await;
    let home = format!("/{ZONE}/home/{ALICE}");
    let coll = mkdir(&e, &alice, &format!("{home}/d"), false).await.unwrap();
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

    // HTTP: flat in the trash home, where `rods-cli irmtrash` looks.
    let a = obj("a.txt").await;
    super::unlink::trash_object(&ctx(&e, &alice, &Profile::HTTP), a, &p(&format!("{home}/d/a.txt"))).await.unwrap();
    assert_eq!(where_is(a).await, format!("{trash_home}/a.txt"));
    // Wire: the path below the home is kept.
    let b = obj("b.txt").await;
    super::unlink::trash_object(&ctx(&e, &alice, &Profile::IRODS_WIRE), b, &p(&format!("{home}/d/b.txt"))).await.unwrap();
    assert_eq!(where_is(b).await, format!("{trash_home}/d/b.txt"));
    // A taken name gets a suffix.
    let a2 = obj("a.txt").await;
    super::unlink::trash_object(&ctx(&e, &alice, &Profile::HTTP), a2, &p(&format!("{home}/d/a.txt"))).await.unwrap();
    let moved = where_is(a2).await;
    assert!(moved.starts_with(&format!("{trash_home}/a.txt.")), "{moved}");

    super::unlink::purge_object(&ctx(&e, &alice, &Profile::IRODS_WIRE), a).await.unwrap();
    let left: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM data_objects WHERE object_id = $1)")
        .bind(a)
        .fetch_one(&e.state.pool)
        .await
        .unwrap();
    assert!(!left);
}

#[test]
fn trash_layouts() {
    use crate::ctx::TrashLayout;
    assert_eq!(Profile::HTTP.trash_layout, TrashLayout::Flat);
    assert_eq!(Profile::IRODS_WIRE.trash_layout, TrashLayout::Mirror);
}
