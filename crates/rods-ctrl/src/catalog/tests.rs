//! Catalog read side against a real PostgreSQL (`--features db-tests`, `DATABASE_URL`).

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::resolve::Target;
use super::{collections, objects, resolve};
use crate::path::LogicalPath;

fn p(s: &str) -> LogicalPath {
    LogicalPath::parse(s).unwrap()
}

async fn user(c: &mut PgConnection) -> Uuid {
    let zone = Uuid::new_v4();
    sqlx::query("INSERT INTO zones (zone_id, name) VALUES ($1, 'tempZone')")
        .bind(zone)
        .execute(&mut *c)
        .await
        .unwrap();
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO principals (principal_id, zone_id, name, kind) VALUES ($1, $2, 'alice', 'user')")
        .bind(id)
        .bind(zone)
        .execute(&mut *c)
        .await
        .unwrap();
    id
}

async fn coll(c: &mut PgConnection, path: &str, parent: Option<Uuid>, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO collections (collection_id, parent_id, path, owner_id) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(parent)
        .bind(path)
        .bind(owner)
        .execute(&mut *c)
        .await
        .unwrap();
    id
}

async fn obj(c: &mut PgConnection, coll_id: Uuid, name: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO data_objects (object_id, collection_id, name, owner_id) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(coll_id)
        .bind(name)
        .bind(owner)
        .execute(&mut *c)
        .await
        .unwrap();
    id
}

/// `/`, `/tempZone`, `/tempZone/home`, `/tempZone/home/run_1`, `/tempZone/home/runX1`,
/// `/tempZone/home/50%`, `/tempZone/home/ü`, and objects in some of them.
struct Tree {
    owner: Uuid,
    home: Uuid,
    run_1: Uuid,
    run_x1: Uuid,
    pct: Uuid,
    uml: Uuid,
    file: Uuid,
}

async fn tree(c: &mut PgConnection) -> Tree {
    let owner = user(c).await;
    let root = coll(c, "/", None, owner).await;
    let zone = coll(c, "/tempZone", Some(root), owner).await;
    let home = coll(c, "/tempZone/home", Some(zone), owner).await;
    let run_1 = coll(c, "/tempZone/home/run_1", Some(home), owner).await;
    let run_x1 = coll(c, "/tempZone/home/runX1", Some(home), owner).await;
    let pct = coll(c, "/tempZone/home/50%", Some(home), owner).await;
    let uml = coll(c, "/tempZone/home/ü", Some(home), owner).await;
    coll(c, "/tempZone/home/run_1/sub", Some(run_1), owner).await;
    coll(c, "/tempZone/home/runX1/sub", Some(run_x1), owner).await;
    let file = obj(c, uml, "größe.txt", owner).await;
    obj(c, home, "top.dat", owner).await;
    Tree {
        owner,
        home,
        run_1,
        run_x1,
        pct,
        uml,
        file,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn collections_find_and_require(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;

    let home = collections::require(&mut c, &p("/tempZone/home"))
        .await
        .unwrap();
    assert_eq!(home.id, t.home);
    assert_eq!(home.path.as_str(), "/tempZone/home");
    assert_eq!(home.owner_id, t.owner);
    assert!(
        home.legacy_id.is_some(),
        "legacy_id comes from the sequence"
    );
    assert!(!home.inherit);

    assert_eq!(
        collections::find_id(&mut c, &p("/tempZone/home/ü"))
            .await
            .unwrap(),
        Some(t.uml)
    );
    assert_eq!(
        collections::find_id_raw(&mut c, "/tempZone/home/50%")
            .await
            .unwrap(),
        Some(t.pct)
    );
    assert!(collections::find(&mut c, &p("/tempZone/nope"))
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        collections::require(&mut c, &p("/tempZone/nope")).await,
        Err(crate::error::OpError::NotFound(_))
    ));
    let by_id = collections::by_id(&mut c, t.run_1).await.unwrap().unwrap();
    assert_eq!(by_id.parent_id, Some(t.home));
    assert_eq!(
        collections::require(&mut c, &LogicalPath::root())
            .await
            .unwrap()
            .parent_id,
        None
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn inherit_flag(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;
    sqlx::query("UPDATE collections SET coll_inheritance = '1' WHERE collection_id = $1")
        .bind(t.run_1)
        .execute(&mut *c)
        .await
        .unwrap();
    assert!(
        collections::by_id(&mut c, t.run_1)
            .await
            .unwrap()
            .unwrap()
            .inherit
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn descendants_use_an_escaped_prefix(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;

    // An unescaped `run_1/%` would also match `runX1/sub`.
    let below_run_1 = collections::descendant_ids(&mut c, &p("/tempZone/home/run_1"))
        .await
        .unwrap();
    assert_eq!(below_run_1.len(), 1);
    let sub: Uuid = sqlx::query_scalar(
        "SELECT collection_id FROM collections WHERE path = '/tempZone/home/run_1/sub'",
    )
    .fetch_one(&mut *c)
    .await
    .unwrap();
    assert_eq!(below_run_1, [sub]);
    assert!(
        collections::descendant_ids(&mut c, &p("/tempZone/home/50%"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        collections::descendant_ids(&mut c, &p("/tempZone/home/runX1"))
            .await
            .unwrap()
            .len(),
        1
    );
    let _ = (t.run_x1, t.pct);
}

#[sqlx::test(migrations = "../../migrations")]
async fn has_children(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;
    assert!(collections::has_children(&mut c, t.home).await.unwrap());
    assert!(
        collections::has_children(&mut c, t.uml).await.unwrap(),
        "holds an object only"
    );
    assert!(!collections::has_children(&mut c, t.pct).await.unwrap());
}

#[sqlx::test(migrations = "../../migrations")]
async fn objects_find(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;

    let o = objects::find(&mut c, t.uml, "größe.txt")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (o.id, o.coll_id, o.name.as_str()),
        (t.file, t.uml, "größe.txt")
    );
    assert_eq!(o.data_type_name, "generic");
    assert_eq!(
        objects::find_id(&mut c, t.uml, "größe.txt").await.unwrap(),
        Some(t.file)
    );
    assert!(objects::find(&mut c, t.uml, "nope")
        .await
        .unwrap()
        .is_none());

    let o = objects::require_by_path(&mut c, &p("/tempZone/home/ü/größe.txt"))
        .await
        .unwrap();
    assert_eq!(o.id, t.file);
    assert!(objects::find_by_path(&mut c, &p("/tempZone/home/ü/nope"))
        .await
        .unwrap()
        .is_none());
    assert!(objects::find_by_path(&mut c, &LogicalPath::root())
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        objects::by_id(&mut c, t.file).await.unwrap().unwrap().name,
        "größe.txt"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn resolve_prefers_collections(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let t = tree(&mut c).await;

    match resolve(&mut c, &p("/tempZone/home")).await.unwrap() {
        Some(Target::Collection(r)) => assert_eq!(r.id, t.home),
        other => panic!("{other:?}"),
    }
    match resolve(&mut c, &p("/tempZone/home/ü/größe.txt"))
        .await
        .unwrap()
    {
        Some(t2 @ Target::Object(_)) => {
            assert_eq!(t2.id(), t.file);
            assert_eq!(t2.kind_str(), "object");
            assert_eq!(t2.owner_id(), t.owner);
        }
        other => panic!("{other:?}"),
    }
    assert!(resolve(&mut c, &p("/tempZone/home/missing"))
        .await
        .unwrap()
        .is_none());

    // A collection and an object with the same path: the collection wins.
    obj(&mut c, t.home, "run_1", t.owner).await;
    assert!(matches!(
        resolve(&mut c, &p("/tempZone/home/run_1")).await.unwrap(),
        Some(Target::Collection(_))
    ));
    assert!(super::resolve::require(&mut c, &p("/x")).await.is_err());
}

#[sqlx::test(migrations = "../../migrations")]
async fn prune_outbox_drops_old_rows_only(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    for age in ["10 days", "9 days", "1 hour"] {
        sqlx::query(&format!(
            "INSERT INTO outbox_events (topic, payload, created_at) VALUES ('t', '{{}}', NOW() - INTERVAL '{age}')"
        ))
        .execute(&mut *c)
        .await
        .unwrap();
    }
    let week = 7 * 24 * 3600;
    assert_eq!(
        super::prune_outbox(&mut c, week, 1).await.unwrap(),
        1,
        "batch of one"
    );
    assert_eq!(super::prune_outbox(&mut c, week, 10).await.unwrap(), 1);
    assert_eq!(super::prune_outbox(&mut c, week, 10).await.unwrap(), 0);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox_events")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(left, 1);
}
