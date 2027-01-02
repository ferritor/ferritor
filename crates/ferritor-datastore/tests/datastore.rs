//! Runs against the data DB from `DATA_DATABASE_URL` (`.env`). Each test gets
//! its own freshly migrated database (see `ferritor-testkit`).

use std::time::Duration;

use ferritor_core::labels::Labels;
use ferritor_core::path::{Namespace, SecretPath};
use ferritor_datastore::{
    Change, ChangeMark, Changes, Claim, Datastore, DatastoreError, Lease, MIGRATOR, NewLease,
    Reclaimed, Rewrapped, RowKey, RunEnd, TargetAddress, Task,
};
use ferritor_testkit::data::insert_version;
use ferritor_testkit::{TestDatabase, TestResult};

struct TestDb {
    db: TestDatabase,
    store: Datastore,
}

impl TestDb {
    async fn new() -> TestResult<Self> {
        let db = TestDatabase::new("DATA_DATABASE_URL", "ferritor_data_test", &MIGRATOR).await?;
        let store = Datastore::new(db.pool().clone());
        Ok(Self { db, store })
    }

    /// Stores the next version of `path` with recognisable fake bytes.
    async fn put(&self, path: &str) -> TestResult<u32> {
        let pending = self.store.begin_put(&SecretPath::parse(path)?).await?;
        let version = pending.version();
        let ciphertext = format!("ct:{path}@{version}");
        pending
            .insert(ciphertext.as_bytes(), b"dek", 1)
            .await?
            .commit()
            .await?;
        Ok(version)
    }

    /// Deletes and commits; returns how many versions were marked.
    async fn delete(&self, path: &str) -> TestResult<u64> {
        let pending = self.store.begin_delete(&SecretPath::parse(path)?).await?;
        let count = pending.count();
        pending.commit().await?;
        Ok(count)
    }

    async fn destroy(self) -> TestResult<()> {
        self.db.destroy().await
    }
}

type TestError = Box<dyn std::error::Error + Send + Sync>;

fn ns(name: &str) -> TestResult<Namespace> {
    Ok(Namespace::parse(name)?)
}

fn p(path: &str) -> TestResult<SecretPath> {
    Ok(SecretPath::parse(path)?)
}

#[tokio::test]
async fn puts_create_increasing_versions() {
    let db = TestDb::new().await.unwrap();
    assert_eq!(db.put("app/db").await.unwrap(), 1);
    assert_eq!(db.put("app/db").await.unwrap(), 2);
    assert_eq!(db.put("app/other").await.unwrap(), 1);
    db.destroy().await.unwrap();
}

/// Puts to one path queue on its lock instead of racing for a number.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_put_to_a_path_waits_and_gets_the_next_version() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    let first = db.store.begin_put(&path).await.unwrap();
    assert_eq!(first.version(), 1);

    let store = db.store.clone();
    let second = tokio::spawn({
        let path = path.clone();
        async move { store.begin_put(&path).await.map(|p| p.version()) }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    first
        .insert(b"a", b"dek", 1)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert_eq!(second.await.unwrap().unwrap(), 2);
    db.destroy().await.unwrap();
}

/// A put sees the latest live version under the path's lock: what a
/// check-and-set compares against.
#[tokio::test]
async fn a_put_sees_the_latest_live_version() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    let latest = |db: &TestDb| {
        let (store, path) = (db.store.clone(), path.clone());
        async move {
            let pending = store.begin_put(&path).await.unwrap();
            (pending.latest(), pending.version())
        }
    };
    assert_eq!(latest(&db).await, (None, 1));
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    assert_eq!(latest(&db).await, (Some(2), 3));
    // Deleted: no live version, but the numbers still move on.
    db.delete("app/db").await.unwrap();
    assert_eq!(latest(&db).await, (None, 3));
    db.destroy().await.unwrap();
}

/// A delete takes the path's write lock too: it waits for a put in
/// progress and then deletes that version as well, so no put can pass a
/// check-and-set against a state a delete is about to change (or survive a
/// delete it raced).
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_waits_for_a_put_in_progress_and_deletes_it_too() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    db.put("app/db").await.unwrap();
    let put = db.store.begin_put(&path).await.unwrap();
    assert_eq!(put.latest(), Some(1));

    let store = db.store.clone();
    let delete = tokio::spawn({
        let path = path.clone();
        async move {
            let pending = store.begin_delete(&path).await?;
            let count = pending.count();
            pending.commit().await?;
            Ok::<_, ferritor_datastore::DatastoreError>(count)
        }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    put.insert(b"a", b"dek", 1)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert_eq!(delete.await.unwrap().unwrap(), 2);
    assert!(db.store.get(&path, None).await.unwrap().is_none());
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn puts_to_different_paths_do_not_wait_for_each_other() {
    let db = TestDb::new().await.unwrap();
    let a = db.store.begin_put(&p("app/a").unwrap()).await.unwrap();
    // Would block (and time the test out) if it shared app/a's lock.
    let b = db.store.begin_put(&p("app/b").unwrap()).await.unwrap();
    b.insert(b"b", b"dek", 1)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    a.insert(b"a", b"dek", 1)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn a_dropped_put_stores_nothing_and_releases_the_lock() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    drop(db.store.begin_put(&path).await.unwrap());
    let again = db.store.begin_put(&path).await.unwrap();
    assert_eq!(again.version(), 1);
    drop(again);
    assert!(db.store.get(&path, None).await.unwrap().is_none());
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn a_staged_put_dropped_before_commit_stores_nothing() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    let pending = db.store.begin_put(&path).await.unwrap();
    drop(pending.insert(b"a", b"dek", 1).await.unwrap());
    assert!(db.store.get(&path, None).await.unwrap().is_none());
    // The lock went with it, and the number wasn't used up.
    assert_eq!(db.store.begin_put(&path).await.unwrap().version(), 1);
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn a_delete_dropped_before_commit_deletes_nothing() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    let pending = db.store.begin_delete(&p("app/db").unwrap()).await.unwrap();
    assert_eq!(pending.count(), 1);
    drop(pending);
    assert!(
        db.store
            .get(&p("app/db").unwrap(), None)
            .await
            .unwrap()
            .is_some()
    );
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn get_returns_latest_or_a_given_version() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();

    let latest = db
        .store
        .get(&p("app/db").unwrap(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.metadata.version, 2);
    assert_eq!(latest.ciphertext, b"ct:app/db@2");
    assert_eq!(
        (latest.wrapped_dek.as_slice(), latest.kek_version),
        (&b"dek"[..], 1)
    );

    let first = db
        .store
        .get(&p("app/db").unwrap(), Some(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.ciphertext, b"ct:app/db@1");
    assert!(
        db.store
            .get(&p("app/db").unwrap(), Some(3))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.store
            .get(&p("app/none").unwrap(), None)
            .await
            .unwrap()
            .is_none()
    );
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn delete_hides_every_version_and_numbers_are_never_reused() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();

    assert_eq!(db.delete("app/db").await.unwrap(), 2);
    assert!(
        db.store
            .get(&p("app/db").unwrap(), None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.store
            .get(&p("app/db").unwrap(), Some(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.store
            .list(None, None, 100, &Labels::new(), false)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(db.delete("app/db").await.unwrap(), 0);

    // A new put continues the numbering: version 1 stays a deleted row.
    assert_eq!(db.put("app/db").await.unwrap(), 3);
    let latest = db
        .store
        .get(&p("app/db").unwrap(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.metadata.version, 3);
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn list_matches_whole_segments_and_returns_latest_versions() {
    let db = TestDb::new().await.unwrap();
    // Near misses around `app/db`: `0` sorts right after `/`, `.` before it.
    for path in [
        "app/db",
        "app/db/a",
        "app/db/b",
        "app/db/b",
        "app/db0",
        "app/db.old",
        "apps/x",
    ] {
        db.put(path).await.unwrap();
    }
    let listed = |prefix: Option<&str>| {
        let store = db.store.clone();
        let prefix = prefix.map(|s| p(s).unwrap());
        async move {
            store
                .list(prefix.as_ref(), None, 100, &Labels::new(), false)
                .await
                .unwrap()
                .into_iter()
                .map(|m| (m.metadata.path.to_string(), m.metadata.version))
                .collect::<Vec<_>>()
        }
    };

    assert_eq!(
        listed(Some("app/db")).await,
        [("app/db/a".to_owned(), 1), ("app/db/b".to_owned(), 2)]
    );
    assert_eq!(listed(Some("app")).await.len(), 5);
    assert_eq!(listed(None).await.len(), 6);
    assert!(listed(Some("nothing")).await.is_empty());
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn list_pages_by_the_last_path_without_leaving_the_prefix() {
    let db = TestDb::new().await.unwrap();
    // `app` itself sorts between a cursor `a` and `app`'s descendants.
    for path in ["app", "app/a", "app/b", "app/b", "app/c", "apps/x", "b"] {
        db.put(path).await.unwrap();
    }
    let page = |prefix: Option<&str>, after: Option<&str>, limit: u32| {
        let store = db.store.clone();
        let prefix = prefix.map(|s| p(s).unwrap());
        let after = after.map(|s| p(s).unwrap());
        async move {
            store
                .list(
                    prefix.as_ref(),
                    after.as_ref(),
                    limit,
                    &Labels::new(),
                    false,
                )
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.metadata.path.to_string())
                .collect::<Vec<_>>()
        }
    };

    assert_eq!(page(None, None, 2).await, ["app", "app/a"]);
    // One row per path even though `app/b` has two versions.
    assert_eq!(page(None, Some("app/a"), 2).await, ["app/b", "app/c"]);
    assert_eq!(page(None, Some("app/c"), 2).await, ["apps/x", "b"]);
    assert!(page(None, Some("b"), 2).await.is_empty());
    assert_eq!(
        page(Some("app"), Some("app/a"), 10).await,
        ["app/b", "app/c"]
    );
    // A cursor outside the prefix never widens it: before it, the range's
    // own lower bound still holds; past it, nothing.
    assert_eq!(
        page(Some("app"), Some("a"), 10).await,
        ["app/a", "app/b", "app/c"]
    );
    assert!(page(Some("app"), Some("apps/x"), 10).await.is_empty());
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn a_stalled_database_times_out() {
    let db = TestDb::new().await.unwrap();
    let mut stall = db.db.pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE secret_versions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *stall)
        .await
        .unwrap();

    let bounded = db.store.clone().with_timeout(Duration::from_millis(200));
    let started = std::time::Instant::now();
    assert!(matches!(
        bounded.get(&p("app/db").unwrap(), None).await,
        Err(DatastoreError::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    stall.rollback().await.unwrap();
    db.destroy().await.unwrap();
}

/// A put stuck behind another put to the same path gives up on its own,
/// with a "busy, retry" error rather than a generic timeout.
#[tokio::test]
async fn a_put_waiting_too_long_for_the_path_lock_is_busy() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    let holder = db.store.begin_put(&path).await.unwrap();

    let impatient = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(100));
    assert!(matches!(
        impatient.begin_put(&path).await,
        Err(DatastoreError::Busy(_))
    ));
    drop(holder);
    db.destroy().await.unwrap();
}

/// The put transaction's lock_timeout also bounds the insert's wait on the
/// primary key. That wait needs a row written outside `begin_put`'s lock;
/// it must still come back as "busy", not an internal error.
#[tokio::test]
async fn an_insert_stuck_on_a_foreign_row_is_busy() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    let mut foreign = db.db.pool().begin().await.unwrap();
    insert_version(&mut foreign, "app/db", 2, 1).await.unwrap();

    let impatient = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(100));
    // The foreign row is uncommitted, so this put also picks version 2.
    let pending = impatient.begin_put(&p("app/db").unwrap()).await.unwrap();
    assert_eq!(pending.version(), 2);
    assert!(matches!(
        pending.insert(b"a", b"dek", 1).await,
        Err(DatastoreError::Busy(_))
    ));
    foreign.rollback().await.unwrap();
    db.destroy().await.unwrap();
}

/// No connection free within the pool's acquire timeout is an overloaded
/// database: `Timeout`, like the client-side bound, not an internal error.
#[tokio::test]
async fn an_exhausted_pool_is_a_timeout() {
    let db = TestDb::new().await.unwrap();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy_with((*db.db.pool().connect_options()).clone());
    // Opening the one connection falls under the same 100 ms, which a busy
    // machine can take longer than (CI did): retried until it opens. The
    // timeout under test is the next acquire's, with it held.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let only_connection = loop {
        match pool.acquire().await {
            Ok(connection) => break connection,
            Err(e) if std::time::Instant::now() > deadline => {
                panic!("no connection within 10 s: {e}")
            }
            Err(_) => {}
        }
    };
    // The client-side bound is far away: the pool's timeout fires first.
    let store = Datastore::new(pool.clone()).with_timeout(Duration::from_secs(5));
    assert!(matches!(
        store.get(&p("app/db").unwrap(), None).await,
        Err(DatastoreError::Timeout)
    ));
    drop(only_connection);
    pool.close().await;
    db.destroy().await.unwrap();
}

/// Stores `path` with its DEK wrapped by `kek_version`.
async fn put_with_kek(db: &TestDb, path: &str, kek_version: u32) -> TestResult<()> {
    let pending = db.store.begin_put(&SecretPath::parse(path)?).await?;
    pending
        .insert(b"ct", b"old-wrap", kek_version)
        .await?
        .commit()
        .await?;
    Ok(())
}

#[tokio::test]
async fn wrapped_by_pages_through_one_kek_version_in_key_order() {
    let db = TestDb::new().await.unwrap();
    for path in ["app/a", "app/b", "app/c", "app/d", "app/e"] {
        put_with_kek(&db, path, 1).await.unwrap();
    }
    put_with_kek(&db, "app/other", 2).await.unwrap();
    // Another namespace's version 1 isn't app's.
    put_with_kek(&db, "billing/x", 1).await.unwrap();
    // Deleted rows still count: their DEKs are wrapped too.
    db.delete("app/e").await.unwrap();
    let app = ns("app").unwrap();

    let mut seen = Vec::new();
    let mut after = RowKey::FIRST;
    loop {
        let page = db.store.wrapped_by(&app, 1, after, 2).await.unwrap();
        let Some(last) = page.last() else { break };
        after = last.key;
        assert!(page.len() <= 2);
        seen.extend(page.into_iter().map(|w| w.path.to_string()));
    }
    // uuidv7 path ids are time-ordered, so key order is the order the paths
    // were first written here.
    assert_eq!(seen, ["app/a", "app/b", "app/c", "app/d", "app/e"]);
    assert!(db.store.any_wrapped_by(&app, 1).await.unwrap());
    assert!(!db.store.any_wrapped_by(&app, 3).await.unwrap());
    assert!(
        !db.store
            .any_wrapped_by(&ns("other").unwrap(), 1)
            .await
            .unwrap()
    );
    db.destroy().await.unwrap();
}

/// Rewrap is compare-and-set: rows that already moved on are left alone.
#[tokio::test]
async fn rewrap_only_moves_rows_still_on_the_old_kek() {
    let db = TestDb::new().await.unwrap();
    put_with_kek(&db, "app/a", 1).await.unwrap();
    put_with_kek(&db, "app/b", 1).await.unwrap();
    let app = ns("app").unwrap();
    let rows = db
        .store
        .wrapped_by(&app, 1, RowKey::FIRST, 10)
        .await
        .unwrap();
    let rewrapped: Vec<Rewrapped> = rows
        .iter()
        .map(|w| Rewrapped {
            key: w.key,
            wrapped_dek: b"new-wrap".to_vec(),
        })
        .collect();

    assert_eq!(db.store.rewrap(&app, 1, 3, &rewrapped).await.unwrap(), 2);
    // A second, late pass with the same rows changes nothing.
    assert_eq!(db.store.rewrap(&app, 1, 3, &rewrapped).await.unwrap(), 0);
    assert!(!db.store.any_wrapped_by(&app, 1).await.unwrap());
    assert!(db.store.any_wrapped_by(&app, 3).await.unwrap());
    let a = db
        .store
        .get(&p("app/a").unwrap(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (a.kek_version, a.wrapped_dek.as_slice()),
        (3, &b"new-wrap"[..])
    );
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// How many rows `path` has, deleted or not.
async fn rows(db: &TestDb, path: &str) -> TestResult<i64> {
    let count: Option<i64> = sqlx::query_scalar(
        "SELECT count(*) FROM secret_versions v JOIN paths p ON p.id = v.path_id
         WHERE p.path = $1",
    )
    .bind(path)
    .fetch_one(db.db.pool())
    .await?;
    Ok(count.unwrap_or_default())
}

/// Backdates every deletion of `path` by `ago`.
async fn deleted_ago(db: &TestDb, path: &str, ago: &str) -> TestResult<()> {
    sqlx::query(
        "UPDATE secret_versions SET deleted_at = now() - $2::interval
         WHERE path_id = (SELECT id FROM paths WHERE path = $1) AND deleted_at IS NOT NULL",
    )
    .bind(path)
    .bind(ago)
    .execute(db.db.pool())
    .await?;
    Ok(())
}

/// Only rows deleted longer ago than the retention go, oldest first, at
/// most `limit` per call; live rows and recent deletions stay.
#[tokio::test]
async fn purge_removes_only_deletions_past_their_retention() {
    let db = TestDb::new().await.unwrap();
    for path in ["old", "old", "old", "recent", "live"] {
        db.put(path).await.unwrap();
    }
    db.delete("old").await.unwrap();
    db.delete("recent").await.unwrap();
    deleted_ago(&db, "old", "2 hours").await.unwrap();
    deleted_ago(&db, "recent", "10 minutes").await.unwrap();
    let hour = Duration::from_secs(3600);

    assert_eq!(db.store.purge_deleted(hour, 2).await.unwrap(), 2);
    assert_eq!(db.store.purge_deleted(hour, 2).await.unwrap(), 1);
    assert_eq!(db.store.purge_deleted(hour, 2).await.unwrap(), 0);
    assert_eq!(
        (
            rows(&db, "old").await.unwrap(),
            rows(&db, "recent").await.unwrap(),
            rows(&db, "live").await.unwrap()
        ),
        (0, 1, 1)
    );
    // No retention: every deletion goes, still never a live row.
    assert_eq!(db.store.purge_deleted(Duration::ZERO, 10).await.unwrap(), 1);
    assert_eq!(rows(&db, "live").await.unwrap(), 1);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// Purging every row of a path doesn't make its numbers come round again:
/// AAD binds path and version, and a check-and-set's expected version
/// must never match a different secret.
#[tokio::test]
async fn versions_are_never_reused_even_after_a_purge() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    db.delete("app/db").await.unwrap();
    db.store.purge_deleted(Duration::ZERO, 10).await.unwrap();
    assert_eq!(rows(&db, "app/db").await.unwrap(), 0);

    let pending = db.store.begin_put(&p("app/db").unwrap()).await.unwrap();
    assert_eq!((pending.version(), pending.latest()), (3, None));
    // Dropped before committing: the number isn't spent either.
    drop(pending);
    assert_eq!(db.put("app/db").await.unwrap(), 3);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

#[tokio::test]
async fn a_path_at_the_last_version_number_is_exhausted() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    sqlx::query("UPDATE paths SET highest = 2147483647 WHERE path = 'app/db'")
        .execute(db.db.pool())
        .await
        .unwrap();
    assert!(matches!(
        db.store.begin_put(&p("app/db").unwrap()).await,
        Err(DatastoreError::VersionsExhausted(_))
    ));
    db.destroy().await.unwrap();
}

/// Writes a row the way a hand repair (or a restored backup) might: without
/// bumping its path's `highest`.
async fn insert_behind_its_back(db: &TestDb, path: &str, version: i32) -> TestResult<()> {
    insert_version(&mut *db.db.pool().acquire().await?, path, version, 1).await
}

/// `paths.highest` falling behind the rows must not make puts collide on
/// the primary key: the next version clears both records, and the put
/// repairs `highest`.
#[tokio::test]
async fn a_row_written_behind_the_counters_back_is_skipped_past() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    insert_behind_its_back(&db, "app/db", 5).await.unwrap();
    assert_eq!(db.put("app/db").await.unwrap(), 6);
    assert_eq!(db.put("app/db").await.unwrap(), 7);

    // A new path, its counter written at the row's version.
    insert_behind_its_back(&db, "app/new", 3).await.unwrap();
    assert_eq!(db.put("app/new").await.unwrap(), 4);
    db.destroy().await.unwrap();
}

/// Rows at the last version number exhaust the path too, rather than
/// overflowing.
#[tokio::test]
async fn rows_at_the_last_version_number_exhaust_the_path() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    insert_behind_its_back(&db, "app/db", i32::MAX)
        .await
        .unwrap();
    assert!(matches!(
        db.store.begin_put(&p("app/db").unwrap()).await,
        Err(DatastoreError::VersionsExhausted(_))
    ));
    db.destroy().await.unwrap();
}

/// A row another transaction holds (a concurrent purge's batch, a rewrap)
/// is skipped, not waited for: concurrent purges take disjoint batches
/// instead of picking the same rows, the slower one then stopping early.
#[tokio::test]
async fn purge_skips_rows_another_transaction_holds() {
    let db = TestDb::new().await.unwrap();
    for path in ["a", "b", "c"] {
        db.put(path).await.unwrap();
        db.delete(path).await.unwrap();
    }
    let mut held = db.db.pool().begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM secret_versions WHERE path_id = (SELECT id FROM paths WHERE path = 'b')
         FOR UPDATE",
    )
    .execute(&mut *held)
    .await
    .unwrap();

    // Bounded, so waiting on the held row would fail the test, not hang it.
    let store = Datastore::new(db.db.pool().clone()).with_timeout(Duration::from_secs(2));
    assert_eq!(store.purge_deleted(Duration::ZERO, 10).await.unwrap(), 2);
    assert_eq!(rows(&db, "b").await.unwrap(), 1);
    held.rollback().await.unwrap();
    assert_eq!(store.purge_deleted(Duration::ZERO, 10).await.unwrap(), 1);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// Puts `path` through `store` (with its own version limit); returns the
/// version and how many older ones the put trimmed.
async fn put_with(store: &Datastore, path: &str) -> TestResult<(u32, u64)> {
    let staged = store
        .begin_put(&p(path)?)
        .await?
        .insert(b"ct", b"dek", 1)
        .await?;
    let trimmed = staged.trimmed();
    Ok((staged.commit().await?.version, trimmed))
}

/// Live version numbers of `path`, oldest first.
async fn live(db: &TestDb, path: &str) -> TestResult<Vec<i32>> {
    Ok(sqlx::query_scalar(
        "SELECT version FROM secret_versions
         WHERE path_id = (SELECT id FROM paths WHERE path = $1) AND deleted_at IS NULL
         ORDER BY version",
    )
    .bind(path)
    .fetch_all(db.db.pool())
    .await?)
}

/// With a limit, each put keeps only the newest N live versions: older
/// ones become deleted (hidden, purged later), numbering carries on.
#[tokio::test]
async fn a_put_keeps_only_the_newest_versions() {
    let db = TestDb::new().await.unwrap();
    let two = Datastore::new(db.db.pool().clone()).with_max_versions(2);
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (1, 0));
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (2, 0));
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (3, 1));
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (4, 1));
    assert_eq!(live(&db, "app/db").await.unwrap(), [3, 4]);
    let path = p("app/db").unwrap();
    assert!(two.get(&path, Some(2)).await.unwrap().is_none());
    assert_eq!(rows(&db, "app/db").await.unwrap(), 4);

    // Trimmed versions are deleted ones: purged like any other.
    assert_eq!(two.purge_deleted(Duration::ZERO, 10).await.unwrap(), 2);
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (5, 1));
    assert_eq!(live(&db, "app/db").await.unwrap(), [4, 5]);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// Lowering the limit trims a path's excess on its next put; without a
/// limit, every version stays.
#[tokio::test]
async fn a_lowered_limit_applies_on_the_next_put() {
    let db = TestDb::new().await.unwrap();
    let unlimited = Datastore::new(db.db.pool().clone());
    for _ in 0..5 {
        put_with(&unlimited, "app/db").await.unwrap();
    }
    assert_eq!(live(&db, "app/db").await.unwrap(), [1, 2, 3, 4, 5]);

    let one = Datastore::new(db.db.pool().clone()).with_max_versions(1);
    assert_eq!(put_with(&one, "app/db").await.unwrap(), (6, 5));
    assert_eq!(live(&db, "app/db").await.unwrap(), [6]);
    // Other paths are untouched until written.
    put_with(&unlimited, "app/other").await.unwrap();
    put_with(&unlimited, "app/other").await.unwrap();
    assert_eq!(live(&db, "app/other").await.unwrap(), [1, 2]);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// Restores and commits `version` of `path` (the newest deleted if `None`);
/// returns the version restored, if any.
async fn restore(db: &TestDb, path: &str, version: Option<u32>) -> TestResult<Option<u32>> {
    let pending = db.store.begin_restore(&p(path)?, version).await?;
    let restored = pending.restored().map(|m| m.version);
    pending.commit().await?;
    Ok(restored)
}

/// A deleted version comes back: the newest by default (only while none is
/// live; older ones stay deleted), or a given one, and the latest live
/// version moves with it. Nothing comes back that's live, purged, or never
/// was.
#[tokio::test]
async fn a_deleted_version_can_be_restored_until_purged() {
    let db = TestDb::new().await.unwrap();
    for _ in 0..3 {
        db.put("app/db").await.unwrap();
    }
    db.delete("app/db").await.unwrap();
    assert_eq!(restore(&db, "app/db", None).await.unwrap(), Some(3));
    assert_eq!(live(&db, "app/db").await.unwrap(), [3]);
    assert_eq!(restore(&db, "app/db", Some(1)).await.unwrap(), Some(1));
    assert_eq!(live(&db, "app/db").await.unwrap(), [1, 3]);
    let pending = db.store.begin_put(&p("app/db").unwrap()).await.unwrap();
    assert_eq!((pending.latest(), pending.version()), (Some(3), 4));
    drop(pending);

    // Live already, never stored, or purged: nothing to restore.
    assert_eq!(restore(&db, "app/db", Some(3)).await.unwrap(), None);
    assert_eq!(restore(&db, "app/db", Some(9)).await.unwrap(), None);
    assert_eq!(restore(&db, "nothing/here", None).await.unwrap(), None);
    // No version while one is live: nothing, even with version 2 deleted,
    // and the live one reported.
    let pending = db
        .store
        .begin_restore(&p("app/db").unwrap(), None)
        .await
        .unwrap();
    assert_eq!((pending.restored(), pending.live()), (None, Some(3)));
    drop(pending);
    assert_eq!(live(&db, "app/db").await.unwrap(), [1, 3]);
    db.store.purge_deleted(Duration::ZERO, 10).await.unwrap();
    assert_eq!(restore(&db, "app/db", Some(2)).await.unwrap(), None);
    assert_eq!(live(&db, "app/db").await.unwrap(), [1, 3]);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// A path's history: live and deleted versions, newest first, without the
/// purged ones (so with gaps) and without other paths, a page at a time.
#[tokio::test]
async fn the_history_lists_live_and_deleted_versions_newest_first() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    db.delete("app/db").await.unwrap();
    db.store.purge_deleted(Duration::ZERO, 10).await.unwrap();
    db.put("app/db").await.unwrap();
    db.delete("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    // Neighbours by prefix, by whole segment or not: not part of it.
    db.put("app/db2").await.unwrap();
    db.put("app/db/x").await.unwrap();

    let path = p("app/db").unwrap();
    let all = db.store.versions(&path, None, 10).await.unwrap();
    let summary: Vec<(u32, bool)> = all
        .iter()
        .map(|v| (v.metadata.version, v.deleted_at.is_some()))
        .collect();
    assert_eq!(summary, [(5, false), (4, false), (3, true)]);
    assert!(all.iter().all(|v| v.metadata.path == path));

    let first = db.store.versions(&path, None, 2).await.unwrap();
    assert_eq!(
        first.iter().map(|v| v.metadata.version).collect::<Vec<_>>(),
        [5, 4]
    );
    let rest = db.store.versions(&path, Some(4), 2).await.unwrap();
    assert_eq!(
        rest.iter().map(|v| v.metadata.version).collect::<Vec<_>>(),
        [3]
    );
    assert!(
        db.store
            .versions(&path, Some(3), 2)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.store
            .versions(&p("nothing/here").unwrap(), None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    db.destroy().await.unwrap();
}

/// The KEK floor refuses a DEK wrapped by an older KEK, on a put's insert
/// and on a rewrap's update, and only ever goes up.
#[tokio::test]
async fn the_kek_floor_refuses_older_keks_and_never_goes_down() {
    let db = TestDb::new().await.unwrap();
    let app = ns("app").unwrap();
    assert_eq!(db.store.kek_floor(&app).await.unwrap(), 1);
    db.put("app/old").await.unwrap();
    assert_eq!(db.store.raise_kek_floor(&app, 3).await.unwrap(), 3);
    assert_eq!(db.store.raise_kek_floor(&app, 2).await.unwrap(), 3);
    assert_eq!(db.store.kek_floor(&app).await.unwrap(), 3);
    // Another namespace has no floor: its version 1 is fine.
    assert_eq!(
        db.store.kek_floor(&ns("billing").unwrap()).await.unwrap(),
        1
    );
    put_with_kek(&db, "billing/x", 1).await.unwrap();

    let below = db.store.begin_put(&p("app/new").unwrap()).await.unwrap();
    assert!(matches!(
        below.insert(b"a", b"dek", 2).await,
        Err(DatastoreError::BelowKekFloor(2))
    ));
    let at = db.store.begin_put(&p("app/new").unwrap()).await.unwrap();
    // Version 1 again: the refused put stored nothing, its number neither.
    assert_eq!(at.version(), 1);
    at.insert(b"a", b"dek", 3)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();

    // A row already below the floor stays (readable), and may move up, but
    // not to another version below it.
    let row = db
        .store
        .wrapped_by(&app, 1, RowKey::FIRST, 10)
        .await
        .unwrap();
    assert_eq!(row.len(), 1);
    let moved = [Rewrapped {
        key: row[0].key,
        wrapped_dek: b"dek2".to_vec(),
    }];
    assert!(matches!(
        db.store.rewrap(&app, 1, 2, &moved).await,
        Err(DatastoreError::BelowKekFloor(2))
    ));
    assert_eq!(db.store.rewrap(&app, 1, 3, &moved).await.unwrap(), 1);
    assert!(!db.store.any_wrapped_by(&app, 1).await.unwrap());
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// What makes destroying safe: raising the floor waits for the writes in
/// flight, so once it returns, a row they wrote is visible to the
/// any-left check, and no later write can add one.
#[tokio::test(flavor = "multi_thread")]
async fn raising_the_kek_floor_waits_for_writes_in_flight() {
    let db = TestDb::new().await.unwrap();
    let in_flight = db
        .store
        .begin_put(&p("app/late").unwrap())
        .await
        .unwrap()
        .insert(b"a", b"dek", 1)
        .await
        .unwrap();

    let raise = tokio::spawn({
        let store = db.store.clone();
        async move {
            store
                .raise_kek_floor(&Namespace::parse("app")?, 2)
                .await
                .map_err(TestError::from)
        }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    assert!(!raise.is_finished());
    in_flight.commit().await.unwrap();
    assert_eq!(raise.await.unwrap().unwrap(), 2);
    assert!(
        db.store
            .any_wrapped_by(&ns("app").unwrap(), 1)
            .await
            .unwrap()
    );

    // A write that waits for a raise sees the raised floor.
    let mut raising = db.db.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(2, hashtext('app'))")
        .execute(&mut *raising)
        .await
        .unwrap();
    sqlx::query("UPDATE namespaces SET kek_floor = 3 WHERE name = 'app'")
        .execute(&mut *raising)
        .await
        .unwrap();
    let writer = tokio::spawn({
        let store = db.store.clone();
        async move {
            store
                .begin_put(&SecretPath::parse("app/next")?)
                .await?
                .insert(b"a", b"dek", 2)
                .await
                .map(drop)
                .map_err(Into::into)
        }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    raising.commit().await.unwrap();
    let refused: TestResult<()> = writer.await.unwrap();
    assert!(
        matches!(
            refused
                .as_ref()
                .map_err(|e| e.downcast_ref::<DatastoreError>()),
            Err(Some(DatastoreError::BelowKekFloor(2)))
        ),
        "{refused:?}"
    );
    db.destroy().await.unwrap();
}

/// A raise stuck behind a write in flight gives up on its own: "busy,
/// retry", not a generic timeout.
#[tokio::test]
async fn a_kek_floor_raise_waiting_too_long_is_busy() {
    let db = TestDb::new().await.unwrap();
    let in_flight = db
        .store
        .begin_put(&p("app/slow").unwrap())
        .await
        .unwrap()
        .insert(b"a", b"dek", 1)
        .await
        .unwrap();
    let impatient = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(100));
    assert!(matches!(
        impatient.raise_kek_floor(&ns("app").unwrap(), 2).await,
        Err(DatastoreError::KekFloorBusy)
    ));
    drop(in_flight);
    assert_eq!(db.store.kek_floor(&ns("app").unwrap()).await.unwrap(), 1);
    db.destroy().await.unwrap();
}

/// The floor is only sound in READ COMMITTED (a later snapshot could miss
/// a raise), so the trigger refuses writes in any other isolation level,
/// whoever makes them.
#[tokio::test]
async fn a_kek_version_write_outside_read_committed_is_refused() {
    let db = TestDb::new().await.unwrap();
    for level in [
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
    ] {
        let mut tx = db.db.pool().begin().await.unwrap();
        sqlx::query(level).execute(&mut *tx).await.unwrap();
        let refused = insert_version(&mut tx, "app/db", 1, 1).await.unwrap_err();
        let code = refused
            .downcast_ref::<sqlx::Error>()
            .and_then(|e| e.as_database_error())
            .and_then(|e| e.code())
            .map(|code| code.into_owned());
        assert_eq!(code.as_deref(), Some("FR002"), "{level}: {refused}");
    }
    // And in READ COMMITTED it's fine.
    db.put("app/db").await.unwrap();
    db.destroy().await.unwrap();
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Labels merge: set adds or replaces, remove removes, and the last one
/// removed leaves none (and no time they changed). Only for a path that was
/// written, at most 64.
#[tokio::test]
async fn labels_merge_and_are_only_for_written_paths() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    let path = p("app/db").unwrap();
    let change = |set: Labels, remove: &'static [&'static str]| {
        let (store, path) = (db.store.clone(), path.clone());
        async move {
            let remove: Vec<String> = remove.iter().map(|k| (*k).to_owned()).collect();
            store
                .change_labels(&path, &set, &remove)
                .await?
                .commit()
                .await
        }
    };
    assert_eq!(
        change(labels(&[("team", "a"), ("project", "b")]), &[])
            .await
            .unwrap()
            .labels,
        labels(&[("project", "b"), ("team", "a")])
    );
    assert_eq!(
        change(labels(&[("team", "c")]), &["project"])
            .await
            .unwrap()
            .labels,
        labels(&[("team", "c")])
    );
    // The rotation flag as it was before each change, for the audit log.
    let flagged = change(labels(&[("ferritor.rotation", "sox")]), &[])
        .await
        .unwrap();
    assert_eq!(flagged.rotation_before, None);
    let moved = change(labels(&[("ferritor.rotation", "pci")]), &[])
        .await
        .unwrap();
    assert_eq!(moved.rotation_before.as_deref(), Some("sox"));
    let unflagged = change(Labels::new(), &["ferritor.rotation"]).await.unwrap();
    assert_eq!(unflagged.rotation_before.as_deref(), Some("pci"));
    assert_eq!(
        change(Labels::new(), &["team"]).await.unwrap().labels,
        Labels::new()
    );
    let left = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!((left.labels.len(), left.labels_updated_at), (0, None));

    assert!(matches!(
        db.store
            .change_labels(&p("app/never").unwrap(), &labels(&[("team", "a")]), &[])
            .await,
        Err(DatastoreError::NothingStored(_))
    ));
    let many: Labels = (0..65).map(|i| (format!("k{i}"), String::new())).collect();
    assert!(matches!(
        db.store.change_labels(&path, &many, &[]).await,
        Err(DatastoreError::TooManyLabels { count: 65 })
    ));
    // A dropped change keeps nothing.
    drop(
        db.store
            .change_labels(&path, &labels(&[("x", "y")]), &[])
            .await
            .unwrap(),
    );
    assert!(
        db.store
            .path_metadata(&path)
            .await
            .unwrap()
            .unwrap()
            .labels
            .is_empty()
    );
    db.destroy().await.unwrap();
}

/// A path's metadata: first and last write, current and oldest version,
/// how many are stored, labels. A put's labels land in its transaction.
#[tokio::test]
async fn path_metadata_follows_puts_deletes_and_labels() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    assert_eq!(db.store.path_metadata(&path).await.unwrap(), None);
    db.put("app/db").await.unwrap();
    let first = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!(
        (first.current_version, first.oldest_version, first.versions),
        (Some(1), Some(1), 1)
    );
    assert_eq!(first.created_at, first.updated_at);
    assert_eq!((first.labels.len(), first.labels_updated_at), (0, None));

    let pending = db.store.begin_put(&path).await.unwrap();
    let mut staged = pending.insert(b"ct", b"dek", 1).await.unwrap();
    assert_eq!(
        staged
            .set_labels(&labels(&[("team", "a")]))
            .await
            .unwrap()
            .labels,
        labels(&[("team", "a")])
    );
    staged.commit().await.unwrap();
    let second = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!((second.current_version, second.versions), (Some(2), 2));
    assert_eq!(second.created_at, first.created_at);
    assert!(second.updated_at >= first.updated_at);
    assert_eq!(second.labels, labels(&[("team", "a")]));
    assert!(second.labels_updated_at.is_some());

    db.delete("app/db").await.unwrap();
    let deleted = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!(
        (
            deleted.current_version,
            deleted.oldest_version,
            deleted.versions
        ),
        (None, Some(1), 2)
    );
    assert_eq!(deleted.labels, labels(&[("team", "a")]));
    db.destroy().await.unwrap();
}

/// Listing by label: only paths whose labels include every one asked for,
/// within the prefix, paged as usual.
#[tokio::test]
async fn listing_filters_by_labels() {
    let db = TestDb::new().await.unwrap();
    for (path, set) in [
        ("app/a", labels(&[("team", "a"), ("env", "prod")])),
        ("app/b", labels(&[("team", "a")])),
        ("app/c", labels(&[("team", "b")])),
        ("other/d", labels(&[("team", "a"), ("env", "prod")])),
    ] {
        db.put(path).await.unwrap();
        db.store
            .change_labels(&p(path).unwrap(), &set, &[])
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
    }
    db.put("app/e").await.unwrap();
    let list = |prefix: Option<&str>, filter: Labels, after: Option<&str>, limit: u32| {
        let store = db.store.clone();
        let prefix = prefix.map(|s| SecretPath::parse(s).unwrap());
        let after = after.map(|s| SecretPath::parse(s).unwrap());
        async move {
            store
                .list(prefix.as_ref(), after.as_ref(), limit, &filter, false)
                .await
                .map(|rows| {
                    rows.into_iter()
                        .map(|m| m.metadata.path.to_string())
                        .collect::<Vec<_>>()
                })
        }
    };
    let team_a = labels(&[("team", "a")]);
    assert_eq!(
        list(None, team_a.clone(), None, 100).await.unwrap(),
        ["app/a", "app/b", "other/d"]
    );
    assert_eq!(
        list(Some("app"), team_a.clone(), None, 100).await.unwrap(),
        ["app/a", "app/b"]
    );
    assert_eq!(
        list(
            Some("app"),
            labels(&[("team", "a"), ("env", "prod")]),
            None,
            100
        )
        .await
        .unwrap(),
        ["app/a"]
    );
    assert_eq!(
        list(None, team_a.clone(), None, 1).await.unwrap(),
        ["app/a"]
    );
    assert_eq!(
        list(None, team_a, Some("app/a"), 1).await.unwrap(),
        ["app/b"]
    );
    assert!(
        list(None, labels(&[("team", "z")]), None, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        list(Some("app"), Labels::new(), None, 100)
            .await
            .unwrap()
            .len(),
        4
    );
    db.destroy().await.unwrap();
}

/// The labels of `path`, straight from its row (`None` without one).
async fn stored_labels(db: &TestDb, path: &str) -> TestResult<Option<Labels>> {
    let labels: Option<sqlx::types::Json<Labels>> =
        sqlx::query_scalar("SELECT labels FROM paths WHERE path = $1")
            .bind(path)
            .fetch_optional(db.db.pool())
            .await?;
    Ok(labels.map(|labels| labels.0))
}

/// Purging a path's last rows removes its labels too, and its metadata is
/// then gone like its history; the version numbers stay.
#[tokio::test]
async fn purging_a_paths_last_rows_removes_its_labels() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/keep").await.unwrap();
    for target in ["app/db", "app/keep"] {
        db.store
            .change_labels(&p(target).unwrap(), &labels(&[("team", "a")]), &[])
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
    }
    db.delete("app/db").await.unwrap();

    assert_eq!(
        db.store.purge_deleted(Duration::ZERO, 100).await.unwrap(),
        1
    );
    assert_eq!(db.store.path_metadata(&path).await.unwrap(), None);
    assert_eq!(
        stored_labels(&db, "app/db").await.unwrap(),
        Some(Labels::new())
    );
    // Purged first, then the change: nothing stored to label.
    assert!(matches!(
        db.store
            .change_labels(&path, &labels(&[("team", "a")]), &[])
            .await,
        Err(DatastoreError::NothingStored(_))
    ));
    assert_eq!(
        stored_labels(&db, "app/keep").await.unwrap(),
        Some(labels(&[("team", "a")]))
    );
    // The numbering goes on.
    assert_eq!(db.put("app/db").await.unwrap(), 2);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// A label change in flight on a path whose last version purge removes:
/// the purge waits for it, then clears the labels it set, since the path
/// has nothing stored any more. Never labels on a path with nothing stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_purge_clears_the_labels_of_a_change_it_waited_for() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.delete("app/db").await.unwrap();
    let in_flight = db
        .store
        .change_labels(&p("app/db").unwrap(), &labels(&[("team", "a")]), &[])
        .await
        .unwrap();
    let purge = tokio::spawn({
        let store = db.store.clone();
        async move { store.purge_deleted(Duration::ZERO, 100).await }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    in_flight.commit().await.unwrap();
    assert_eq!(purge.await.unwrap().unwrap(), 1);
    assert_eq!(
        stored_labels(&db, "app/db").await.unwrap(),
        Some(Labels::new())
    );
    db.destroy().await.unwrap();
}

/// A put with labels to a path whose last versions purge is removing: the
/// put holds its `paths` row, the purge waits for it, and then sees the new
/// version (its check is a statement of its own, after the lock), so the
/// put's labels stay. One statement would read a snapshot from before the
/// wait and clear them.
#[tokio::test(flavor = "multi_thread")]
async fn a_put_with_labels_keeps_them_through_a_purge_of_older_versions() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.delete("app/db").await.unwrap();
    let path = p("app/db").unwrap();
    let mut staged = db
        .store
        .begin_put(&path)
        .await
        .unwrap()
        .insert(b"ct", b"dek", 1)
        .await
        .unwrap();
    staged.set_labels(&labels(&[("team", "a")])).await.unwrap();
    let purge = tokio::spawn({
        let store = db.store.clone();
        async move { store.purge_deleted(Duration::ZERO, 100).await }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    staged.commit().await.unwrap();
    assert_eq!(purge.await.unwrap().unwrap(), 1);
    let after = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!(
        (after.versions, after.labels),
        (1, labels(&[("team", "a")]))
    );
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// A label change doesn't wait for a purge holding the path's version rows
/// (deleting one, uncommitted): it locks only the `paths` row, and the
/// versions it checks for are still there until the purge commits.
#[tokio::test(flavor = "multi_thread")]
async fn a_label_change_does_not_wait_for_a_purge_of_versions() {
    let db = TestDb::new().await.unwrap();
    let path = p("app/db").unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    let mut purge = db.db.pool().begin().await.unwrap();
    sqlx::query(
        "DELETE FROM secret_versions
         WHERE path_id = (SELECT id FROM paths WHERE path = 'app/db') AND version = 2",
    )
    .execute(&mut *purge)
    .await
    .unwrap();

    let changed = tokio::time::timeout(
        Duration::from_secs(2),
        db.store
            .change_labels(&path, &labels(&[("team", "a")]), &[]),
    )
    .await
    .expect("waited for the purge")
    .unwrap()
    .commit()
    .await
    .unwrap();
    assert_eq!(changed.labels, labels(&[("team", "a")]));
    purge.commit().await.unwrap();
    // Version 1 is still there, and so are the labels.
    let after = db.store.path_metadata(&path).await.unwrap().unwrap();
    assert_eq!(
        (after.versions, after.labels),
        (1, labels(&[("team", "a")]))
    );
    db.destroy().await.unwrap();
}

/// Listing leaves out paths with no live version (deleted, or purged), with
/// a label filter or without, however many of them come first.
#[tokio::test]
async fn listing_skips_paths_with_no_live_version() {
    let db = TestDb::new().await.unwrap();
    for path in ["app/a", "app/b", "app/c", "app/d"] {
        db.put(path).await.unwrap();
        db.store
            .change_labels(&p(path).unwrap(), &labels(&[("team", "a")]), &[])
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
    }
    db.delete("app/a").await.unwrap();
    db.delete("app/b").await.unwrap();
    db.store.purge_deleted(Duration::ZERO, 100).await.unwrap();
    db.delete("app/c").await.unwrap();
    for filter in [Labels::new(), labels(&[("team", "a")])] {
        for prefix in [None, Some(p("app").unwrap())] {
            let listed: Vec<String> = db
                .store
                .list(prefix.as_ref(), None, 1, &filter, false)
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.metadata.path.to_string())
                .collect();
            assert_eq!(listed, ["app/d"], "{filter:?} {prefix:?}");
        }
    }
    db.destroy().await.unwrap();
}

/// The SQLSTATE of a refused write.
fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.into_owned())
}

/// A path's text and a namespace's name never change: the AAD binds the
/// path's text, and a version's namespace must stay its path's.
#[tokio::test]
async fn paths_and_namespace_names_are_immutable() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    for statement in [
        "UPDATE paths SET path = 'app/other' WHERE path = 'app/db'",
        "UPDATE namespaces SET name = 'other' WHERE name = 'app'",
        "UPDATE paths SET namespace_id = uuidv7()",
    ] {
        let refused = sqlx::query(statement)
            .execute(db.db.pool())
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&refused).as_deref(), Some("FR003"), "{statement}");
    }
    db.destroy().await.unwrap();
}

/// A path is in the namespace its text names: a row filed under another
/// namespace (and so under its KEK floor) is refused by the composite
/// foreign key on the path's derived first segment.
#[tokio::test]
async fn a_path_is_in_the_namespace_its_text_names() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("billing/db").await.unwrap();
    let refused = sqlx::query(
        "INSERT INTO paths (namespace_id, path, highest)
         SELECT id, 'app/other', 1 FROM namespaces WHERE name = 'billing'",
    )
    .execute(db.db.pool())
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&refused).as_deref(), Some("23503"));
    // The derived segment can't be set by hand either.
    let refused = sqlx::query(
        "INSERT INTO paths (namespace_id, path, namespace, highest)
         SELECT id, 'app/other', 'billing', 1 FROM namespaces WHERE name = 'billing'",
    )
    .execute(db.db.pool())
    .await
    .unwrap_err();
    assert!(refused.as_database_error().is_some(), "{refused}");
    db.destroy().await.unwrap();
}

/// A version is in its path's namespace: a row claiming another one is
/// refused by the composite foreign key, so the per-namespace KEK queries
/// and the floor can't be steered past it.
#[tokio::test]
async fn a_version_is_in_its_paths_namespace() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("billing/db").await.unwrap();
    let refused = sqlx::query(
        "INSERT INTO secret_versions
             (path_id, namespace_id, version, ciphertext, wrapped_dek, kek_version)
         SELECT p.id, n.id, 5, '\\x00', '\\x00', 1
         FROM paths p, namespaces n WHERE p.path = 'app/db' AND n.name = 'billing'",
    )
    .execute(db.db.pool())
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&refused).as_deref(), Some("23503"));
    let moved = sqlx::query(
        "UPDATE secret_versions SET namespace_id = (SELECT id FROM namespaces WHERE name = 'billing')
         WHERE path_id = (SELECT id FROM paths WHERE path = 'app/db')",
    )
    .execute(db.db.pool())
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&moved).as_deref(), Some("23503"));
    db.destroy().await.unwrap();
}

/// A floor raise in one namespace waits for that namespace's writes only:
/// a write in flight elsewhere doesn't hold it up.
#[tokio::test]
async fn a_floor_raise_waits_only_for_its_own_namespace() {
    let db = TestDb::new().await.unwrap();
    let in_flight = db
        .store
        .begin_put(&p("billing/slow").unwrap())
        .await
        .unwrap()
        .insert(b"a", b"dek", 1)
        .await
        .unwrap();
    let impatient = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(200));
    assert_eq!(
        impatient
            .raise_kek_floor(&ns("app").unwrap(), 2)
            .await
            .unwrap(),
        2
    );
    assert!(matches!(
        impatient.raise_kek_floor(&ns("billing").unwrap(), 2).await,
        Err(DatastoreError::KekFloorBusy)
    ));
    drop(in_flight);
    db.destroy().await.unwrap();
}

/// The per-namespace queries: versions in use, highest version, rows.
#[tokio::test]
async fn kek_queries_are_per_namespace() {
    let db = TestDb::new().await.unwrap();
    put_with_kek(&db, "app/a", 1).await.unwrap();
    put_with_kek(&db, "app/b", 3).await.unwrap();
    put_with_kek(&db, "billing/x", 2).await.unwrap();
    db.delete("app/b").await.unwrap();
    let used: Vec<(String, u32)> = db
        .store
        .kek_versions_in_use()
        .await
        .unwrap()
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect();
    assert_eq!(
        used,
        [
            ("app".to_owned(), 1),
            ("app".to_owned(), 3),
            ("billing".to_owned(), 2)
        ]
    );
    assert_eq!(
        db.store.max_kek_version(&ns("app").unwrap()).await.unwrap(),
        Some(3)
    );
    assert_eq!(
        db.store
            .max_kek_version(&ns("none").unwrap())
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        db.store.namespace_rows(&ns("app").unwrap()).await.unwrap(),
        (2, 1)
    );
    assert_eq!(
        db.store.namespace_rows(&ns("none").unwrap()).await.unwrap(),
        (0, 0)
    );
    db.destroy().await.unwrap();
}

/// Every path whose `current_version` isn't its latest live version (or
/// NULL without one), as `(path, stored, actual)`.
async fn current_versions_astray(
    db: &TestDb,
) -> TestResult<Vec<(String, Option<i32>, Option<i32>)>> {
    Ok(sqlx::query_as(
        "SELECT p.path, p.current_version, live.version
         FROM paths p
         LEFT JOIN LATERAL (
             SELECT max(version) AS version FROM secret_versions
             WHERE path_id = p.id AND deleted_at IS NULL
         ) live ON true
         WHERE p.current_version IS DISTINCT FROM live.version",
    )
    .fetch_all(db.db.pool())
    .await?)
}

/// Fails unless every path's `current_version` is its latest live version
/// (the invariant listings rely on).
async fn assert_current_versions_agree(db: &TestDb) -> TestResult<()> {
    let astray = current_versions_astray(db).await?;
    if astray.is_empty() {
        Ok(())
    } else {
        Err(format!("current_version astray (path, stored, actual): {astray:?}").into())
    }
}

/// `path`'s current version, once every path's is checked against its
/// versions.
async fn current(db: &TestDb, path: &SecretPath) -> TestResult<Option<u32>> {
    assert_current_versions_agree(db).await?;
    let metadata = db.store.path_metadata(path).await?;
    Ok(metadata.and_then(|m| m.current_version))
}

/// `paths.current_version`, what listings read, follows every write that
/// changes a path's latest live version: puts, trims, deletes, restores of
/// older and newer versions, purges; a dropped put leaves it as it was.
#[tokio::test]
async fn the_current_version_follows_every_write() {
    let db = TestDb::new().await.unwrap();
    let two = Datastore::new(db.db.pool().clone()).with_max_versions(2);
    let path = p("app/db").unwrap();
    for _ in 0..4 {
        put_with(&two, "app/db").await.unwrap();
    }
    assert_eq!(current(&db, &path).await.unwrap(), Some(4));
    drop(db.store.begin_put(&path).await.unwrap());
    assert_eq!(current(&db, &path).await.unwrap(), Some(4));
    db.delete("app/db").await.unwrap();
    assert_eq!(current(&db, &path).await.unwrap(), None);
    // An older version back while none is live: it's the current one.
    assert_eq!(restore(&db, "app/db", Some(2)).await.unwrap(), Some(2));
    assert_eq!(current(&db, &path).await.unwrap(), Some(2));
    // A newer one back: it is.
    assert_eq!(restore(&db, "app/db", Some(4)).await.unwrap(), Some(4));
    assert_eq!(current(&db, &path).await.unwrap(), Some(4));
    // An older one back next to it: it stays.
    assert_eq!(restore(&db, "app/db", Some(3)).await.unwrap(), Some(3));
    assert_eq!(current(&db, &path).await.unwrap(), Some(4));
    db.delete("app/db").await.unwrap();
    db.store.purge_deleted(Duration::ZERO, 100).await.unwrap();
    assert_eq!(current(&db, &path).await.unwrap(), None);
    assert_eq!(put_with(&two, "app/db").await.unwrap(), (5, 0));
    assert_eq!(current(&db, &path).await.unwrap(), Some(5));
    db.destroy().await.unwrap();
}

/// A write in a random sequence ([`the_store_matches_a_model_through_any_writes`]),
/// on one of its case's paths.
#[derive(Clone, Debug)]
enum Op {
    Put(usize),
    /// A put through a store keeping 2 live versions: it trims.
    PutTrimming(usize),
    Delete(usize),
    /// One version by number (some never stored, or not live).
    DeleteVersion(usize, u32),
    /// A version by number (some never stored), or the newest deleted.
    Restore(usize, Option<u32>),
    /// Every deleted version, of every case so far.
    Purge,
}

fn op() -> impl proptest::strategy::Strategy<Value = Op> {
    use proptest::prelude::*;
    let path = 0..2_usize;
    prop_oneof![
        3 => path.clone().prop_map(Op::Put),
        2 => path.clone().prop_map(Op::PutTrimming),
        2 => path.clone().prop_map(Op::Delete),
        // Low numbers again: deleting the current one, an older one, and
        // one already deleted are the cases.
        4 => (path.clone(), 1..5_u32).prop_map(|(p, v)| Op::DeleteVersion(p, v)),
        // Low numbers, which a short sequence has stored: restoring an
        // older and a newer deleted version, in either order, is the case
        // that tests a restore's current version.
        4 => (path, proptest::option::of(1..5_u32)).prop_map(|(p, v)| Op::Restore(p, v)),
        1 => Just(Op::Purge),
    ]
}

/// What one path should hold: its counter and each stored version's
/// liveness.
#[derive(Default)]
struct ModelPath {
    highest: u32,
    stored: std::collections::BTreeMap<u32, bool>,
}

impl ModelPath {
    fn current(&self) -> Option<u32> {
        self.stored
            .iter()
            .rev()
            .find_map(|(v, live)| live.then_some(*v))
    }
}

/// Runs `ops` on the paths of namespace `ns` (each case its own) and checks
/// after every step: the invariant, each path's metadata, and the listing,
/// against the model.
async fn run_against_model(db: &TestDb, ns: &str, ops: &[Op]) -> TestResult<()> {
    let trimming = Datastore::new(db.db.pool().clone()).with_max_versions(2);
    let paths: Vec<SecretPath> = (0..2)
        .map(|i| SecretPath::parse(&format!("{ns}/p{i}")))
        .collect::<Result<_, _>>()?;
    let mut model: Vec<ModelPath> = (0..2).map(|_| ModelPath::default()).collect();
    for op in ops {
        match *op {
            Op::Put(i) | Op::PutTrimming(i) => {
                let store = if matches!(op, Op::Put(_)) {
                    &db.store
                } else {
                    &trimming
                };
                let pending = store.begin_put(&paths[i]).await?;
                let m = &mut model[i];
                m.highest += 1;
                if pending.version() != m.highest {
                    return Err(format!(
                        "{op:?}: version {}, expected {}",
                        pending.version(),
                        m.highest
                    )
                    .into());
                }
                pending.insert(b"ct", b"dek", 1).await?.commit().await?;
                m.stored.insert(m.highest, true);
                if matches!(op, Op::PutTrimming(_)) {
                    let live: Vec<u32> = m
                        .stored
                        .iter()
                        .filter(|(_, l)| **l)
                        .map(|(v, _)| *v)
                        .collect();
                    for v in live.iter().rev().skip(2) {
                        m.stored.insert(*v, false);
                    }
                }
            }
            Op::Delete(i) => {
                db.store.begin_delete(&paths[i]).await?.commit().await?;
                model[i].stored.values_mut().for_each(|live| *live = false);
            }
            Op::DeleteVersion(i, version) => {
                let pending = db.store.begin_delete_version(&paths[i], version).await?;
                let deleted = pending.count();
                pending.commit().await?;
                let m = &mut model[i];
                let live = m.stored.get(&version).copied().unwrap_or(false);
                if deleted != u64::from(live) {
                    return Err(format!("{op:?}: deleted {deleted}, expected {live}").into());
                }
                m.stored.entry(version).and_modify(|l| *l = false);
            }
            Op::Restore(i, version) => {
                let pending = db.store.begin_restore(&paths[i], version).await?;
                let restored = pending.restored().map(|m| m.version);
                pending.commit().await?;
                let m = &mut model[i];
                let expected = match version {
                    Some(v) => m.stored.get(&v).is_some_and(|live| !live).then_some(v),
                    None if m.current().is_some() => None,
                    None => m
                        .stored
                        .iter()
                        .rev()
                        .find_map(|(v, live)| (!live).then_some(*v)),
                };
                if restored != expected {
                    return Err(
                        format!("{op:?}: restored {restored:?}, expected {expected:?}").into(),
                    );
                }
                if let Some(v) = expected {
                    m.stored.insert(v, true);
                }
            }
            Op::Purge => {
                db.store.purge_deleted(Duration::ZERO, 10_000).await?;
                for m in &mut model {
                    m.stored.retain(|_, live| *live);
                }
            }
        }
        assert_current_versions_agree(db).await?;
        for (path, m) in paths.iter().zip(&model) {
            let metadata = db.store.path_metadata(path).await?;
            let found = metadata.map(|m| (m.current_version, m.versions));
            let expected = (!m.stored.is_empty()).then(|| {
                (
                    m.current(),
                    u64::try_from(m.stored.len()).unwrap_or(u64::MAX),
                )
            });
            if found != expected {
                return Err(
                    format!("after {op:?}, {path}: {found:?}, expected {expected:?}").into(),
                );
            }
        }
        let listed: Vec<(String, u32)> = db
            .store
            .list(
                Some(&SecretPath::parse(ns)?),
                None,
                100,
                &Labels::new(),
                false,
            )
            .await?
            .into_iter()
            .map(|m| (m.metadata.path.to_string(), m.metadata.version))
            .collect();
        let expected: Vec<(String, u32)> = paths
            .iter()
            .zip(&model)
            .filter_map(|(path, m)| m.current().map(|v| (path.to_string(), v)))
            .collect();
        if listed != expected {
            return Err(format!("after {op:?}: listed {listed:?}, expected {expected:?}").into());
        }
    }
    Ok(())
}

/// Random sequences of puts (trimming or not), deletes (whole or one
/// version), restores and purges
/// keep the store where a model of it says: version numbers, each path's
/// current version (`paths.current_version`, checked against the versions
/// themselves) and version count, and the listing. One database for every
/// case, a namespace per case (shrinking runs more of them).
#[test]
fn the_store_matches_a_model_through_any_writes() {
    use proptest::test_runner::{Config, TestCaseError, TestRunner};

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let db = runtime.block_on(TestDb::new()).unwrap();
    let case = std::sync::atomic::AtomicU32::new(0);
    let mut runner = TestRunner::new(Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&proptest::collection::vec(op(), 1..32), |ops| {
        let ns = format!(
            "c{}",
            case.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        runtime
            .block_on(run_against_model(&db, &ns, &ops))
            .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    runtime.block_on(db.destroy()).unwrap();
    result.unwrap();
}

/// A namespace's `paths` rows are reclaimed only when it has no version at
/// all (a deleted one counts), its labels with them; the highest version
/// they reached stays, and its paths number on past it afterwards. Other
/// namespaces are untouched.
#[tokio::test]
async fn reclaimed_paths_never_give_a_version_number_twice() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/other").await.unwrap();
    db.put("keep/x").await.unwrap();
    db.delete("app/db").await.unwrap();
    assert_eq!(
        db.store.reclaim_paths(&ns("app").unwrap()).await.unwrap(),
        Reclaimed::NotEmpty {
            rows: 3,
            deleted: 2
        }
    );
    sqlx::query(
        "DELETE FROM secret_versions
         WHERE namespace_id = (SELECT id FROM namespaces WHERE name = 'app')",
    )
    .execute(db.db.pool())
    .await
    .unwrap();
    assert_eq!(
        db.store.reclaim_paths(&ns("app").unwrap()).await.unwrap(),
        Reclaimed::Paths(2)
    );
    assert!(
        db.store
            .path_metadata(&p("app/db").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    // Past the highest any of them reached (app/db's 2), every path.
    assert_eq!(db.put("app/db").await.unwrap(), 3);
    assert_eq!(db.put("app/new").await.unwrap(), 3);
    assert_eq!(db.put("keep/x").await.unwrap(), 2);
    assert_current_versions_agree(&db).await.unwrap();
    db.destroy().await.unwrap();
}

/// A put in flight while its namespace is deleted: it holds its `paths` row
/// and waits for the floor lock at its insert, while the reclaim holds that
/// lock. The reclaim leaves the row alone rather than wait for it (which
/// would deadlock), and the put, once it gets the lock, is refused by the
/// raised floor; numbering stays past the reclaimed paths.
#[tokio::test]
async fn a_put_in_flight_never_deadlocks_its_namespaces_reclaim() {
    let db = TestDb::new().await.unwrap();
    let app = ns("app").unwrap();
    db.put("app/db").await.unwrap();
    db.put("app/other").await.unwrap();
    db.put("app/other").await.unwrap();
    sqlx::query(
        "DELETE FROM secret_versions
         WHERE namespace_id = (SELECT id FROM namespaces WHERE name = 'app')",
    )
    .execute(db.db.pool())
    .await
    .unwrap();
    // As `Namespaces::delete` does first: no write with KEK 1 any more.
    db.store.raise_kek_floor(&app, 2).await.unwrap();
    let pending = db.store.begin_put(&p("app/db").unwrap()).await.unwrap();
    let reclaim = tokio::spawn({
        let store = db.store.clone();
        let app = app.clone();
        async move { store.reclaim_paths(&app).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        pending.insert(b"ct", b"dek", 1).await,
        Err(DatastoreError::BelowKekFloor(1))
    ));
    // app/other went; app/db, held by the put, stayed.
    assert_eq!(reclaim.await.unwrap().unwrap(), Reclaimed::Paths(1));
    // Past every version either path reached (app/other's 2).
    for path in ["app/db", "app/new"] {
        let pending = db.store.begin_put(&p(path).unwrap()).await.unwrap();
        assert_eq!(pending.version(), 3);
        pending
            .insert(b"ct", b"dek", 2)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
    }
    db.destroy().await.unwrap();
}

/// The changes since a mark: each path whose live version moved, once, at
/// its live version now (a delete: none), whichever connection made them;
/// a rolled-back put, a restore of an older version and a label change
/// aren't changes. The next mark starts where this one ended. Over the
/// limit, too many to tell.
#[tokio::test]
async fn changes_since_a_mark_are_each_path_once() {
    let db = TestDb::new().await.unwrap();
    db.put("app/db").await.unwrap();
    let mark = db.store.change_mark().await.unwrap();
    let change = |path: &str, version: Option<u32>| Change {
        path: p(path).unwrap(),
        version,
    };
    let since = |mark: ChangeMark| {
        let store = db.store.clone();
        async move {
            match store.changes_since(&mark, 100).await.unwrap() {
                Changes::Since(next, mut changes) => {
                    changes.sort_by(|a, b| a.path.cmp(&b.path));
                    (next, changes)
                }
                other => panic!("{other:?}"),
            }
        }
    };
    let (mark, nothing) = since(mark).await;
    assert_eq!(nothing, []);
    db.put("app/db").await.unwrap();
    db.put("app/db").await.unwrap();
    db.put("other/x").await.unwrap();
    drop(db.store.begin_put(&p("app/y").unwrap()).await.unwrap());
    let (mark, changes) = since(mark).await;
    assert_eq!(
        changes,
        [change("app/db", Some(3)), change("other/x", Some(1))]
    );

    db.delete("app/db").await.unwrap();
    let (mark, changes) = since(mark).await;
    assert_eq!(changes, [change("app/db", None)]);
    restore(&db, "app/db", Some(3)).await.unwrap();
    let (mark, changes) = since(mark).await;
    assert_eq!(changes, [change("app/db", Some(3))]);
    // Version 2 below the live 3: the live version stays, no change.
    restore(&db, "app/db", Some(2)).await.unwrap();
    db.store
        .change_labels(&p("other/x").unwrap(), &labels(&[("team", "a")]), &[])
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    let (mark, changes) = since(mark).await;
    assert_eq!(changes, []);

    // A transaction that began before a poll and commits after it: in
    // the poll after its commit, not lost between the two.
    let staged = db
        .store
        .begin_put(&p("app/late").unwrap())
        .await
        .unwrap()
        .insert(b"ct", b"dek", 1)
        .await
        .unwrap();
    let (mark, changes) = since(mark).await;
    assert_eq!(changes, []);
    staged.commit().await.unwrap();
    let (mark, changes) = since(mark).await;
    assert_eq!(changes, [change("app/late", Some(1))]);

    for n in 0..3 {
        db.put(&format!("app/many{n}")).await.unwrap();
    }
    assert!(matches!(
        db.store.changes_since(&mark, 2).await.unwrap(),
        Changes::TooMany(_)
    ));
    db.destroy().await.unwrap();
}

/// Root commitments: several per generation, insert-only (an update, a
/// delete or a truncate is refused), the same one stored once; the floor
/// only rises.
#[tokio::test]
async fn root_commitments_are_insert_only_and_the_floor_only_rises() {
    let db = TestDb::new().await.unwrap();
    assert_eq!(
        db.store.root_commitments(1).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
    db.store.insert_root_commitment(1, &[1; 32]).await.unwrap();
    db.store.insert_root_commitment(1, &[2; 32]).await.unwrap();
    db.store.insert_root_commitment(1, &[1; 32]).await.unwrap();
    db.store.insert_root_commitment(2, &[3; 32]).await.unwrap();
    assert_eq!(
        db.store.root_commitments(1).await.unwrap(),
        [vec![1; 32], vec![2; 32]]
    );
    for statement in [
        "UPDATE root_commitments SET mac = '\\x00'",
        "DELETE FROM root_commitments",
        "TRUNCATE root_commitments",
    ] {
        let refused = sqlx::query(statement)
            .execute(db.db.pool())
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("insert-only"),
            "{statement}: {refused}"
        );
    }
    assert_eq!(db.store.root_commitments(2).await.unwrap(), [vec![3; 32]]);

    assert_eq!(db.store.root_generation_floor().await.unwrap(), 0);
    db.store.raise_root_generation_floor(2).await.unwrap();
    db.store.raise_root_generation_floor(1).await.unwrap();
    assert_eq!(db.store.root_generation_floor().await.unwrap(), 2);
    db.destroy().await.unwrap();
}

/// One stored version per (namespace, KEK version) any row uses, deleted
/// rows included.
#[tokio::test]
async fn a_version_per_kek_covers_every_kek_in_use() {
    let db = TestDb::new().await.unwrap();
    assert!(db.store.version_per_kek().await.unwrap().is_empty());
    {
        let mut conn = db.db.pool().acquire().await.unwrap();
        insert_version(&mut conn, "app/a", 1, 1).await.unwrap();
        insert_version(&mut conn, "app/a", 2, 2).await.unwrap();
        insert_version(&mut conn, "app/b", 1, 2).await.unwrap();
        insert_version(&mut conn, "other/x", 1, 1).await.unwrap();
    }
    db.delete("other/x").await.unwrap();
    let mut pairs: Vec<(String, u32)> = db
        .store
        .version_per_kek()
        .await
        .unwrap()
        .into_iter()
        .map(|v| (v.path.namespace().as_str().to_owned(), v.kek_version))
        .collect();
    pairs.sort();
    assert_eq!(
        pairs,
        [
            ("app".to_owned(), 1),
            ("app".to_owned(), 2),
            ("other".to_owned(), 1)
        ]
    );
    db.destroy().await.unwrap();
}

/// Seconds from the database's now to `task`'s next due time.
async fn due_in(db: &TestDb, task: &str) -> TestResult<f64> {
    let (secs,): (f64,) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM next_due - now())::float8 FROM scheduled_tasks WHERE task = $1",
    )
    .bind(task)
    .fetch_one(db.db.pool())
    .await?;
    Ok(secs)
}

/// Makes `task` due, as if its interval had passed `ago` ago.
async fn make_due(db: &TestDb, task: &str, ago: &str) -> TestResult<()> {
    sqlx::query("UPDATE scheduled_tasks SET next_due = now() - $2::interval WHERE task = $1")
        .bind(task)
        .bind(ago)
        .execute(db.db.pool())
        .await?;
    Ok(())
}

const DAY: Duration = Duration::from_secs(86_400);
const LEASE: Duration = Duration::from_secs(300);

/// A new deployment's tasks are due at once (seeded by the migration). Of
/// many servers claiming together, one gets the run, and the task is then
/// due an interval on (plus at most the spread), for every server.
#[tokio::test]
async fn a_due_task_is_claimed_by_one_server_of_many() {
    let db = TestDb::new().await.unwrap();
    let mut servers = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let store = db.store.clone();
        servers.spawn(async move {
            store
                .claim_run(Task::Purge, DAY, Duration::from_secs(600), LEASE)
                .await
        });
    }
    let mut won: Vec<Claim> = Vec::new();
    while let Some(claim) = servers.join_next().await {
        won.extend(claim.unwrap().unwrap());
    }
    assert_eq!(won.len(), 1);
    assert_eq!(won[0].task(), Task::Purge);
    assert_eq!(won[0].failures(), 0);
    let due = due_in(&db, "purge").await.unwrap();
    assert!((86_399.0..=87_001.0).contains(&due), "{due}");

    // The other task is its own: due, and claimed independently.
    let rewrap = db
        .store
        .claim_run(Task::Rewrap, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap();
    assert!(rewrap.is_some());

    // Done, it isn't due again before its interval.
    let claim = won.into_iter().next().unwrap();
    assert!(db.store.finish_run(&claim, RunEnd::Ok).await.unwrap());
    assert!(
        db.store
            .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
            .await
            .unwrap()
            .is_none()
    );
    db.destroy().await.unwrap();
}

/// Overdue by many intervals (every server down for a week), a task is
/// claimed once and is then due an interval on: caught up once, never once
/// per missed interval.
#[tokio::test]
async fn a_missed_week_is_caught_up_once() {
    let db = TestDb::new().await.unwrap();
    make_due(&db, "rewrap", "7 days").await.unwrap();
    let hour = Duration::from_secs(3600);
    let claim = db
        .store
        .claim_run(Task::Rewrap, hour, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert!(db.store.finish_run(&claim, RunEnd::Ok).await.unwrap());
    assert!(
        db.store
            .claim_run(Task::Rewrap, hour, Duration::ZERO, LEASE)
            .await
            .unwrap()
            .is_none()
    );
    let due = due_in(&db, "rewrap").await.unwrap();
    assert!((3_599.0..=3_601.0).contains(&due), "{due}");
    db.destroy().await.unwrap();
}

/// A run's lease keeps others out while it lasts, even once the task is
/// due again; once it runs out (the server died), another server claims the
/// task, and the first run's lease and finish are no longer its own.
#[tokio::test]
async fn a_lease_keeps_others_out_until_it_runs_out() {
    let db = TestDb::new().await.unwrap();
    let first = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    make_due(&db, "purge", "1 second").await.unwrap();
    assert!(
        db.store
            .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.store.extend_lease(&first, LEASE).await.unwrap(),
        Lease::Held
    );

    sqlx::query(
        "UPDATE scheduled_tasks SET lease_until = now() - interval '1 second' WHERE task = 'purge'",
    )
    .execute(db.db.pool())
    .await
    .unwrap();
    let (states, _) = db.store.scheduled_tasks().await.unwrap();
    assert!(!states[0].running);
    let second = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        db.store.extend_lease(&first, LEASE).await.unwrap(),
        Lease::Lost
    );
    assert!(!db.store.finish_run(&first, RunEnd::Ok).await.unwrap());
    let (states, _) = db.store.scheduled_tasks().await.unwrap();
    assert!(states[0].running);
    assert_eq!(states[0].last_result, None);
    assert!(db.store.finish_run(&second, RunEnd::Ok).await.unwrap());
    db.destroy().await.unwrap();
}

/// A run that fails, or is cut short, is due again after its retry, not a
/// whole interval on, and counts towards the next delay; a success resets
/// the count and records its time.
#[tokio::test]
async fn a_failed_run_is_retried_soon() {
    let db = TestDb::new().await.unwrap();
    let minute = Duration::from_secs(60);
    let claim = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert!(
        db.store
            .finish_run(&claim, RunEnd::Failed { retry: minute })
            .await
            .unwrap()
    );
    let due = due_in(&db, "purge").await.unwrap();
    assert!((59.0..=61.0).contains(&due), "{due}");
    let (states, _) = db.store.scheduled_tasks().await.unwrap();
    assert_eq!(states[0].last_result.as_deref(), Some("failed"));
    assert_eq!(states[0].last_success, None);

    make_due(&db, "purge", "1 second").await.unwrap();
    let claim = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.failures(), 1);
    assert!(
        db.store
            .finish_run(&claim, RunEnd::Interrupted { retry: minute })
            .await
            .unwrap()
    );
    make_due(&db, "purge", "1 second").await.unwrap();
    let claim = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.failures(), 2);
    assert!(db.store.finish_run(&claim, RunEnd::Ok).await.unwrap());
    let (states, _) = db.store.scheduled_tasks().await.unwrap();
    assert_eq!(states[0].last_result.as_deref(), Some("ok"));
    assert!(states[0].last_success.is_some());

    // A retry never pushes a task further out than its interval set it.
    make_due(&db, "purge", "1 second").await.unwrap();
    let claim = db
        .store
        .claim_run(Task::Purge, minute, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.failures(), 0);
    assert!(
        db.store
            .finish_run(&claim, RunEnd::Failed { retry: DAY })
            .await
            .unwrap()
    );
    let due = due_in(&db, "purge").await.unwrap();
    assert!(due <= 61.0, "{due}");
    db.destroy().await.unwrap();
}

/// A paused task isn't claimed, however overdue; a run under way learns of
/// the pause when it extends its lease. Resuming makes it claimable again.
#[tokio::test]
async fn a_paused_task_is_never_claimed() {
    let db = TestDb::new().await.unwrap();
    let run = db
        .store
        .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
        .await
        .unwrap()
        .unwrap();
    assert!(!db.store.set_task_paused(Task::Purge, true).await.unwrap());
    assert!(db.store.set_task_paused(Task::Purge, true).await.unwrap());
    assert_eq!(
        db.store.extend_lease(&run, LEASE).await.unwrap(),
        Lease::Paused
    );
    assert!(
        db.store
            .finish_run(
                &run,
                RunEnd::Interrupted {
                    retry: Duration::from_secs(60)
                }
            )
            .await
            .unwrap()
    );

    make_due(&db, "purge", "7 days").await.unwrap();
    assert!(
        db.store
            .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
            .await
            .unwrap()
            .is_none()
    );
    let (states, _) = db.store.scheduled_tasks().await.unwrap();
    assert_eq!(
        states
            .iter()
            .map(|s| (s.task, s.paused))
            .collect::<Vec<_>>(),
        [(Task::Purge, true), (Task::Rewrap, false)]
    );

    assert!(db.store.set_task_paused(Task::Purge, false).await.unwrap());
    assert!(
        db.store
            .claim_run(Task::Purge, DAY, Duration::ZERO, LEASE)
            .await
            .unwrap()
            .is_some()
    );
    db.destroy().await.unwrap();
}

/// A pause is the incident's stop for purge: once it returns, no batch
/// deletes, a manual one or a stalled server's included. Each batch holds
/// the row `FOR SHARE`, so the pause waits for the one in flight.
#[tokio::test]
async fn a_pause_waits_for_the_purge_batch_in_flight_and_stops_the_next() {
    let db = TestDb::new().await.unwrap();
    db.put("app/gone").await.unwrap();
    db.delete("app/gone").await.unwrap();

    // A batch in flight: its transaction holds the row as `purge_deleted`'s.
    let mut batch = db.db.pool().begin().await.unwrap();
    sqlx::query("SELECT paused FROM scheduled_tasks WHERE task = 'purge' FOR SHARE")
        .execute(&mut *batch)
        .await
        .unwrap();
    let store = db.store.clone();
    let pausing = tokio::spawn(async move { store.set_task_paused(Task::Purge, true).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !pausing.is_finished(),
        "the pause returned with a batch in flight"
    );
    batch.commit().await.unwrap();
    assert!(!pausing.await.unwrap().unwrap());

    assert!(matches!(
        db.store.purge_deleted(Duration::ZERO, 10).await,
        Err(DatastoreError::TaskPaused(Task::Purge))
    ));
    assert_eq!(rows(&db, "app/gone").await.unwrap(), 1);
    db.store.set_task_paused(Task::Purge, false).await.unwrap();
    assert_eq!(db.store.purge_deleted(Duration::ZERO, 10).await.unwrap(), 1);
    db.destroy().await.unwrap();
}

/// Two deletes of a path's last live versions at once take turns on its
/// lock, so the second sees the first's: nothing is left current, never a
/// deleted version (each alone, unserialized, would make the other's the
/// newest live one).
#[tokio::test]
async fn concurrent_version_deletes_leave_nothing_current() {
    let db = TestDb::new().await.unwrap();
    for round in 0..20 {
        let path = format!("app/race{round}");
        db.put(&path).await.unwrap();
        db.put(&path).await.unwrap();
        let path = SecretPath::parse(&path).unwrap();
        let delete = |version| {
            let (store, path) = (db.store.clone(), path.clone());
            tokio::spawn(async move {
                let pending = store.begin_delete_version(&path, version).await?;
                let count = pending.count();
                pending.commit().await?;
                Ok::<_, DatastoreError>(count)
            })
        };
        let (one, two) = tokio::join!(delete(1), delete(2));
        assert_eq!((one.unwrap().unwrap(), two.unwrap().unwrap()), (1, 1));
        assert_eq!(current(&db, &path).await.unwrap(), None, "{path}");
    }
    db.destroy().await.unwrap();
}

/// Puts `path` if it's within `max` live paths of its namespace (a slot
/// claimed only for a put that makes the path live, as `Secrets` does):
/// whether it was stored.
async fn put_within(store: &Datastore, path: &str, max: u32) -> TestResult<bool> {
    let mut pending = store.begin_put(&p(path)?).await?;
    if pending.latest().is_none() && !pending.claim_slot(max).await? {
        return Ok(false);
    }
    pending.insert(b"ct", b"dek", 1).await?.commit().await?;
    Ok(true)
}

/// Restores like [`restore`], claiming a slot when it makes the path live:
/// whether it was restored.
async fn restore_within(
    store: &Datastore,
    path: &str,
    version: Option<u32>,
    max: u32,
) -> TestResult<bool> {
    let mut pending = store.begin_restore(&p(path)?, version).await?;
    if pending.restored().is_none() {
        return Ok(false);
    }
    if pending.makes_live() && !pending.claim_slot(max).await? {
        return Ok(false);
    }
    pending.commit().await?;
    Ok(true)
}

async fn live_paths(db: &TestDb, below: &str) -> TestResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM paths WHERE current_version IS NOT NULL AND path LIKE $1",
    )
    .bind(format!("{below}/%"))
    .fetch_one(db.db.pool())
    .await?)
}

/// Concurrent first puts to twice as many new paths as the limit: exactly
/// the limit stored, the rest refused, never more (the count runs under the
/// namespace's quota lock, after each put's own `paths` row).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_puts_never_pass_the_namespaces_limit() {
    let db = TestDb::new().await.unwrap();
    db.put("app/seed").await.unwrap();
    let puts: Vec<_> = (0..10)
        .map(|i| {
            let store = db.store.clone();
            tokio::spawn(async move {
                put_within(&store, &format!("app/new-{i}"), 5)
                    .await
                    .map_err(|e| e.to_string())
            })
        })
        .collect();
    let mut stored = 0;
    for put in puts {
        if put.await.unwrap().unwrap() {
            stored += 1;
        }
    }
    assert_eq!(stored, 4, "the seed holds one of the five");
    assert_eq!(live_paths(&db, "app").await.unwrap(), 5);
    // A path already live needs no slot: the next version goes in.
    assert!(put_within(&db.store, "app/seed", 5).await.unwrap());
    // Another namespace has its own count.
    assert!(put_within(&db.store, "other/a", 5).await.unwrap());
    db.destroy().await.unwrap();
}

/// A path named as the namespace itself counts in it; another namespace
/// whose name starts the same (`app-x`, `app.y`, sorting between `app` and
/// `app/`) doesn't.
#[tokio::test]
async fn the_count_is_the_namespaces_own_paths_alone() {
    let db = TestDb::new().await.unwrap();
    for path in ["app-x/a", "app.y/b", "app-x/c"] {
        db.put(path).await.unwrap();
    }
    assert!(put_within(&db.store, "app", 2).await.unwrap());
    assert!(put_within(&db.store, "app/a", 2).await.unwrap());
    assert!(!put_within(&db.store, "app/b", 2).await.unwrap());
    db.destroy().await.unwrap();
}

/// A restore that makes its path live takes a slot, by either way of
/// restoring (the newest deleted version, or one named); one into a path
/// still live doesn't; a delete frees one.
#[tokio::test]
async fn a_restore_making_a_path_live_takes_a_slot_either_way() {
    let db = TestDb::new().await.unwrap();
    db.put("app/a").await.unwrap();
    db.delete("app/a").await.unwrap();
    db.put("app/b").await.unwrap();

    let pending = db
        .store
        .begin_restore(&p("app/a").unwrap(), None)
        .await
        .unwrap();
    assert!(pending.makes_live());
    drop(pending);
    let pending = db
        .store
        .begin_restore(&p("app/a").unwrap(), Some(1))
        .await
        .unwrap();
    assert!(
        pending.makes_live(),
        "a named version into a path with none live"
    );
    drop(pending);
    assert!(!restore_within(&db.store, "app/a", None, 1).await.unwrap());
    assert!(
        !restore_within(&db.store, "app/a", Some(1), 1)
            .await
            .unwrap()
    );

    // A named older version beside a live one: no slot.
    db.put("app/b").await.unwrap();
    let pending = db
        .store
        .begin_delete_version(&p("app/b").unwrap(), 1)
        .await
        .unwrap();
    pending.commit().await.unwrap();
    let pending = db
        .store
        .begin_restore(&p("app/b").unwrap(), Some(1))
        .await
        .unwrap();
    assert!(!pending.makes_live());
    drop(pending);
    assert!(
        restore_within(&db.store, "app/b", Some(1), 1)
            .await
            .unwrap()
    );

    // Nothing to restore: no slot asked for.
    let pending = db
        .store
        .begin_restore(&p("app/none").unwrap(), Some(1))
        .await
        .unwrap();
    assert!(!pending.makes_live());
    drop(pending);

    db.delete("app/b").await.unwrap();
    assert!(
        restore_within(&db.store, "app/a", Some(1), 1)
            .await
            .unwrap()
    );
    db.destroy().await.unwrap();
}

/// A restore and a put making paths live race for the namespace's last
/// slot: exactly one wins, whichever claims first, the other's count
/// taken after its commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_and_a_put_race_for_the_last_slot() {
    let db = TestDb::new().await.unwrap();
    db.put("app/a").await.unwrap();
    db.delete("app/a").await.unwrap();

    let mut restoring = db
        .store
        .begin_restore(&p("app/a").unwrap(), None)
        .await
        .unwrap();
    assert!(restoring.claim_slot(1).await.unwrap());
    let put = tokio::spawn({
        let store = db.store.clone();
        async move {
            put_within(&store, "app/b", 1)
                .await
                .map_err(|e| e.to_string())
        }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    restoring.commit().await.unwrap();
    assert!(
        !put.await.unwrap().unwrap(),
        "the restore took the last slot"
    );

    // And at once: one of the two.
    db.delete("app/a").await.unwrap();
    let restore = tokio::spawn({
        let store = db.store.clone();
        async move {
            restore_within(&store, "app/a", None, 1)
                .await
                .map_err(|e| e.to_string())
        }
    });
    let put = tokio::spawn({
        let store = db.store.clone();
        async move {
            put_within(&store, "app/c", 1)
                .await
                .map_err(|e| e.to_string())
        }
    });
    let won = [restore.await.unwrap().unwrap(), put.await.unwrap().unwrap()];
    assert_eq!(won.iter().filter(|won| **won).count(), 1, "{won:?}");
    assert_eq!(live_paths(&db, "app").await.unwrap(), 1);
    db.destroy().await.unwrap();
}

/// A put holding the quota lock and the floor lock (shared, from its
/// insert), a floor raise waiting for it, and another new path waiting for
/// the quota lock: all three finish, none deadlocks (the quota lock is
/// taken before the floor's, and a raise never takes it).
#[tokio::test(flavor = "multi_thread")]
async fn claims_and_a_kek_floor_raise_never_deadlock() {
    let db = TestDb::new().await.unwrap();
    db.put("app/seed").await.unwrap();
    let mut first = db.store.begin_put(&p("app/a").unwrap()).await.unwrap();
    assert!(first.claim_slot(10).await.unwrap());
    let first = first.insert(b"a", b"dek", 2).await.unwrap();

    let raise = tokio::spawn({
        let store = db.store.clone();
        async move {
            store
                .raise_kek_floor(&ns("app")?, 2)
                .await
                .map_err(TestError::from)
        }
    });
    db.db.wait_for_lock_waiters(1).await.unwrap();
    let second = tokio::spawn({
        let store = db.store.clone();
        async move {
            let mut pending = store.begin_put(&p("app/b")?).await?;
            assert!(pending.claim_slot(10).await?);
            pending.insert(b"b", b"dek", 2).await?.commit().await?;
            Ok::<_, TestError>(())
        }
    });
    db.db.wait_for_lock_waiters(2).await.unwrap();
    first.commit().await.unwrap();
    let finished = tokio::time::timeout(Duration::from_secs(20), async {
        raise.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
    })
    .await;
    assert!(finished.is_ok(), "deadlocked");
    assert_eq!(live_paths(&db, "app").await.unwrap(), 3);
    db.destroy().await.unwrap();
}

/// A claim waiting too long for the quota lock is `QuotaBusy`, naming the
/// namespace: not `Busy`, which is a writer on the same path.
#[tokio::test]
async fn a_claim_waiting_too_long_for_the_quota_lock_is_quota_busy() {
    let db = TestDb::new().await.unwrap();
    let mut holder = db.store.begin_put(&p("app/a").unwrap()).await.unwrap();
    assert!(holder.claim_slot(10).await.unwrap());

    let impatient = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(100));
    let mut waiting = impatient.begin_put(&p("app/b").unwrap()).await.unwrap();
    assert!(matches!(
        waiting.claim_slot(10).await,
        Err(DatastoreError::QuotaBusy(namespace)) if namespace.as_str() == "app"
    ));
    drop((holder, waiting));
    db.destroy().await.unwrap();
}

/// A claimed lease is left alone until its next attempt; given back, it's
/// due at once, and its next claim is its first attempt again.
#[tokio::test]
async fn a_claimed_lease_given_back_is_due_again_as_if_never_tried() {
    let db = TestDb::new().await.unwrap();
    let path = SecretPath::parse("orders/db/app").unwrap();
    let hour = Duration::from_secs(3600);
    db.store
        .create_credential_lease(NewLease {
            path: &path,
            connection: "orders",
            address: &TargetAddress {
                host: "orders-db.internal".to_owned(),
                port: 5432,
                database: "orders".to_owned(),
            },
            identity: None,
            ttl: hour,
            max_ttl: hour,
            max_leases: 1,
        })
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE leases SET expires_at = now(), next_attempt = now()")
        .execute(db.db.pool())
        .await
        .unwrap();
    let names = ["orders".to_owned()];
    let claim = || db.store.claim_due_leases(&names, hour, hour, 10);
    let claimed = claim().await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 1);
    assert!(claim().await.unwrap().is_empty());
    db.store.release_leases(&claimed).await.unwrap();
    let again = claim().await.unwrap();
    assert_eq!((again.len(), again[0].attempts), (1, 1));
    db.destroy().await.unwrap();
}

/// A renewal that waited for a revocation's row lock began before the end
/// the revocation set, and still finds the lease ended.
#[tokio::test]
async fn a_renewal_never_revives_a_lease_revoked_while_it_waited() {
    let db = TestDb::new().await.unwrap();
    let path = SecretPath::parse("orders/db/app").unwrap();
    let hour = Duration::from_secs(3600);
    let lease = db
        .store
        .create_credential_lease(NewLease {
            path: &path,
            connection: "orders",
            address: &TargetAddress {
                host: "orders-db.internal".to_owned(),
                port: 5432,
                database: "orders".to_owned(),
            },
            identity: None,
            ttl: hour,
            max_ttl: 2 * hour,
            max_leases: 1,
        })
        .await
        .unwrap()
        .unwrap();
    let mut revoking = db.db.pool().begin().await.unwrap();
    sqlx::query("SELECT 1 FROM leases FOR UPDATE")
        .execute(&mut *revoking)
        .await
        .unwrap();
    let store = db.store.clone();
    let renewal = {
        let path = path.clone();
        tokio::spawn(async move { store.renew_credential_lease(&path, lease.id, hour).await })
    };
    db.db.wait_for_lock_waiters(1).await.unwrap();
    // Nobody waits for it longer than the lock timeout.
    let hasty = db
        .store
        .clone()
        .with_lock_timeout(Duration::from_millis(50));
    let (renewed, ended, deleted) = tokio::join!(
        hasty.renew_credential_lease(&path, lease.id, hour),
        hasty.end_credential_lease(&path, lease.id, hour),
        hasty.delete_credential_lease(&path, lease.id),
    );
    assert!(matches!(renewed, Err(DatastoreError::Busy(_))));
    assert!(matches!(ended, Err(DatastoreError::Busy(_))));
    assert!(matches!(deleted, Err(DatastoreError::Busy(_))));
    sqlx::query("UPDATE leases SET expires_at = clock_timestamp()")
        .execute(&mut *revoking)
        .await
        .unwrap();
    revoking.commit().await.unwrap();
    assert!(renewal.await.unwrap().unwrap().is_none());
    db.destroy().await.unwrap();
}
