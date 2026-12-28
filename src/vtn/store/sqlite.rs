//! The SQLite backend.
//!
//! A site controller, a single-tenant pilot or a home gateway wants one binary and one file, not a
//! database cluster — the deployment a VTN that requires a database server cannot reach at all.
//!
//! What is here is what SQLite does its own way; the queries are [`relational`]'s, shared with
//! PostgreSQL, and so is the schema.
//!
//! ## One writer
//!
//! SQLite has one write lock, and a transaction that reads first and writes later cannot always get
//! it: if somebody wrote in between, its snapshot is stale and it fails with "database is locked"
//! however long it is prepared to wait. So every write goes through one connection and begins with
//! `BEGIN IMMEDIATE`, taking the lock before it reads. Writers queue for the connection, first come
//! first served, instead of polling for the lock. Reads have their own connections and, in WAL mode,
//! wait for nobody.

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row as _, SqliteConnection, SqlitePool};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use super::sql::{self, NewEntry};
use super::{SCHEMA_VERSION, Sealer, SharedStorage, StorageError, check_schema_version};
use crate::model::{ObjectId, ObjectType};

#[path = "relational.rs"]
mod relational;
use relational::db;

type Db = sqlx::Sqlite;
type Conn = SqliteConnection;
type Tx = sqlx::Transaction<'static, Db>;
type Store = SqliteStorage;

/// `BEGIN IMMEDIATE` has already locked everything.
const LOCK_ROW: &str = "";
const SKIP_LOCKED: &str = "";
/// The database's clock, in milliseconds.
const LEASE_CLOCK: &str = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";

/// Identifiers, one counter per kind. A table because SQLite has no sequences; it costs nothing
/// here, where writes are serialised anyway.
const SEQUENCES: &str = "
CREATE TABLE IF NOT EXISTS id_sequence (
    name  TEXT PRIMARY KEY,
    next  INTEGER NOT NULL
) STRICT;
";

/// A durable store backed by SQLite.
#[derive(Debug, Clone)]
pub struct SqliteStorage {
    /// Readers.
    pool: SqlitePool,
    /// The one connection that writes.
    writer: SqlitePool,
    /// Seals the credentials this VTN holds on a subscriber's behalf. [`Sealer::Plain`] by
    /// default — durable storage without a key stores them as given, and `openadr vtn` warns.
    sealer: Sealer,
}

impl SqliteStorage {
    /// Open (creating if absent) a database at a path, or `:memory:`.
    pub async fn open(url: &str) -> Result<Self, StorageError> {
        let url = if url.starts_with("sqlite:") {
            url.to_string()
        } else {
            format!("sqlite://{url}?mode=rwc")
        };
        let options = url
            .parse::<SqliteConnectOptions>()
            .map_err(db)?
            .journal_mode(SqliteJournalMode::Wal)
            // For a second process on the same file, a backup for instance: wait for it.
            .busy_timeout(Duration::from_secs(5))
            // The documented safe pairing with WAL: durable across process crashes, and fsync at
            // checkpoints rather than on every commit.
            .synchronous(SqliteSynchronous::Normal);

        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            // An in-memory database lives as long as a connection to it does.
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options.clone())
            .await
            .map_err(db)?;
        apply_schema(&writer).await?;
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .map_err(db)?;
        Ok(Self {
            pool,
            writer,
            sealer: Sealer::plain(),
        })
    }

    /// Seal subscriber credentials at rest with 32-byte keys.
    ///
    /// The first seals; every one of them opens. To change keys, put the new one in front of the
    /// old one and run [`SqliteStorage::reseal_credentials`]. Without a key a subscription's
    /// `bearerToken` is stored as given. See [`Sealer`].
    pub fn with_encryption_keys(mut self, keys: &[impl AsRef<[u8]>]) -> Result<Self, StorageError> {
        self.sealer = Sealer::with_keys(keys)?;
        Ok(self)
    }

    /// Open and wrap in an `Arc`, ready for [`crate::vtn::VtnBuilder::storage`].
    pub async fn shared(url: &str) -> Result<SharedStorage, StorageError> {
        Ok(Arc::new(Self::open(url).await?))
    }

    /// Where a statement that is a whole write by itself runs.
    fn writer(&self) -> &SqlitePool {
        &self.writer
    }

    async fn begin(&self) -> Result<Tx, StorageError> {
        self.writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)
    }

    /// SQLite cannot say that a write happened, so this is a poll.
    async fn wait_for_entries(&self, timeout: Duration) {
        tokio::time::sleep(timeout).await;
    }
}

async fn apply_schema(writer: &SqlitePool) -> Result<(), StorageError> {
    let mut tx = writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)?;
    // Read before writing anything: a database another release wrote must be refused, not
    // half-altered first.
    let stamped = sqlx::query("SELECT 1 FROM sqlite_master WHERE name = 'schema_version'")
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    if stamped.is_some() {
        let found = sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        check_schema_version(found)?;
    }
    let schema = sql::schema(
        "TEXT",
        "INTEGER",
        "INTEGER PRIMARY KEY AUTOINCREMENT",
        " STRICT",
    );
    // `raw_sql` runs the whole script; splitting on `;` would cut comments and literals.
    sqlx::raw_sql(sqlx::AssertSqlSafe(schema + SEQUENCES))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    sqlx::query(
        "INSERT INTO schema_version (only_row, version) VALUES (1, $1) ON CONFLICT DO NOTHING",
    )
    .bind(SCHEMA_VERSION)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)
}

/// Begin a write proper. The audience is already still — see [`LOCK_ROW`] — so this only mints.
async fn enter(
    tx: &mut Conn,
    _audience: Option<bool>,
    mint: Option<ObjectType>,
) -> Result<Option<i64>, StorageError> {
    let Some(kind) = mint else {
        return Ok(None);
    };
    let row = sqlx::query(
        "INSERT INTO id_sequence (name, next) VALUES ($1, 1) \
         ON CONFLICT (name) DO UPDATE SET next = next + 1 RETURNING next",
    )
    .bind(kind.collection())
    .fetch_one(tx)
    .await
    .map_err(db)?;
    Ok(Some(row.get(0)))
}

/// `column` is, or with `negate` is not, one of `values`. One parameter, however many values.
fn push_member(q: &mut sqlx::QueryBuilder<Db>, column: &str, values: Vec<String>, negate: bool) {
    let not = if negate { "NOT " } else { "" };
    q.push(format!("{column} {not}IN (SELECT value FROM json_each("))
        .push_bind(serde_json::Value::from(values).to_string())
        .push("))");
}

/// Rows per `INSERT`. SQLite's parameter limit was 999 in older builds; the widest row has 13.
const CHUNK: usize = 64;

async fn insert_targets(
    tx: &mut Conn,
    object_id: &ObjectId,
    object_type: ObjectType,
    rows: BTreeSet<(i64, String)>,
) -> Result<(), StorageError> {
    let rows: Vec<_> = rows.into_iter().collect();
    for chunk in rows.chunks(CHUNK) {
        sqlx::QueryBuilder::<Db>::new(
            "INSERT INTO object_target (object_id, object_type, list, target) ",
        )
        .push_values(chunk, |mut row, (list, target)| {
            row.push_bind(object_id.to_string())
                .push_bind(object_type.as_str())
                .push_bind(*list)
                .push_bind(target.clone());
        })
        .build()
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// Queue entries, in order: `AUTOINCREMENT` numbers a multi-row insert in value order.
async fn insert_entries(
    tx: &mut Conn,
    entries: Vec<NewEntry>,
    now: String,
) -> Result<(), StorageError> {
    for chunk in entries.chunks(CHUNK) {
        sqlx::QueryBuilder::<Db>::new(
            "INSERT INTO outbox (enqueued_at, next_attempt_at, subscription_id, party, channel, \
             destination, bearer_token, lane, object_type, object_id, notification) ",
        )
        .push_values(chunk, |mut row, entry| {
            row.push_bind(now.clone())
                .push_bind(now.clone())
                .push_bind(entry.subscription_id.clone())
                .push("COALESCE(")
                .push_bind_unseparated(entry.party.clone())
                .push_unseparated(", (SELECT client_id FROM subscription WHERE id = ")
                .push_bind_unseparated(entry.subscription_id.clone())
                .push_unseparated("), ")
                .push_bind_unseparated(entry.subscription_id.clone())
                .push_unseparated(", ")
                .push_bind_unseparated(entry.destination.clone())
                .push_unseparated(")")
                .push_bind(entry.channel.clone())
                .push_bind(entry.destination.clone())
                .push_bind(entry.bearer_token.clone())
                .push_bind(entry.lane)
                .push_bind(entry.object_type)
                .push_bind(entry.object_id.clone())
                .push_bind(entry.notification.clone());
        })
        .build()
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// Nobody is listening: see [`SqliteStorage::wait_for_entries`].
async fn announce(_tx: &mut Conn) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::relational::checks;
    use super::*;

    /// A new file in a directory of its own, so the schema is exercised as it is in production.
    async fn fresh() -> SqliteStorage {
        SqliteStorage::open(&path()).await.unwrap()
    }

    fn path() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "openadr-test-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("openadr.sqlite").to_str().unwrap().to_string()
    }

    super::super::suite::run_suite!(async { Arc::new(fresh().await) as SharedStorage });

    #[tokio::test]
    async fn a_subscribers_bearer_token_is_not_stored_in_the_clear() {
        checks::a_token_is_not_stored_in_the_clear(fresh().await).await;
    }

    #[tokio::test]
    async fn a_storage_key_can_be_retired() {
        checks::a_key_can_be_retired(fresh().await).await;
    }

    #[tokio::test]
    async fn an_unreadable_row_harms_only_itself() {
        checks::an_unreadable_row_harms_only_itself(fresh().await).await;
    }

    #[tokio::test]
    async fn deleting_a_programme_leaves_no_orphaned_target_rows() {
        checks::a_cascade_leaves_no_target_rows(fresh().await).await;
    }

    /// Refused in both directions that matter, because a version check that cannot refuse is not
    /// one (D-072), and before a single table is touched.
    #[tokio::test]
    async fn a_database_from_another_schema_version_is_refused_by_name() {
        // No stamp at all is adopted: pre-release, nothing older exists.
        assert!(check_schema_version(None).is_ok());

        let path = path();
        let store = SqliteStorage::open(&path).await.unwrap();
        let stamped: i64 = sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(stamped, SCHEMA_VERSION);
        drop(store);

        let store = SqliteStorage::open(&path).await.expect("reopening is fine");
        sqlx::raw_sql("UPDATE schema_version SET version = 99; DROP TABLE outbox")
            .execute(&store.writer)
            .await
            .unwrap();
        let err = SqliteStorage::open(&path).await.unwrap_err().to_string();
        assert!(err.contains("schema version 99"), "{err}");
        assert!(err.contains("no migrations"), "{err}");
        let recreated = sqlx::query("SELECT 1 FROM sqlite_master WHERE name = 'outbox'")
            .fetch_optional(&store.pool)
            .await
            .unwrap();
        assert!(recreated.is_none(), "a refused database was altered");
    }

    #[tokio::test]
    async fn an_in_memory_database_is_one_database() {
        use crate::vtn::store::Storage as _;
        let store = SqliteStorage::open(":memory:").await.unwrap();
        store
            .enqueue(vec![checks::delivery(0)], super::super::suite::now())
            .await
            .unwrap();
        let stats = store
            .outbox_stats(super::super::suite::now())
            .await
            .unwrap();
        assert_eq!(stats.pending, 1, "a reader sees what the writer wrote");
    }
}
