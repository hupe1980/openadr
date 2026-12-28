//! The PostgreSQL backend.
//!
//! The multi-tenant, utility-scale VTN: tens of thousands of VENs, several server instances, and a
//! database that is somebody else's job to run.
//!
//! What is here is what PostgreSQL does its own way; the queries are [`relational`]'s, shared with
//! SQLite, and so is the schema. Three of its primitives change the design and not just the syntax:
//!
//! * **`SELECT … FOR UPDATE SKIP LOCKED`** lets several dispatchers claim at once without waiting
//!   for each other.
//! * **`LISTEN`/`NOTIFY`** wakes a dispatcher when a write commits, so notification latency is the
//!   commit rather than the poll interval. That matters when the payload is a curtailment
//!   instruction. See [`Storage::await_outbox`](super::Storage::await_outbox).
//! * **Advisory locks** hold the audience still. A write is announced to the subscriptions and
//!   grants it read, so one that changes those must not commit in between — or a client whose
//!   subscription was confirmed would miss a write that came after. Announcing writes share the
//!   lock and run side by side; writes to subscriptions, VENs and resources take it alone.

use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{PgConnection, PgPool, Row as _};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use super::sql::{self, NewEntry};
use super::{SCHEMA_VERSION, Sealer, SharedStorage, StorageError, check_schema_version};
use crate::model::{ObjectId, ObjectType};

#[path = "relational.rs"]
// The same file as SQLite's, on purpose: one text, two databases.
#[allow(clippy::duplicate_mod)]
mod relational;
use relational::db;

type Db = sqlx::Postgres;
type Conn = PgConnection;
type Tx = sqlx::Transaction<'static, Db>;
type Store = PostgresStorage;

const LOCK_ROW: &str = " FOR UPDATE";
const SKIP_LOCKED: &str = " FOR UPDATE SKIP LOCKED";
/// The database's clock, in milliseconds. Not `now()`, which is when the transaction began.
const LEASE_CLOCK: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::bigint";

/// The channel a write announces itself on, and a dispatcher listens to.
const OUTBOX_CHANNEL: &str = "openadr_outbox";

/// Advisory locks. Arbitrary numbers, only ever compared with themselves.
const SCHEMA_LOCK: i64 = 0x0AD3_5CE3_0000_0001;
const AUDIENCE_LOCK: i64 = 0x0AD3_5CE3_0000_0002;

/// Identifiers, one sequence per kind.
///
/// Sequences and not rows: a counter row is locked until its transaction commits, so every write
/// of a kind would queue behind the one before it, through its fsync.
const SEQUENCES: &str = "
CREATE SEQUENCE IF NOT EXISTS id_programs OWNED BY program.id;
CREATE SEQUENCE IF NOT EXISTS id_events OWNED BY event.id;
CREATE SEQUENCE IF NOT EXISTS id_reports OWNED BY report.id;
CREATE SEQUENCE IF NOT EXISTS id_subscriptions OWNED BY subscription.id;
CREATE SEQUENCE IF NOT EXISTS id_vens OWNED BY ven.id;
CREATE SEQUENCE IF NOT EXISTS id_resources OWNED BY resource.id;
";

/// A durable store backed by PostgreSQL.
pub struct PostgresStorage {
    pool: PgPool,
    url: String,
    /// Seals the credentials this VTN holds on a subscriber's behalf. [`Sealer::Plain`] by
    /// default — durable storage without a key stores them as given, and `openadr vtn` warns.
    sealer: Sealer,
    /// The `LISTEN` connection, opened on first use.
    ///
    /// Separate from the pool because a listening connection is not returnable to it: it is blocked
    /// in `recv`. Behind a mutex because `recv` needs `&mut`, and behind an `Option` because a VTN
    /// that never runs a dispatcher should not hold a connection open for nothing.
    listener: tokio::sync::Mutex<Option<PgListener>>,
}

impl std::fmt::Debug for PostgresStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStorage").finish_non_exhaustive()
    }
}

impl PostgresStorage {
    /// Connect and apply the schema.
    pub async fn open(url: &str) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(url)
            .await
            .map_err(db)?;
        apply_schema(&pool).await?;
        Ok(Self {
            pool,
            url: url.to_string(),
            sealer: Sealer::plain(),
            listener: tokio::sync::Mutex::new(None),
        })
    }

    /// Seal subscriber credentials at rest with 32-byte keys.
    ///
    /// The first seals; every one of them opens. To change keys, put the new one in front of the
    /// old one — on every instance, before any of them seals with it — and run
    /// [`PostgresStorage::reseal_credentials`]. Without a key a subscription's `bearerToken` is
    /// stored as given. See [`Sealer`].
    pub fn with_encryption_keys(mut self, keys: &[impl AsRef<[u8]>]) -> Result<Self, StorageError> {
        self.sealer = Sealer::with_keys(keys)?;
        Ok(self)
    }

    /// Connect and wrap in an `Arc`, ready for [`crate::vtn::VtnBuilder::storage`].
    pub async fn shared(url: &str) -> Result<SharedStorage, StorageError> {
        Ok(Arc::new(Self::open(url).await?))
    }

    /// Empty every table. For tests, which want a clean database per behaviour.
    #[doc(hidden)]
    pub async fn truncate_all(&self) -> Result<(), StorageError> {
        sqlx::raw_sql(
            "TRUNCATE program, event, report, subscription, subscription_object, \
             subscriber_health, ven, resource, object_target, outbox RESTART IDENTITY CASCADE",
        )
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Where a statement that is a whole write by itself runs.
    fn writer(&self) -> &PgPool {
        &self.pool
    }

    async fn begin(&self) -> Result<Tx, StorageError> {
        self.pool.begin().await.map_err(db)
    }

    /// Wait for a write to announce itself, rather than polling.
    ///
    /// A curtailment instruction should not sit in the queue for a poll interval because nothing
    /// was happening a moment ago. `LISTEN` costs one connection and removes that delay entirely.
    ///
    /// The timeout is still honoured, and is what makes this safe: if the listening connection is
    /// lost, or a notification is missed, the dispatcher still wakes up and looks. A missed wake-up
    /// costs latency, never a delivery.
    async fn wait_for_entries(&self, timeout: Duration) {
        let mut guard = self.listener.lock().await;
        if guard.is_none() {
            match sqlx::postgres::PgListener::connect(&self.url).await {
                Ok(mut listener) => {
                    if let Err(e) = listener.listen(OUTBOX_CHANNEL).await {
                        tracing::warn!(error = %e, "could not LISTEN; falling back to polling");
                    } else {
                        *guard = Some(listener);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not open a listener; falling back to polling")
                }
            }
        }

        match guard.as_mut() {
            Some(listener) => match tokio::time::timeout(timeout, listener.recv()).await {
                // A notification, or the timeout: either way, go and look.
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(e)) => {
                    // The listening connection failed. Drop it so the next pass reconnects, and
                    // fall back to the timeout in the meantime — a lost listener costs latency,
                    // never a delivery.
                    tracing::warn!(error = %e, "outbox listener failed; will reconnect");
                    *guard = None;
                }
            },
            None => tokio::time::sleep(timeout).await,
        }
    }
}

/// Apply the schema, under an advisory lock so that two instances may start at once.
///
/// `CREATE TABLE IF NOT EXISTS` is not safe to run concurrently on PostgreSQL: the existence check
/// and the creation are not one step, so two sessions racing on a table both decide to create it
/// and the loser fails. Two instances starting at once is a rolling deploy, not an edge case
/// (D-125). The lock is the transaction's, so a process killed mid-schema blocks nobody.
async fn apply_schema(pool: &PgPool) -> Result<(), StorageError> {
    let mut tx = pool.begin().await.map_err(db)?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SCHEMA_LOCK)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    // Read before writing anything: a database another release wrote must be refused, not
    // half-altered first.
    let stamped: bool = sqlx::query_scalar("SELECT to_regclass('schema_version') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    if stamped {
        let found = sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        check_schema_version(found)?;
    }
    // `C`: ordering is byte-wise whatever the database's default collation does with punctuation.
    let schema = sql::schema("TEXT COLLATE \"C\"", "BIGINT", "BIGSERIAL PRIMARY KEY", "");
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

/// Hold the audience still — alone if this write changes it — and mint an identifier.
///
/// Always a write's first statement: taken after a row lock, it could wait for a write that is
/// waiting for the row. And a statement of its own: what is read next must see what was committed
/// while this one waited.
async fn enter(
    tx: &mut Conn,
    audience: Option<bool>,
    mint: Option<ObjectType>,
) -> Result<Option<i64>, StorageError> {
    let mut wanted = Vec::new();
    if let Some(kind) = mint {
        wanted.push(format!("nextval('id_{}')", kind.collection()));
    }
    if let Some(alone) = audience {
        let shared = if alone { "" } else { "_shared" };
        wanted.push(format!(
            "pg_advisory_xact_lock{shared}({AUDIENCE_LOCK})::text"
        ));
    }
    if wanted.is_empty() {
        return Ok(None);
    }
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {}", wanted.join(", "))))
        .fetch_one(tx)
        .await
        .map_err(db)?;
    Ok(mint.map(|_| row.get(0)))
}

/// `column` is, or with `negate` is not, one of `values`. One parameter, however many values.
fn push_member(q: &mut sqlx::QueryBuilder<Db>, column: &str, values: Vec<String>, negate: bool) {
    let operator = if negate { "<> ALL" } else { "= ANY" };
    q.push(format!("{column} {operator} ("))
        .push_bind(values)
        .push(")");
}

async fn insert_targets(
    tx: &mut Conn,
    object_id: &ObjectId,
    object_type: ObjectType,
    rows: BTreeSet<(i64, String)>,
) -> Result<(), StorageError> {
    let (lists, targets): (Vec<i64>, Vec<String>) = rows.into_iter().unzip();
    sqlx::query(
        "INSERT INTO object_target (object_id, object_type, list, target) \
         SELECT $1, $2, t.list, t.target \
         FROM UNNEST($3::bigint[], $4::text[]) AS t(list, target)",
    )
    .bind(object_id.as_str())
    .bind(object_type.as_str())
    .bind(lists)
    .bind(targets)
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(())
}

/// Queue entries in **one** statement: a round trip per recipient, inside the transaction, was most
/// of what a wide fan-out cost (D-116). In order, too: the ids are drawn row by row.
async fn insert_entries(
    tx: &mut Conn,
    entries: Vec<NewEntry>,
    now: String,
) -> Result<(), StorageError> {
    fn column<T>(entries: &[NewEntry], get: impl Fn(&NewEntry) -> T) -> Vec<T> {
        entries.iter().map(get).collect()
    }
    sqlx::query(
        "INSERT INTO outbox (enqueued_at, next_attempt_at, subscription_id, party, channel, \
             destination, bearer_token, lane, object_type, object_id, notification) \
         SELECT $1, $1, t.subscription_id, \
                COALESCE(t.party, s.client_id, t.subscription_id, t.destination), t.channel, \
                t.destination, t.bearer_token, t.lane, t.object_type, t.object_id, t.notification \
         FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bigint[], \
                     $8::text[], $9::text[], $10::text[]) WITH ORDINALITY \
              AS t(subscription_id, party, channel, destination, bearer_token, lane, object_type, \
                   object_id, notification, ord) \
         LEFT JOIN subscription s ON s.id = t.subscription_id \
         ORDER BY t.ord",
    )
    .bind(now)
    .bind(column(&entries, |e| e.subscription_id.clone()))
    .bind(column(&entries, |e| e.party.clone()))
    .bind(column(&entries, |e| e.channel.clone()))
    .bind(column(&entries, |e| e.destination.clone()))
    .bind(column(&entries, |e| e.bearer_token.clone()))
    .bind(column(&entries, |e| e.lane))
    .bind(column(&entries, |e| e.object_type))
    .bind(column(&entries, |e| e.object_id.clone()))
    .bind(column(&entries, |e| e.notification.clone()))
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(())
}

/// Tell any listening dispatcher that the queue has grown. PostgreSQL holds this until the
/// transaction commits, so nobody is woken for a change that is rolled back.
async fn announce(tx: &mut Conn) -> Result<(), StorageError> {
    sqlx::query("SELECT pg_notify($1, '')")
        .bind(OUTBOX_CHANNEL)
        .execute(tx)
        .await
        .map_err(db)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::suite::now;
    use super::relational::checks::{self, delivery};
    use super::*;
    use crate::vtn::notify::Channel;
    use crate::vtn::store::{Claim, Storage as _};

    /// A clean store in a database named after the test that asked for it, or `None` when this
    /// backend is switched off.
    async fn fresh(test: &str) -> Option<PostgresStorage> {
        let url = test_database_for(test).await?;
        let store = PostgresStorage::open(&url).await.unwrap();
        store.truncate_all().await.unwrap();
        Some(store)
    }

    fn claim(owner: &str, limit: usize) -> Claim<'_> {
        Claim {
            channel: Channel::Webhook,
            now: now(),
            lease: Duration::from_secs(60),
            owner,
            limit,
            per_client: limit,
            sockets: None,
        }
    }

    /// The reason this backend exists for a busy VTN.
    #[tokio::test]
    async fn two_dispatchers_claim_disjoint_batches() {
        let Some(store) = fresh("dispatchers").await else {
            return;
        };
        store
            .enqueue((0..64).map(delivery).collect(), now())
            .await
            .unwrap();

        // Concurrently, so the claims genuinely overlap rather than running in sequence. A claim
        // may come back short — the other holds what it wanted — so each asks until it gets none.
        let all = |owner: &'static str| {
            let store = &store;
            async move {
                let mut ids = Vec::new();
                loop {
                    let got = store.claim_due(&claim(owner, 4)).await.unwrap();
                    if got.is_empty() {
                        return ids;
                    }
                    ids.extend(got.into_iter().map(|q| q.id));
                }
            }
        };
        let (a, b) = tokio::join!(all("d1"), all("d2"));
        let mut ids: Vec<_> = a.into_iter().chain(b).collect();
        ids.extend(all("d3").await);
        let claimed = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(claimed, ids.len(), "two dispatchers claimed one entry");
        assert_eq!(claimed, 64, "every entry should have been claimed");
    }

    /// A write should wake a dispatcher, not make it wait for the poll interval.
    #[tokio::test]
    async fn a_write_wakes_a_waiting_dispatcher() {
        let Some(store) = fresh("listen_notify").await else {
            return;
        };
        let store = Arc::new(store);

        // Prime the listener, so the wait under test is not measuring a connection setup.
        store.await_outbox(Duration::from_millis(50)).await;

        let started = std::time::Instant::now();
        // A generous bound: if `LISTEN` did nothing, this would take the full ten seconds. The
        // write may land before the wait starts; the listener keeps what it was told.
        let (_, queued) = tokio::join!(
            store.await_outbox(Duration::from_secs(10)),
            store.enqueue(vec![delivery(0)], now()),
        );
        queued.unwrap();
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(5),
            "the dispatcher waited {waited:?}, so it polled rather than being told"
        );
        assert_eq!(store.outbox_stats(now()).await.unwrap().pending, 1);
    }

    #[tokio::test]
    async fn a_subscribers_bearer_token_is_not_stored_in_the_clear() {
        if let Some(store) = fresh("sealed").await {
            checks::a_token_is_not_stored_in_the_clear(store).await;
        }
    }

    #[tokio::test]
    async fn a_storage_key_can_be_retired() {
        if let Some(store) = fresh("rotation").await {
            checks::a_key_can_be_retired(store).await;
        }
    }

    #[tokio::test]
    async fn an_unreadable_row_harms_only_itself() {
        if let Some(store) = fresh("unreadable").await {
            checks::an_unreadable_row_harms_only_itself(store).await;
        }
    }

    #[tokio::test]
    async fn deleting_a_programme_leaves_no_orphaned_target_rows() {
        if let Some(store) = fresh("orphans").await {
            checks::a_cascade_leaves_no_target_rows(store).await;
        }
    }

    /// The PostgreSQL the storage suite runs against, matching `.github/workflows/ci.yml`. The
    /// module's own default is 11, and what an older one lacks would show up only here or only in CI.
    const POSTGRES_TAG: &str = "17-alpine";

    /// How long a container started here lives, in seconds. The tests take well under a minute.
    const CONTAINER_LIFE: &str = "900";

    /// A database of this test's own, on whatever server `test_server` found.
    ///
    /// Every Postgres test here starts from an empty database, and emptying one means
    /// `TRUNCATE … CASCADE`, which takes an `ACCESS EXCLUSIVE` lock on every table it names. Two
    /// tests sharing a database therefore do not merely interfere — they deadlock, and PostgreSQL
    /// picks one to kill. Cargo runs tests in parallel, so sharing is the default rather than the
    /// accident, and the failure arrives as `deadlock detected` in whichever test lost.
    ///
    /// Created once per name and reused, so a suite that builds a backend per behaviour pays for it
    /// once. `CREATE DATABASE` on one that exists is the reuse, not an error.
    async fn test_database_for(name: &str) -> Option<String> {
        use sqlx::Connection as _;

        let server = test_server().await?;
        let database = format!("openadr_test_{name}");
        let mut conn = sqlx::PgConnection::connect(&server)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "no PostgreSQL to test against ({e}): point OPENADR_TEST_POSTGRES at a \
                     running one, or set it to `off` to skip this backend"
                )
            });
        // Racing another test on the same name is not possible — each names itself — but racing the
        // *server's* catalogue with another `CREATE DATABASE` is, so a duplicate is reuse.
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
            .execute(&mut conn)
            .await;
        let _ = conn.close().await;

        let (base, _) = server
            .rsplit_once('/')
            .expect("OPENADR_TEST_POSTGRES ends in a database name");
        Some(format!("{base}/{database}"))
    }

    /// The PostgreSQL server: the one `OPENADR_TEST_POSTGRES` names, as in CI, or a container
    /// started here, so that an ordinary `cargo test` runs this backend too.
    ///
    /// `None` only for `OPENADR_TEST_POSTGRES=off`. With no server to be had the tests fail: the
    /// suite is what holds three backends to one set of behaviours (D-032), and a backend that was
    /// skipped must not read as one that passed.
    async fn test_server() -> Option<String> {
        use tokio::sync::OnceCell;

        match std::env::var("OPENADR_TEST_POSTGRES") {
            Ok(off) if off == "off" => {
                eprintln!("OPENADR_TEST_POSTGRES=off: the PostgreSQL backend is not tested");
                return None;
            }
            Ok(url) => return Some(url),
            Err(_) => {}
        }

        // One container for the whole test binary, so it is held in a `static` — which is never
        // dropped, and nothing else would remove the container. It therefore ends by itself: the
        // server is stopped after `CONTAINER_LIFE`, and Docker removes what has stopped.
        static CONTAINER: OnceCell<(
            testcontainers::ContainerAsync<testcontainers_modules::postgres::Postgres>,
            String,
        )> = OnceCell::const_new();

        let (_, url) = CONTAINER
            .get_or_init(|| async {
                use testcontainers::ImageExt as _;
                use testcontainers::runners::AsyncRunner as _;
                let started = async {
                    let container = testcontainers_modules::postgres::Postgres::default()
                        .with_tag(POSTGRES_TAG)
                        .with_cmd([
                            "timeout",
                            "-s",
                            "INT",
                            CONTAINER_LIFE,
                            "docker-entrypoint.sh",
                            "postgres",
                            "-c",
                            "fsync=off",
                        ])
                        .with_host_config_modifier(|host| host.auto_remove = Some(true))
                        .start()
                        .await?;
                    let port = container.get_host_port_ipv4(5432).await?;
                    let url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
                    Ok::<_, testcontainers::TestcontainersError>((container, url))
                };
                started.await.unwrap_or_else(|e| {
                    panic!(
                        "no Docker to start a PostgreSQL in ({e}): point OPENADR_TEST_POSTGRES at \
                         a running one, or set it to `off` to skip this backend"
                    )
                })
            })
            .await;
        Some(url.clone())
    }

    // The conformance suite, against a real PostgreSQL — the one CI provides, or one started here.
    super::super::suite::run_suite!(@optional async {
        Some(Arc::new(fresh("suite").await?) as SharedStorage)
    });
}
