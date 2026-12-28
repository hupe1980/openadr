//! [`Storage`] over a relational database: every query, once.
//!
//! This file is compiled twice, as a child of `sqlite` and of `postgres`, and names the parent's
//! types through `super`. It is one text rather than a generic because sqlx's bounds for "any
//! database whose driver can bind these six types" are longer than most of the functions, and one
//! text rather than two because two drifted: a cascade that decoded a subscription differently on
//! the way out, a lock one backend took and the other did not. What a parent supplies is what the
//! databases genuinely do differently — how a transaction starts, how a list is bound, how rows are
//! inserted in bulk, how a dispatcher is woken.
//!
//! ## The shape of a write
//!
//! 1. Begin, and keep the audience still ([`super::enter`]): a write that decides who hears about
//!    things waits for writes that are being announced, and the other way round.
//! 2. Lock the object. Absent is [`StorageError::NotFound`].
//! 3. Read who is to be told — before the change, because a deletion takes subscriptions with it
//!    and their owners are the ones to tell.
//! 4. Change it; children before parents.
//! 5. Queue, wake, commit.
//!
//! The order is the same everywhere, so two writes cannot wait for each other.

use async_trait::async_trait;
use sqlx::Row as _;
use std::collections::{BTreeMap, BTreeSet};

use super::{Conn, Db, LEASE_CLOCK, LOCK_ROW, SKIP_LOCKED, Store, Tx};
use crate::core::{Grant, OwnerFilter, TargetFilter};
use crate::model::notification::AnyObject;
use crate::model::{
    ClientId, Event, EventRequest, ObjectId, ObjectType, Operation, Program, ProgramRequest,
    Report, ReportRequest, Resource, Subscription, SubscriptionRequest, Target, Targeting,
    Timestamp, Ven,
};
use crate::vtn::notify::{
    Audience, Channel, Delivery, DeliveryFailure, Fanout, Grants, Recipients,
};
use crate::vtn::store::outbox::support;
use crate::vtn::store::sql::{
    self, NewEntry, PLAIN, Unreadable, client, decode, decode_subscription, encode,
    encode_subscription, id, not_found, stamp, time,
};
use crate::vtn::store::{
    BreakerPolicy, COUNT_CEILING, Claim, DeadLetter, EventQuery, FailureOutcome, OutboxId,
    OutboxStats, OwnerKind, Page, Positioned, ProgramQuery, Queued, ReportQuery, ReportStats,
    ResourceQuery, ResourceUpdate, RetryPolicy, Sealer, Storage, StorageError, Subscriber,
    SubscriberHealth, SubscriptionQuery, VenQuery, VenUpdate, restamped, sequenced_id,
};

type Row = <Db as sqlx::Database>::Row;
type Query = sqlx::QueryBuilder<Db>;
type Result<T> = core::result::Result<T, StorageError>;

pub(super) fn db(e: sqlx::Error) -> StorageError {
    StorageError::Unavailable(e.to_string())
}

/// Turn a refused `INSERT` or `UPDATE` into the refusal the client can act on.
///
/// The database names the constraint; only the caller knows the value the client sent, so `value`
/// is asked for it by field. Quoting the server's own message instead would tell the client nothing
/// and disclose the schema. `reference` is the row's one foreign key, if it has one.
fn refused(
    e: sqlx::Error,
    reference: &'static str,
    value: impl Fn(&str) -> String,
) -> StorageError {
    use sqlx::error::ErrorKind;
    let Some(refusal) = e.as_database_error() else {
        return db(e);
    };
    match refusal.kind() {
        ErrorKind::UniqueViolation => {
            // PostgreSQL names the constraint, `ven_client_id_key`; SQLite the columns,
            // `ven.client_id`. A message text is never read on PostgreSQL, which localises them.
            let named = refusal.constraint().unwrap_or_else(|| refusal.message());
            let (object_type, field) = if named.contains("program_name") {
                (ObjectType::Program, "programName")
            } else if named.contains("resource_name") {
                (ObjectType::Resource, "resourceName")
            } else if named.contains("ven_name") {
                (ObjectType::Ven, "venName")
            } else if named.contains("client_id") {
                (ObjectType::Ven, "clientID")
            } else {
                return db(e);
            };
            StorageError::Conflict {
                object_type,
                field,
                value: value(field),
            }
        }
        ErrorKind::ForeignKeyViolation => StorageError::DanglingReference {
            field: reference,
            value: value(reference),
        },
        _ => db(e),
    }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// An object kind and its table: the one place a row becomes that object.
trait Stored: Positioned + Sized {
    const TYPE: ObjectType;
    /// What [`Stored::read`] reads, in order. The first three are the same for every kind.
    const COLUMNS: &'static str = "id, created_at, modified_at, doc";
    fn read(row: &Row, sealer: &Sealer, unreadable: Unreadable) -> Result<Self>;
    fn into_any(self) -> AnyObject;
}

fn table(object_type: ObjectType) -> &'static str {
    match object_type {
        ObjectType::Program => "program",
        ObjectType::Event => "event",
        ObjectType::Report => "report",
        ObjectType::Subscription => "subscription",
        ObjectType::Ven => "ven",
        ObjectType::Resource => "resource",
    }
}

macro_rules! stored {
    ($kind:ident, |$row:ident, $id:ident, $sealer:ident, $unreadable:ident| $read:expr
     $(, columns = $columns:expr)?) => {
        impl Stored for $kind {
            const TYPE: ObjectType = ObjectType::$kind;
            $(const COLUMNS: &'static str = $columns;)?
            #[allow(unused_variables)]
            fn read($row: &Row, $sealer: &Sealer, $unreadable: Unreadable) -> Result<Self> {
                let $id = id($row.get(0))?;
                Ok(Self {
                    created_date_time: time($row.get(1))?,
                    modification_date_time: time($row.get(2))?,
                    ..$read
                })
            }
            fn into_any(self) -> AnyObject {
                AnyObject::$kind(self)
            }
        }
    };
}

/// Overwritten by [`stored!`] from the columns that hold them.
const UNSET: Timestamp = Timestamp::UNIX_EPOCH;

stored!(Program, |row, id, sealer, unreadable| Program {
    id,
    created_date_time: UNSET,
    modification_date_time: UNSET,
    object_type: ObjectType::Program,
    content: decode(row.get(3))?,
});
stored!(Event, |row, id, sealer, unreadable| Event {
    id,
    created_date_time: UNSET,
    modification_date_time: UNSET,
    object_type: ObjectType::Event,
    content: decode(row.get(3))?,
});
stored!(
    Report,
    |row, id, sealer, unreadable| Report {
        id,
        created_date_time: UNSET,
        modification_date_time: UNSET,
        object_type: ObjectType::Report,
        client_id: client(row.get(4))?,
        content: decode(row.get(3))?,
    },
    columns = "id, created_at, modified_at, doc, client_id"
);
stored!(
    Subscription,
    |row, id, sealer, unreadable| Subscription {
        created_date_time: UNSET,
        modification_date_time: UNSET,
        object_type: ObjectType::Subscription,
        client_id: client(row.get(4))?,
        content: decode_subscription(row.get(3), &id, sealer, unreadable)?,
        id,
    },
    columns = "id, created_at, modified_at, doc, client_id"
);
stored!(Ven, |row, id, sealer, unreadable| Ven {
    id,
    ..decode(row.get(3))?
});
stored!(Resource, |row, id, sealer, unreadable| Resource {
    id,
    ..decode(row.get(3))?
});

fn select<T: Stored>() -> Query {
    let table = table(T::TYPE);
    Query::new(format!("SELECT {} FROM {table} WHERE ", T::COLUMNS))
}

// ---------------------------------------------------------------------------
// Predicates
// ---------------------------------------------------------------------------

fn push_owner(q: &mut Query, filter: &OwnerFilter) {
    match filter {
        OwnerFilter::Any => q.push("1 = 1"),
        OwnerFilter::Only(client) => q.push("client_id = ").push_bind(client.to_string()),
        OwnerFilter::Nothing => q.push("1 = 0"),
    };
}

fn push_targets_in(q: &mut Query, column: &str, list: &[Target], negate: bool) {
    let list = list.iter().map(ToString::to_string).collect();
    super::push_member(q, column, list, negate);
}

/// Render [`TargetFilter`] as a predicate over the rows of one table.
///
/// The meaning of each shape is [`TargetFilter::admits`], and the storage suite holds every backend
/// to it.
fn push_targeting(q: &mut Query, filter: &TargetFilter, object_type: ObjectType) {
    let own = format!(
        "SELECT 1 FROM object_target t WHERE t.object_id = {}.id AND t.object_type = '{}'",
        table(object_type),
        object_type.as_str()
    );
    match filter {
        TargetFilter::Any => {
            q.push("1 = 1");
        }
        TargetFilter::Granted(granted) => {
            q.push(format!("(NOT EXISTS ({own})"));
            if !granted.is_empty() {
                q.push(format!(" OR EXISTS ({own} AND t.list = {PLAIN} AND "));
                push_targets_in(q, "t.target", granted, false);
                q.push(") OR ");
                push_whole_list(q, &own, granted, None);
            }
            q.push(")");
        }
        TargetFilter::Carries(wanted) if !wanted.is_empty() => {
            q.push(format!("EXISTS ({own} AND "));
            push_targets_in(q, "t.target", wanted, false);
            q.push(")");
        }
        TargetFilter::GrantedCarries { granted, wanted }
            if !granted.is_empty() && !wanted.is_empty() =>
        {
            let both: Vec<Target> = wanted
                .iter()
                .filter(|t| granted.contains(t))
                .cloned()
                .collect();
            q.push("(");
            if !both.is_empty() {
                q.push(format!("EXISTS ({own} AND t.list = {PLAIN} AND "));
                push_targets_in(q, "t.target", &both, false);
                q.push(") OR ");
            }
            push_whole_list(q, &own, granted, Some(wanted));
            q.push(")");
        }
        TargetFilter::Carries(_) | TargetFilter::GrantedCarries { .. } => {
            q.push("1 = 0");
        }
    }
}

/// One of the object's `nestedTargets` lists is wholly within `granted` — and, given `wanted`,
/// holds one of those. "Wholly within" is "no string of the list outside the grant", which is the
/// `NOT EXISTS` an SQL engine can answer from the index.
fn push_whole_list(q: &mut Query, own: &str, granted: &[Target], wanted: Option<&[Target]>) {
    q.push(format!("EXISTS ({own} AND t.list >= 0"));
    if let Some(wanted) = wanted {
        q.push(" AND ");
        push_targets_in(q, "t.target", wanted, false);
    }
    q.push(
        " AND NOT EXISTS (SELECT 1 FROM object_target m WHERE m.object_id = t.object_id \
         AND m.object_type = t.object_type AND m.list = t.list AND ",
    );
    push_targets_in(q, "m.target", granted, true);
    q.push("))");
}

fn push_equal(q: &mut Query, column: &str, value: Option<&impl ToString>) {
    if let Some(value) = value {
        q.push(format!(" AND {column} = "))
            .push_bind(value.to_string());
    }
}

/// Which rows of a parent's children a statement is about.
#[derive(Clone, Copy)]
enum Of<'a> {
    /// The object itself.
    Id(&'a ObjectId),
    /// Everything whose `column` names it.
    Parent(&'static str, &'a ObjectId),
    /// The reports of a programme's events.
    ReportsOfProgram(&'a ObjectId),
}

impl Of<'_> {
    fn push(self, q: &mut Query) {
        match self {
            Of::Id(id) => q.push("id = ").push_bind(id.to_string()),
            Of::Parent(column, id) => q.push(format!("{column} = ")).push_bind(id.to_string()),
            Of::ReportsOfProgram(id) => q
                .push("event_id IN (SELECT id FROM event WHERE program_id = ")
                .push_bind(id.to_string())
                .push(")"),
        };
    }
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/// A write in progress.
struct Write<'a> {
    tx: Tx,
    sealer: &'a Sealer,
    fanout: &'a Fanout,
    recipients: Recipients,
    /// The new object's identifier, for a write that asked for one.
    minted: Option<ObjectId>,
}

/// Whether a write changes *who* is told about writes: subscriptions, and the targets and owners of
/// VENs and resources.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Affects {
    Objects,
    Audience,
}

impl Store {
    async fn write<'a>(
        &'a self,
        affects: Affects,
        mint: Option<ObjectType>,
        fanout: &'a Fanout,
    ) -> Result<Write<'a>> {
        let mut tx = self.begin().await?;
        let lock = match affects {
            Affects::Audience => Some(true),
            Affects::Objects if !fanout.is_none() => Some(false),
            Affects::Objects => None,
        };
        let number = super::enter(&mut tx, lock, mint).await?;
        Ok(Write {
            tx,
            sealer: &self.sealer,
            fanout,
            recipients: Recipients::none(),
            minted: mint.zip(number).map(|(kind, n)| sequenced_id(kind, n)),
        })
    }

    async fn get<T: Stored>(&self, object_id: &ObjectId) -> Result<T> {
        let mut q = select::<T>();
        Of::Id(object_id).push(&mut q);
        let row = q.build().fetch_optional(&self.pool).await.map_err(db)?;
        let row = row.ok_or_else(|| not_found(T::TYPE, object_id))?;
        T::read(&row, &self.sealer, Unreadable::Omit)
    }

    /// Run a [`select`] with its filters pushed: order, page, read.
    async fn list<T: Stored>(&self, mut q: Query, page: &Page) -> Result<Vec<T>> {
        if let Some(after) = &page.after {
            q.push(" AND (created_at, id) > (")
                .push_bind(stamp(after.created))
                .push(", ")
                .push_bind(after.id.to_string())
                .push(")");
        }
        q.push(" ORDER BY created_at, id LIMIT ")
            .push_bind(i64::try_from(page.limit).unwrap_or(i64::MAX))
            .push(" OFFSET ")
            .push_bind(i64::try_from(page.skip).unwrap_or(i64::MAX));
        let rows = q.build().fetch_all(&self.pool).await.map_err(db)?;
        rows.iter()
            .map(|row| T::read(row, &self.sealer, Unreadable::Omit))
            .collect()
    }

    /// Seal again, with the active key, every credential a retired one sealed — and any stored
    /// before there was a key at all. Returns how many rows changed.
    ///
    /// Run it with the new key first and the old one behind it. Once it has, nothing at rest needs
    /// the old key and it can be dropped. A credential no configured key opens is left as it is,
    /// and logged.
    pub async fn reseal_credentials(&self) -> Result<u64> {
        let Some(active) = self.sealer.active_prefix() else {
            return Ok(0);
        };
        let mut changed = 0;
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM subscription WHERE doc LIKE '%\"bearerToken\"%'")
                .fetch_all(&self.pool)
                .await
                .map_err(db)?;
        for raw in ids {
            let mut tx = self.begin().await?;
            let object_id = id(&raw)?;
            let mut q = select::<Subscription>();
            Of::Id(&object_id).push(&mut q);
            q.push(LOCK_ROW);
            let Some(row) = q.build().fetch_optional(&mut *tx).await.map_err(db)? else {
                continue;
            };
            let stored: SubscriptionRequest = decode(row.get(3))?;
            let stale = |op: &crate::model::ObjectOperation| {
                op.bearer_token
                    .as_ref()
                    .is_some_and(|t| !t.starts_with(&active))
            };
            if !stored.object_operations.iter().any(stale) {
                continue;
            }
            match Subscription::read(&row, &self.sealer, Unreadable::Refuse) {
                Ok(subscription) => {
                    sqlx::query("UPDATE subscription SET doc = $2 WHERE id = $1")
                        .bind(raw)
                        .bind(encode_subscription(
                            &subscription.content,
                            &object_id,
                            &self.sealer,
                        )?)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    tx.commit().await.map_err(db)?;
                    changed += 1;
                }
                Err(e) => {
                    tracing::error!(subscription = %object_id, error = %e, "cannot be re-sealed");
                }
            }
        }

        let queued = sqlx::query(
            "SELECT id, COALESCE(subscription_id, ''), bearer_token FROM outbox \
             WHERE bearer_token IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        for row in &queued {
            let (entry, owner, token): (i64, String, String) = (row.get(0), row.get(1), row.get(2));
            if token.starts_with(&active) {
                continue;
            }
            match self.sealer.unseal(&token, &owner) {
                Ok(plain) => {
                    sqlx::query("UPDATE outbox SET bearer_token = $2 WHERE id = $1")
                        .bind(entry)
                        .bind(self.sealer.seal(&plain, &owner)?)
                        .execute(self.writer())
                        .await
                        .map_err(db)?;
                    changed += 1;
                }
                Err(e) => tracing::error!(entry, error = %e, "cannot be re-sealed"),
            }
        }
        Ok(changed)
    }
}

impl Write<'_> {
    fn id(&self) -> ObjectId {
        self.minted.clone().expect("the write asked for an id")
    }

    /// The object as it is now, held until this write ends.
    async fn lock<T: Stored>(&mut self, object_id: &ObjectId) -> Result<T> {
        let mut q = select::<T>();
        Of::Id(object_id).push(&mut q);
        q.push(LOCK_ROW);
        let row = q.build().fetch_optional(&mut *self.tx).await.map_err(db)?;
        let row = row.ok_or_else(|| not_found(T::TYPE, object_id))?;
        T::read(&row, self.sealer, Unreadable::Omit)
    }

    /// The `clientID` a resource of this VEN states. The audience lock keeps it from changing.
    async fn owner_of(&mut self, ven_id: &ObjectId) -> Result<ClientId> {
        let owner: Option<String> = sqlx::query_scalar("SELECT client_id FROM ven WHERE id = $1")
            .bind(ven_id.as_str())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(db)?;
        let owner = owner.ok_or_else(|| StorageError::DanglingReference {
            field: "venID",
            value: ven_id.to_string(),
        })?;
        ClientId::new(owner).map_err(|e| StorageError::Unavailable(e.to_string()))
    }

    /// Read who is to be told about a write to `written`, cascades included.
    async fn audience(&mut self, written: ObjectType, audience: Audience<'_>) -> Result<()> {
        if self.fanout.is_none() {
            return Ok(());
        }
        let subscribers = subscribers(&mut self.tx, written.announces(), self.sealer).await?;
        if subscribers.is_empty() && self.fanout.topics().is_none() {
            return Ok(());
        }
        let health = if subscribers.is_empty() {
            Vec::new()
        } else {
            health(&mut *self.tx).await?
        };
        // Without a broker only the subscribers' own grants matter; with one, every VEN has a topic.
        let of = self.fanout.topics().is_none().then(|| {
            let clients: BTreeSet<String> = subscribers
                .iter()
                .filter(|s| !s.owner.is_business_logic())
                .map(|s| s.subscription.client_id.to_string())
                .collect();
            clients.into_iter().collect()
        });
        let grants = grants(&mut self.tx, audience, of).await?;
        self.recipients = Recipients::new(self.fanout, subscribers, &health, grants);
        Ok(())
    }

    /// Lock the children a cascade is about to take, so that none can gain a child of its own that
    /// the cascade then takes unannounced.
    async fn lock_children(&mut self, object_type: ObjectType, of: Of<'_>) -> Result<()> {
        if LOCK_ROW.is_empty() {
            return Ok(());
        }
        let mut q = Query::new(format!("SELECT id FROM {} WHERE ", table(object_type)));
        of.push(&mut q);
        q.push(" ORDER BY id").push(LOCK_ROW);
        q.build().execute(&mut *self.tx).await.map_err(db)?;
        Ok(())
    }

    /// Delete rows and what hangs off them without a foreign key. Returns what was deleted, in
    /// collection order, when somebody might be told about it.
    async fn delete<T: Stored>(&mut self, of: Of<'_>) -> Result<Vec<T>> {
        let table = table(T::TYPE);
        // Reports have no targets.
        if T::TYPE != ObjectType::Report {
            let mut q = Query::new(format!(
                "DELETE FROM object_target WHERE object_type = '{}' AND object_id IN \
                 (SELECT id FROM {table} WHERE ",
                T::TYPE.as_str()
            ));
            of.push(&mut q);
            q.push(")");
            q.build().execute(&mut *self.tx).await.map_err(db)?;
        }
        // What a subscription had queued goes with it: its owner asked to stop being called, and
        // the row holds the owner's token.
        if T::TYPE == ObjectType::Subscription {
            let mut q = Query::new(
                "DELETE FROM outbox WHERE subscription_id IN (SELECT id FROM subscription WHERE ",
            );
            of.push(&mut q);
            q.push(")");
            q.build().execute(&mut *self.tx).await.map_err(db)?;
        }
        let mut q = Query::new(format!("DELETE FROM {table} WHERE "));
        of.push(&mut q);
        if matches!(of, Of::Id(_)) || !self.recipients.is_empty() {
            q.push(format!(" RETURNING {}", T::COLUMNS));
        }
        let rows = q.build().fetch_all(&mut *self.tx).await.map_err(db)?;
        let mut gone: Vec<T> = rows
            .iter()
            .map(|row| T::read(row, self.sealer, Unreadable::Omit))
            .collect::<Result<_>>()?;
        gone.sort_by_cached_key(Positioned::position);
        Ok(gone)
    }

    /// Replace an object's rows in `object_target`.
    async fn targets(
        &mut self,
        object_id: &ObjectId,
        object_type: ObjectType,
        targeting: Targeting<'_>,
        before: Option<Targeting<'_>>,
    ) -> Result<()> {
        if before == Some(targeting) {
            return Ok(());
        }
        if before.is_some() {
            sqlx::query("DELETE FROM object_target WHERE object_id = $1 AND object_type = $2")
                .bind(object_id.as_str())
                .bind(object_type.as_str())
                .execute(&mut *self.tx)
                .await
                .map_err(db)?;
        }
        let rows: BTreeSet<(i64, String)> = sql::target_rows(targeting)
            .into_iter()
            .map(|(list, target)| (list, target.to_string()))
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        super::insert_targets(&mut self.tx, object_id, object_type, rows).await
    }

    /// Record which object types a subscription watches.
    async fn watches(&mut self, object_id: &ObjectId, request: &SubscriptionRequest) -> Result<()> {
        sqlx::query("DELETE FROM subscription_object WHERE subscription_id = $1")
            .bind(object_id.as_str())
            .execute(&mut *self.tx)
            .await
            .map_err(db)?;
        let types: BTreeSet<&str> = request
            .object_operations
            .iter()
            .flat_map(|op| &op.objects)
            .map(|t| t.as_str())
            .collect();
        for object_type in types {
            sqlx::query(
                "INSERT INTO subscription_object (object_type, subscription_id) VALUES ($1, $2)",
            )
            .bind(object_type)
            .bind(object_id.as_str())
            .execute(&mut *self.tx)
            .await
            .map_err(db)?;
        }
        Ok(())
    }

    /// A VEN's resources, locked.
    async fn resources_of(&mut self, ven: &ObjectId) -> Result<Vec<Resource>> {
        let mut q = select::<Resource>();
        q.push("ven_id = ").push_bind(ven.to_string());
        q.push(" ORDER BY id").push(LOCK_ROW);
        let rows = q.build().fetch_all(&mut *self.tx).await.map_err(db)?;
        rows.iter()
            .map(|row| Resource::read(row, self.sealer, Unreadable::Refuse))
            .collect()
    }

    /// Queue what `changes` cause and commit.
    async fn commit(mut self, changes: Vec<(AnyObject, Operation)>) -> Result<()> {
        let events = self.recipients.unplaced(&changes);
        if !events.is_empty() {
            let mut q = Query::new("SELECT id, program_id FROM event WHERE ");
            super::push_member(&mut q, "id", events, false);
            let rows = q.build().fetch_all(&mut *self.tx).await.map_err(db)?;
            for row in &rows {
                self.recipients.place(id(row.get(0))?, id(row.get(1))?);
            }
        }
        let deliveries: Vec<Delivery> = changes
            .into_iter()
            .flat_map(|(object, operation)| self.recipients.deliveries(object, operation))
            .collect();
        if !deliveries.is_empty() {
            let ids: BTreeSet<String> = deliveries
                .iter()
                .filter_map(|d| d.subscription_id.as_ref())
                .map(ToString::to_string)
                .collect();
            let pending = pending(&mut self.tx, ids.into_iter().collect()).await?;
            let admitted = self.recipients.admit(deliveries, &pending);
            for (subscription, dropped) in &admitted.dropped {
                note_dropped(&mut self.tx, subscription, *dropped).await?;
            }
            if !admitted.queue.is_empty() {
                let now = self.fanout.now();
                queue(&mut self.tx, &admitted.queue, now, self.sealer).await?;
            }
        }
        self.tx.commit().await.map_err(db)
    }
}

/// Insert deliveries and wake a dispatcher, in the caller's transaction.
async fn queue(
    tx: &mut Conn,
    deliveries: &[Delivery],
    now: Timestamp,
    sealer: &Sealer,
) -> Result<()> {
    let entries = deliveries
        .iter()
        .map(|delivery| NewEntry::new(delivery, sealer))
        .collect::<Result<Vec<_>>>()?;
    super::insert_entries(tx, entries, stamp(now)).await?;
    super::announce(tx).await
}

/// How many undelivered entries each of these subscriptions has. Absent means none.
async fn pending(tx: &mut Conn, ids: Vec<String>) -> Result<BTreeMap<ObjectId, u64>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut q = Query::new(
        "SELECT subscription_id, COUNT(*) FROM outbox WHERE next_attempt_at IS NOT NULL AND ",
    );
    super::push_member(&mut q, "subscription_id", ids, false);
    q.push(" GROUP BY subscription_id");
    let rows = q.build().fetch_all(tx).await.map_err(db)?;
    rows.iter()
        .map(|row| Ok((id(row.get(0))?, row.get::<i64, _>(1) as u64)))
        .collect()
}

/// Record that a subscription's queue was full, where `GET /admin/subscribers` shows it.
async fn note_dropped(tx: &mut Conn, subscription: &ObjectId, dropped: u64) -> Result<()> {
    tracing::warn!(
        %subscription,
        dropped,
        "not queueing: this subscription already has as many undelivered notifications as it may"
    );
    sqlx::query(
        "INSERT INTO subscriber_health (subscription_id, dropped) \
         SELECT id, $2 FROM subscription WHERE id = $1 \
         ON CONFLICT (subscription_id) DO UPDATE SET \
             dropped = subscriber_health.dropped + excluded.dropped",
    )
    .bind(subscription.as_str())
    .bind(dropped as i64)
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Who is told
// ---------------------------------------------------------------------------

/// The subscriptions watching any of these types, in creation order, with their owners' kind.
///
/// One that cannot be read is left out, loudly. Failing instead would let one bad row silence every
/// other subscriber, or refuse every write.
async fn subscribers(
    tx: &mut Conn,
    types: &[ObjectType],
    sealer: &Sealer,
) -> Result<Vec<Subscriber>> {
    let mut q = Query::new(format!(
        "SELECT {}, owner_kind FROM subscription WHERE id IN \
         (SELECT subscription_id FROM subscription_object WHERE ",
        Subscription::COLUMNS
    ));
    let types = types.iter().map(|t| t.as_str().to_string()).collect();
    super::push_member(&mut q, "object_type", types, false);
    q.push(") ORDER BY created_at, id");
    let rows = q.build().fetch_all(tx).await.map_err(db)?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            match Subscription::read(row, sealer, Unreadable::Refuse) {
                Ok(subscription) => Some(Subscriber {
                    subscription,
                    owner: OwnerKind::from_str_or_ven(row.get(5)),
                }),
                Err(e) => {
                    let id: &str = row.get(0);
                    tracing::error!(subscription = id, error = %e, "skipping an unreadable subscription; its owner is not notified");
                    None
                }
            }
        })
        .collect())
}

async fn health<'e>(from: impl sqlx::Executor<'e, Database = Db>) -> Result<Vec<SubscriberHealth>> {
    let rows = sqlx::query(
        "SELECT subscription_id, consecutive_failures, cut_off_since, retry_at, last_error, \
                dropped \
         FROM subscriber_health ORDER BY consecutive_failures DESC, dropped DESC, subscription_id",
    )
    .fetch_all(from)
    .await
    .map_err(db)?;
    let instant =
        |row: &Row, column: usize| row.get::<Option<&str>, _>(column).map(time).transpose();
    rows.iter()
        .map(|row| {
            Ok(SubscriberHealth {
                subscription_id: id(row.get(0))?,
                consecutive_failures: u32::try_from(row.get::<i64, _>(1)).unwrap_or(u32::MAX),
                cut_off_since: instant(row, 2)?,
                retry_at: instant(row, 3)?,
                last_error: row.get(4),
                dropped: row.get::<i64, _>(5) as u64,
            })
        })
        .collect()
}

/// Every VEN `audience` reaches, with the targets it is granted: its own and its resources'.
/// `of` narrows [`Audience::Everyone`] to these clients.
async fn grants(tx: &mut Conn, audience: Audience<'_>, of: Option<Vec<String>>) -> Result<Grants> {
    let (column, owner) = match audience {
        Audience::Everyone => {
            let mut found: BTreeMap<String, (String, Vec<Target>)> = BTreeMap::new();
            // The two halves of a grant: a VEN's own targets, and its resources'.
            for (join, object, object_type) in [
                ("LEFT JOIN", "v.id", "VEN"),
                (
                    "JOIN resource r ON r.ven_id = v.id JOIN",
                    "r.id",
                    "RESOURCE",
                ),
            ] {
                let mut q = Query::new(format!(
                    "SELECT v.id, v.client_id, t.target FROM ven v {join} object_target t \
                     ON t.object_id = {object} AND t.object_type = '{object_type}'"
                ));
                if let Some(of) = &of {
                    q.push(" WHERE ");
                    super::push_member(&mut q, "v.client_id", of.clone(), false);
                }
                for row in q.build().fetch_all(&mut *tx).await.map_err(db)? {
                    let target: Option<&str> = row.get(2);
                    let entry = match found.get_mut(row.get::<&str, _>(0)) {
                        Some(entry) => entry,
                        None => found
                            .entry(row.get(0))
                            .or_insert_with(|| (row.get(1), Vec::new())),
                    };
                    entry.1.extend(target.and_then(|t| Target::new(t).ok()));
                }
            }
            return found
                .into_iter()
                .map(|(ven, (owner, targets))| {
                    Ok((id(&ven)?, client(&owner)?, Grant::from_targets(targets)))
                })
                .collect();
        }
        Audience::Owner(client) => ("client_id", client.as_str()),
        Audience::OwnerOf(ven) => ("id", ven.as_str()),
    };
    // No grant decides anything about an owned object, so none is read.
    let mut q = Query::new(format!("SELECT id, client_id FROM ven WHERE {column} = "));
    q.push_bind(owner.to_string());
    let rows = q.build().fetch_all(tx).await.map_err(db)?;
    rows.iter()
        .map(|row| Ok((id(row.get(0))?, client(row.get(1))?, Grant::empty())))
        .collect()
}

#[async_trait]
impl Storage for Store {
    async fn healthy(&self) -> bool {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await.is_ok()
    }

    // -- programs ----------------------------------------------------------

    async fn create_program(
        &self,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program> {
        let mut w = self
            .write(Affects::Objects, Some(ObjectType::Program), fanout)
            .await?;
        w.audience(ObjectType::Program, Audience::Everyone).await?;
        let program = Program {
            id: w.id(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Program,
            content: request,
        };
        let request = &program.content;
        sqlx::query(
            "INSERT INTO program (id, created_at, modified_at, program_name, doc) \
             VALUES ($1, $2, $2, $3, $4)",
        )
        .bind(program.id.as_str())
        .bind(stamp(now))
        .bind(request.program_name.as_str())
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "", |_| request.program_name.to_string()))?;
        w.targets(&program.id, ObjectType::Program, request.targeting(), None)
            .await?;
        w.commit(vec![(program.clone().into_any(), Operation::Create)])
            .await?;
        Ok(program)
    }

    async fn get_program(&self, id: &ObjectId) -> Result<Program> {
        self.get(id).await
    }

    async fn list_programs(&self, query: &ProgramQuery) -> Result<Vec<Program>> {
        let mut q = select::<Program>();
        push_targeting(&mut q, &query.access.target_filter(), ObjectType::Program);
        push_equal(&mut q, "program_name", query.program_name.as_ref());
        self.list(q, &query.page).await
    }

    async fn update_program(
        &self,
        id: &ObjectId,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program> {
        let mut w = self.write(Affects::Objects, None, fanout).await?;
        let existing: Program = w.lock(id).await?;
        w.audience(ObjectType::Program, Audience::Everyone).await?;
        let program = Program {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing.clone()
        };
        let request = &program.content;
        sqlx::query(
            "UPDATE program SET modified_at = $2, program_name = $3, doc = $4 WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(program.modification_date_time))
        .bind(request.program_name.as_str())
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "", |_| request.program_name.to_string()))?;
        let before = Some(existing.content.targeting());
        w.targets(id, ObjectType::Program, request.targeting(), before)
            .await?;
        w.commit(vec![(program.clone().into_any(), Operation::Update)])
            .await?;
        Ok(program)
    }

    async fn delete_program(&self, id: &ObjectId, fanout: &Fanout) -> Result<Program> {
        // Its subscriptions go too, so who is told about later writes changes.
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let program: Program = w.lock(id).await?;
        let events = Of::Parent("program_id", id);
        w.lock_children(ObjectType::Event, events).await?;
        w.audience(ObjectType::Program, Audience::Everyone).await?;

        let reports = w.delete::<Report>(Of::ReportsOfProgram(id)).await?;
        let events = w.delete::<Event>(events).await?;
        let subscriptions = w
            .delete::<Subscription>(Of::Parent("program_id", id))
            .await?;
        w.delete::<Program>(Of::Id(id)).await?;

        let gone = events
            .into_iter()
            .map(Stored::into_any)
            .chain(reports.into_iter().map(Stored::into_any))
            .chain(subscriptions.into_iter().map(Stored::into_any))
            .chain([program.clone().into_any()])
            .map(|object| (object, Operation::Delete));
        w.commit(gone.collect()).await?;
        Ok(program)
    }

    // -- events ------------------------------------------------------------

    async fn create_event(
        &self,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event> {
        let mut w = self
            .write(Affects::Objects, Some(ObjectType::Event), fanout)
            .await?;
        w.audience(ObjectType::Event, Audience::Everyone).await?;
        let event = Event {
            id: w.id(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Event,
            content: request,
        };
        let request = &event.content;
        let (from, to) = super::sql::active_columns(request, now);
        sqlx::query(
            "INSERT INTO event (id, created_at, modified_at, program_id, active_from, active_to, \
             doc) VALUES ($1, $2, $2, $3, $4, $5, $6)",
        )
        .bind(event.id.as_str())
        .bind(stamp(now))
        .bind(request.program_id.as_str())
        .bind(from)
        .bind(to)
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "programID", |_| request.program_id.to_string()))?;
        w.targets(&event.id, ObjectType::Event, request.targeting(), None)
            .await?;
        w.commit(vec![(event.clone().into_any(), Operation::Create)])
            .await?;
        Ok(event)
    }

    async fn get_event(&self, id: &ObjectId) -> Result<Event> {
        self.get(id).await
    }

    async fn list_events(&self, query: &EventQuery) -> Result<Vec<Event>> {
        let mut q = select::<Event>();
        push_targeting(&mut q, &query.access.target_filter(), ObjectType::Event);
        push_equal(&mut q, "program_id", query.program_id.as_ref());
        if let Some(at) = query.active_at {
            // No `active_from` is a report-only event: nothing to elapse, so always live.
            q.push(" AND (active_from IS NULL OR active_to IS NULL OR active_to > ")
                .push_bind(stamp(at))
                .push(")");
        }
        self.list(q, &query.page).await
    }

    async fn update_event(
        &self,
        id: &ObjectId,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event> {
        let mut w = self.write(Affects::Objects, None, fanout).await?;
        let existing: Event = w.lock(id).await?;
        w.audience(ObjectType::Event, Audience::Everyone).await?;
        let event = Event {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing.clone()
        };
        let request = &event.content;
        let (from, to) = super::sql::active_columns(request, now);
        sqlx::query(
            "UPDATE event SET modified_at = $2, program_id = $3, active_from = $4, \
             active_to = $5, doc = $6 WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(event.modification_date_time))
        .bind(request.program_id.as_str())
        .bind(from)
        .bind(to)
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "programID", |_| request.program_id.to_string()))?;
        let before = Some(existing.content.targeting());
        w.targets(id, ObjectType::Event, request.targeting(), before)
            .await?;
        w.commit(vec![(event.clone().into_any(), Operation::Update)])
            .await?;
        Ok(event)
    }

    async fn delete_event(&self, id: &ObjectId, fanout: &Fanout) -> Result<Event> {
        let mut w = self.write(Affects::Objects, None, fanout).await?;
        let event: Event = w.lock(id).await?;
        // Everyone: the event is targeted, and its reports belong to whoever filed them.
        w.audience(ObjectType::Event, Audience::Everyone).await?;
        let reports = w.delete::<Report>(Of::Parent("event_id", id)).await?;
        w.delete::<Event>(Of::Id(id)).await?;
        let gone = reports
            .into_iter()
            .map(Stored::into_any)
            .chain([event.clone().into_any()])
            .map(|object| (object, Operation::Delete));
        w.commit(gone.collect()).await?;
        Ok(event)
    }

    // -- reports -----------------------------------------------------------

    async fn create_report(
        &self,
        request: ReportRequest,
        owner: ClientId,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report> {
        let mut w = self
            .write(Affects::Objects, Some(ObjectType::Report), fanout)
            .await?;
        w.audience(ObjectType::Report, Audience::Owner(&owner))
            .await?;
        let report = Report {
            id: w.id(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Report,
            client_id: owner,
            content: request,
        };
        let request = &report.content;
        sqlx::query(
            "INSERT INTO report (id, created_at, modified_at, event_id, client_id, client_name, \
             doc) VALUES ($1, $2, $2, $3, $4, $5, $6)",
        )
        .bind(report.id.as_str())
        .bind(stamp(now))
        .bind(request.event_id.as_str())
        .bind(report.client_id.as_str())
        .bind(request.client_name.as_str())
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "eventID", |_| request.event_id.to_string()))?;
        w.commit(vec![(report.clone().into_any(), Operation::Create)])
            .await?;
        Ok(report)
    }

    async fn get_report(&self, id: &ObjectId) -> Result<Report> {
        self.get(id).await
    }

    async fn list_reports(&self, query: &ReportQuery) -> Result<Vec<Report>> {
        let mut q = select::<Report>();
        push_owner(&mut q, &query.access.owner_filter());
        if let Some(program) = &query.program_id {
            q.push(" AND ");
            Of::ReportsOfProgram(program).push(&mut q);
        }
        push_equal(&mut q, "event_id", query.event_id.as_ref());
        push_equal(&mut q, "client_name", query.client_name.as_ref());
        self.list(q, &query.page).await
    }

    async fn update_report(
        &self,
        id: &ObjectId,
        request: ReportRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report> {
        let mut w = self.write(Affects::Objects, None, fanout).await?;
        let existing: Report = w.lock(id).await?;
        w.audience(ObjectType::Report, Audience::Owner(&existing.client_id))
            .await?;
        let report = Report {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        let request = &report.content;
        sqlx::query(
            "UPDATE report SET modified_at = $2, event_id = $3, client_name = $4, doc = $5 \
             WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(report.modification_date_time))
        .bind(request.event_id.as_str())
        .bind(request.client_name.as_str())
        .bind(encode(request)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "eventID", |_| request.event_id.to_string()))?;
        w.commit(vec![(report.clone().into_any(), Operation::Update)])
            .await?;
        Ok(report)
    }

    async fn delete_report(&self, id: &ObjectId, fanout: &Fanout) -> Result<Report> {
        let mut w = self.write(Affects::Objects, None, fanout).await?;
        let report: Report = w.lock(id).await?;
        w.audience(ObjectType::Report, Audience::Owner(&report.client_id))
            .await?;
        w.delete::<Report>(Of::Id(id)).await?;
        w.commit(vec![(report.clone().into_any(), Operation::Delete)])
            .await?;
        Ok(report)
    }

    // -- subscriptions -----------------------------------------------------

    async fn create_subscription(
        &self,
        request: SubscriptionRequest,
        owner: ClientId,
        owner_kind: OwnerKind,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription> {
        let mut w = self
            .write(Affects::Audience, Some(ObjectType::Subscription), fanout)
            .await?;
        let limit = fanout.limits().subscriptions_per_client;
        let held: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM subscription WHERE client_id = $1")
                .bind(owner.as_str())
                .fetch_one(&mut *w.tx)
                .await
                .map_err(db)?;
        if held as usize >= limit {
            return Err(StorageError::LimitReached {
                object_type: ObjectType::Subscription,
                limit,
            });
        }
        w.audience(ObjectType::Subscription, Audience::Owner(&owner))
            .await?;
        let subscription = Subscription {
            id: w.id(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Subscription,
            client_id: owner,
            content: request,
        };
        let (object_id, request) = (&subscription.id, &subscription.content);
        sqlx::query(
            "INSERT INTO subscription (id, created_at, modified_at, client_id, owner_kind, \
             client_name, program_id, doc) VALUES ($1, $2, $2, $3, $4, $5, $6, $7)",
        )
        .bind(object_id.as_str())
        .bind(stamp(now))
        .bind(subscription.client_id.as_str())
        .bind(owner_kind.as_str())
        .bind(request.client_name.as_str())
        .bind(request.program_id.as_ref().map(ObjectId::as_str))
        .bind(encode_subscription(request, object_id, &self.sealer)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "programID", |_| program_of(request)))?;
        w.watches(object_id, request).await?;
        w.commit(vec![(subscription.clone().into_any(), Operation::Create)])
            .await?;
        Ok(subscription)
    }

    async fn get_subscription(&self, id: &ObjectId) -> Result<Subscription> {
        self.get(id).await
    }

    async fn list_subscriptions(&self, query: &SubscriptionQuery) -> Result<Vec<Subscription>> {
        let mut q = select::<Subscription>();
        push_owner(&mut q, &query.access.owner_filter());
        push_equal(&mut q, "program_id", query.program_id.as_ref());
        push_equal(&mut q, "client_name", query.client_name.as_ref());
        if !query.objects.is_empty() {
            q.push(" AND id IN (SELECT subscription_id FROM subscription_object WHERE ");
            let types = query.objects.iter().map(ToString::to_string).collect();
            super::push_member(&mut q, "object_type", types, false);
            q.push(")");
        }
        self.list(q, &query.page).await
    }

    async fn update_subscription(
        &self,
        id: &ObjectId,
        request: SubscriptionRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let existing: Subscription = w.lock(id).await?;
        w.audience(
            ObjectType::Subscription,
            Audience::Owner(&existing.client_id),
        )
        .await?;
        let subscription = Subscription {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        let request = &subscription.content;
        sqlx::query(
            "UPDATE subscription SET modified_at = $2, client_name = $3, program_id = $4, \
             doc = $5 WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(subscription.modification_date_time))
        .bind(request.client_name.as_str())
        .bind(request.program_id.as_ref().map(ObjectId::as_str))
        .bind(encode_subscription(request, id, &self.sealer)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "programID", |_| program_of(request)))?;
        w.watches(id, request).await?;
        w.commit(vec![(subscription.clone().into_any(), Operation::Update)])
            .await?;
        Ok(subscription)
    }

    async fn delete_subscription(&self, id: &ObjectId, fanout: &Fanout) -> Result<Subscription> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let subscription: Subscription = w.lock(id).await?;
        w.audience(
            ObjectType::Subscription,
            Audience::Owner(&subscription.client_id),
        )
        .await?;
        w.delete::<Subscription>(Of::Id(id)).await?;
        w.commit(vec![(subscription.clone().into_any(), Operation::Delete)])
            .await?;
        Ok(subscription)
    }

    // -- vens --------------------------------------------------------------

    async fn create_ven(&self, ven: Ven, fanout: &Fanout) -> Result<Ven> {
        let mut w = self
            .write(Affects::Audience, Some(ObjectType::Ven), fanout)
            .await?;
        w.audience(ObjectType::Ven, Audience::Owner(&ven.client_id))
            .await?;
        let ven = Ven { id: w.id(), ..ven };
        sqlx::query(
            "INSERT INTO ven (id, created_at, modified_at, client_id, ven_name, doc) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ven.id.as_str())
        .bind(stamp(ven.created_date_time))
        .bind(stamp(ven.modification_date_time))
        .bind(ven.client_id.as_str())
        .bind(ven.ven_name.as_str())
        .bind(encode(&ven)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "", |field| ven_field(&ven, field)))?;
        w.targets(
            &ven.id,
            ObjectType::Ven,
            Targeting::plain(&ven.targets),
            None,
        )
        .await?;
        w.commit(vec![(ven.clone().into_any(), Operation::Create)])
            .await?;
        // A client that subscribed before it had a VEN is now told as this one.
        Ok(ven)
    }

    async fn get_ven(&self, id: &ObjectId) -> Result<Ven> {
        self.get(id).await
    }

    async fn get_ven_by_client(&self, client_id: &ClientId) -> Result<Option<Ven>> {
        let mut q = select::<Ven>();
        q.push("client_id = ").push_bind(client_id.to_string());
        let row = q.build().fetch_optional(&self.pool).await.map_err(db)?;
        row.map(|row| Ven::read(&row, &self.sealer, Unreadable::Refuse))
            .transpose()
    }

    async fn list_vens(&self, query: &VenQuery) -> Result<Vec<Ven>> {
        let mut q = select::<Ven>();
        push_owner(&mut q, &query.access.owner_filter());
        // `?targets=` on an owned collection is an ordinary additive filter, not the privacy rule:
        // `[Def §Object Privacy]` says target hiding is not performed on ven and resource objects.
        q.push(" AND ");
        push_targeting(&mut q, &query.access.requested_filter(), ObjectType::Ven);
        push_equal(&mut q, "ven_name", query.ven_name.as_ref());
        self.list(q, &query.page).await
    }

    async fn update_ven(
        &self,
        id: &ObjectId,
        update: VenUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Ven> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let existing: Ven = w.lock(id).await?;
        let mut ven = update.apply(&existing);
        ven.modification_date_time =
            restamped(existing.modification_date_time, ven == existing, now);
        sqlx::query(
            "UPDATE ven SET modified_at = $2, client_id = $3, ven_name = $4, doc = $5 \
             WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(ven.modification_date_time))
        .bind(ven.client_id.as_str())
        .bind(ven.ven_name.as_str())
        .bind(encode(&ven)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "", |field| ven_field(&ven, field)))?;
        w.targets(
            id,
            ObjectType::Ven,
            Targeting::plain(&ven.targets),
            Some(Targeting::plain(&existing.targets)),
        )
        .await?;
        let mut changes = vec![(ven.clone().into_any(), Operation::Update)];
        if ven.client_id != existing.client_id {
            // A resource states its VEN's owner, so it moves along.
            for resource in w.resources_of(id).await? {
                let resource = resource.moved_to(&ven.client_id, now);
                sqlx::query("UPDATE resource SET modified_at = $2, doc = $3 WHERE id = $1")
                    .bind(resource.id.as_str())
                    .bind(stamp(resource.modification_date_time))
                    .bind(encode(&resource)?)
                    .execute(&mut *w.tx)
                    .await
                    .map_err(db)?;
                changes.push((resource.into_any(), Operation::Update));
            }
        }
        // After the row: who is told is asked of the database, by the new owner.
        w.audience(ObjectType::Ven, Audience::Owner(&ven.client_id))
            .await?;
        w.commit(changes).await?;
        Ok(ven)
    }

    async fn delete_ven(&self, id: &ObjectId, fanout: &Fanout) -> Result<Ven> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let ven: Ven = w.lock(id).await?;
        w.audience(ObjectType::Ven, Audience::Owner(&ven.client_id))
            .await?;
        let resources = w.delete::<Resource>(Of::Parent("ven_id", id)).await?;
        w.delete::<Ven>(Of::Id(id)).await?;
        let gone = resources
            .into_iter()
            .map(Stored::into_any)
            .chain([ven.clone().into_any()])
            .map(|object| (object, Operation::Delete));
        w.commit(gone.collect()).await?;
        Ok(ven)
    }

    // -- resources ---------------------------------------------------------

    async fn create_resource(&self, resource: Resource, fanout: &Fanout) -> Result<Resource> {
        let mut w = self
            .write(Affects::Audience, Some(ObjectType::Resource), fanout)
            .await?;
        w.audience(ObjectType::Resource, Audience::OwnerOf(&resource.ven_id))
            .await?;
        let resource = Resource {
            id: w.id(),
            client_id: w.owner_of(&resource.ven_id).await?,
            ..resource
        };
        sqlx::query(
            "INSERT INTO resource (id, created_at, modified_at, ven_id, resource_name, doc) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(resource.id.as_str())
        .bind(stamp(resource.created_date_time))
        .bind(stamp(resource.modification_date_time))
        .bind(resource.ven_id.as_str())
        .bind(resource.resource_name.as_str())
        .bind(encode(&resource)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "venID", |field| resource_field(&resource, field)))?;
        w.targets(
            &resource.id,
            ObjectType::Resource,
            Targeting::plain(&resource.targets),
            None,
        )
        .await?;
        w.commit(vec![(resource.clone().into_any(), Operation::Create)])
            .await?;
        Ok(resource)
    }

    async fn get_resource(&self, id: &ObjectId) -> Result<Resource> {
        self.get(id).await
    }

    async fn list_resources(&self, query: &ResourceQuery) -> Result<Vec<Resource>> {
        let mut q = select::<Resource>();
        // A resource is owned through its VEN.
        q.push("ven_id IN (SELECT id FROM ven WHERE ");
        push_owner(&mut q, &query.access.owner_filter());
        q.push(") AND ");
        let requested = query.access.requested_filter();
        push_targeting(&mut q, &requested, ObjectType::Resource);
        push_equal(&mut q, "ven_id", query.ven_id.as_ref());
        push_equal(&mut q, "resource_name", query.resource_name.as_ref());
        self.list(q, &query.page).await
    }

    async fn update_resource(
        &self,
        id: &ObjectId,
        update: ResourceUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Resource> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let existing: Resource = w.lock(id).await?;
        let mut resource = update.apply(&existing);
        resource.client_id = w.owner_of(&resource.ven_id).await?;
        resource.modification_date_time =
            restamped(existing.modification_date_time, resource == existing, now);
        w.audience(ObjectType::Resource, Audience::OwnerOf(&resource.ven_id))
            .await?;
        sqlx::query(
            "UPDATE resource SET modified_at = $2, ven_id = $3, resource_name = $4, doc = $5 \
             WHERE id = $1",
        )
        .bind(id.as_str())
        .bind(stamp(resource.modification_date_time))
        .bind(resource.ven_id.as_str())
        .bind(resource.resource_name.as_str())
        .bind(encode(&resource)?)
        .execute(&mut *w.tx)
        .await
        .map_err(|e| refused(e, "venID", |field| resource_field(&resource, field)))?;
        w.targets(
            id,
            ObjectType::Resource,
            Targeting::plain(&resource.targets),
            Some(Targeting::plain(&existing.targets)),
        )
        .await?;
        w.commit(vec![(resource.clone().into_any(), Operation::Update)])
            .await?;
        Ok(resource)
    }

    async fn delete_resource(&self, id: &ObjectId, fanout: &Fanout) -> Result<Resource> {
        let mut w = self.write(Affects::Audience, None, fanout).await?;
        let resource: Resource = w.lock(id).await?;
        w.audience(ObjectType::Resource, Audience::OwnerOf(&resource.ven_id))
            .await?;
        w.delete::<Resource>(Of::Id(id)).await?;
        w.commit(vec![(resource.clone().into_any(), Operation::Delete)])
            .await?;
        Ok(resource)
    }

    // -- privacy support ---------------------------------------------------

    async fn grant_for(&self, client_id: &ClientId) -> Result<Grant> {
        let targets: Vec<String> = sqlx::query_scalar(
            "SELECT t.target FROM ven v \
             JOIN object_target t ON t.object_id = v.id AND t.object_type = 'VEN' \
             WHERE v.client_id = $1 \
             UNION \
             SELECT t.target FROM ven v \
             JOIN resource r ON r.ven_id = v.id \
             JOIN object_target t ON t.object_id = r.id AND t.object_type = 'RESOURCE' \
             WHERE v.client_id = $1",
        )
        .bind(client_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(Grant::from_targets(
            targets.into_iter().filter_map(|t| Target::new(t).ok()),
        ))
    }

    // -- outbox ------------------------------------------------------------

    async fn enqueue(&self, deliveries: Vec<Delivery>, now: Timestamp) -> Result<()> {
        if deliveries.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        queue(&mut tx, &deliveries, now, &self.sealer).await?;
        tx.commit().await.map_err(db)
    }

    async fn claim_due(&self, claim: &Claim<'_>) -> Result<Vec<Queued>> {
        let limit = i64::try_from(claim.limit).unwrap_or(i64::MAX);
        let per_client = i64::try_from(claim.per_client).unwrap_or(i64::MAX);
        let mut tx = self.begin().await?;
        loop {
            let mut q = Query::new(format!(
                "WITH held AS ( \
                     SELECT party, COUNT(*) AS n FROM outbox \
                     WHERE lease_until IS NOT NULL AND lease_until > {LEASE_CLOCK} \
                     GROUP BY party \
                 ), due AS ( \
                     SELECT o.id, o.party, o.next_attempt_at, COALESCE(h.n, 0) AS n \
                     FROM outbox o LEFT JOIN held h ON h.party = o.party \
                     WHERE o.next_attempt_at IS NOT NULL AND o.next_attempt_at <= "
            ));
            q.push_bind(stamp(claim.now))
                .push(" AND o.channel = ")
                .push_bind(claim.channel.to_string())
                .push(format!(
                    " AND (o.lease_until IS NULL OR o.lease_until <= {LEASE_CLOCK}) \
                     AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.lane = o.lane \
                         AND ((p.id < o.id AND p.next_attempt_at IS NOT NULL) \
                              OR p.lease_until > {LEASE_CLOCK})) \
                     AND COALESCE(h.n, 0) < "
                ))
                .push_bind(per_client);
            if let Some(sockets) = claim.sockets {
                q.push(" AND ");
                let sockets = sockets.iter().map(ToString::to_string).collect();
                super::push_member(&mut q, "o.party", sockets, false);
            }
            // A head of the queue rather than all of it. If one client owns that whole head it is at
            // its bound after this, and the dispatcher's next claim sees past it. What it sees past
            // it has to read, which `SubscriberLimits` bounds.
            q.push(" ORDER BY o.next_attempt_at, o.id LIMIT ")
                .push_bind(limit.saturating_mul(4))
                .push(
                    "), ranked AS ( \
                         SELECT id, next_attempt_at, \
                                n + ROW_NUMBER() OVER (PARTITION BY party \
                                                       ORDER BY next_attempt_at, id) AS turn \
                         FROM due \
                     ), picked AS ( \
                         SELECT id FROM ranked WHERE turn <= ",
                )
                .push_bind(per_client)
                .push(" ORDER BY turn, next_attempt_at, id LIMIT ")
                .push_bind(limit)
                // Asked again under the row lock: another dispatcher may have taken it since.
                .push(format!(
                    "), taken AS ( \
                         SELECT id FROM outbox WHERE id IN (SELECT id FROM picked) \
                         AND next_attempt_at IS NOT NULL \
                         AND (lease_until IS NULL OR lease_until <= {LEASE_CLOCK}){SKIP_LOCKED} \
                     ) UPDATE outbox SET lease_until = {LEASE_CLOCK} + "
                ))
                .push_bind(i64::try_from(claim.lease.as_millis()).unwrap_or(i64::MAX / 2))
                .push(", lease_owner = ")
                .push_bind(claim.owner.to_string())
                .push(
                    " WHERE id IN (SELECT id FROM taken) \
                     RETURNING id, attempts, subscription_id, party, destination, bearer_token, \
                               notification",
                );
            let rows = q.build().fetch_all(&mut *tx).await.map_err(db)?;

            let mut claimed = Vec::with_capacity(rows.len());
            for row in &rows {
                match self.entry(row, claim.channel) {
                    Ok(entry) => claimed.push(entry),
                    // Given up on alone and with its reason, or it would be at the head of the
                    // queue for ever, in front of everything behind it.
                    Err(e) => {
                        let entry: i64 = row.get(0);
                        tracing::error!(entry, error = %e, "abandoning an unreadable notification");
                        sqlx::query(
                            "UPDATE outbox SET next_attempt_at = NULL, lease_until = NULL, \
                             lease_owner = NULL, last_error = $2 WHERE id = $1",
                        )
                        .bind(entry)
                        .bind(format!("unreadable: {e}"))
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    }
                }
            }
            if claimed.is_empty() && !rows.is_empty() {
                continue;
            }
            tx.commit().await.map_err(db)?;
            // `RETURNING` has no defined order.
            claimed.sort_by_key(|q| q.id);
            return Ok(claimed);
        }
    }

    async fn complete(&self, id: OutboxId, owner: &str) -> Result<bool> {
        let gone = sqlx::query(
            "DELETE FROM outbox WHERE id IN ( \
                 SELECT o.id FROM outbox done JOIN outbox o ON o.lane = done.lane \
                 WHERE done.id = $1 AND done.lease_owner = $2 \
                   AND o.id <= done.id \
                   AND COALESCE(o.subscription_id, '') = COALESCE(done.subscription_id, ''))",
        )
        .bind(id.0)
        .bind(owner)
        .execute(self.writer())
        .await
        .map_err(db)?;
        Ok(gone.rows_affected() > 0)
    }

    async fn record_failure(
        &self,
        id: OutboxId,
        owner: &str,
        failure: &DeliveryFailure,
        now: Timestamp,
        policy: &RetryPolicy,
    ) -> Result<FailureOutcome> {
        let mut tx = self.begin().await?;
        let attempts: Option<i64> = sqlx::query_scalar(
            "UPDATE outbox SET attempts = attempts + 1 WHERE id = $1 AND lease_owner = $2 \
             RETURNING attempts",
        )
        .bind(id.0)
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(attempts) = attempts else {
            return Ok(FailureOutcome::LeaseLost);
        };
        let attempts = u32::try_from(attempts).unwrap_or(u32::MAX);
        let next = support::next_attempt(id, failure, now, attempts, policy);
        sqlx::query(
            "UPDATE outbox SET last_error = $2, next_attempt_at = $3, lease_until = NULL, \
             lease_owner = NULL WHERE id = $1",
        )
        .bind(id.0)
        .bind(failure.message.as_str())
        .bind(next.map(stamp))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(match next {
            Some(_) => FailureOutcome::Retrying,
            None => FailureOutcome::Abandoned,
        })
    }

    async fn expire_frames(&self, before: Timestamp) -> Result<u64> {
        let gone = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM outbox WHERE channel = $1 AND next_attempt_at IS NOT NULL \
             AND next_attempt_at < $2 AND enqueued_at < $2 \
             AND (lease_until IS NULL OR lease_until <= {LEASE_CLOCK})"
        )))
        .bind(Channel::WebSocket.to_string())
        .bind(stamp(before))
        .execute(self.writer())
        .await
        .map_err(db)?;
        Ok(gone.rows_affected())
    }

    async fn await_outbox(&self, timeout: core::time::Duration) {
        self.wait_for_entries(timeout).await;
    }

    async fn outbox_stats(&self, now: Timestamp) -> Result<OutboxStats> {
        let row = sqlx::query(
            "SELECT \
                (SELECT COUNT(*) FROM \
                    (SELECT 1 FROM outbox WHERE next_attempt_at IS NOT NULL LIMIT $1) a), \
                (SELECT COUNT(*) FROM \
                    (SELECT 1 FROM outbox WHERE next_attempt_at IS NULL LIMIT $1) b), \
                (SELECT enqueued_at FROM outbox WHERE next_attempt_at IS NOT NULL \
                    ORDER BY id LIMIT 1)",
        )
        .bind(COUNT_CEILING as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        let oldest = row.get::<Option<&str>, _>(2).map(time).transpose()?;
        Ok(OutboxStats {
            pending: row.get::<i64, _>(0) as u64,
            dead: row.get::<i64, _>(1) as u64,
            oldest_pending_seconds: support::age_seconds(now, oldest),
        })
    }

    async fn dead_letters(&self, limit: usize) -> Result<Vec<DeadLetter>> {
        let rows = sqlx::query(
            "SELECT id, enqueued_at, attempts, last_error, subscription_id, object_type, \
                    object_id, channel, destination \
             FROM outbox WHERE next_attempt_at IS NULL ORDER BY id DESC LIMIT $1",
        )
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter()
            .map(|row| {
                let object_type: &str = row.get(5);
                let destination: &str = row.get(8);
                Ok(DeadLetter {
                    id: row.get(0),
                    enqueued_at: time(row.get(1))?,
                    attempts: u32::try_from(row.get::<i64, _>(2)).unwrap_or(u32::MAX),
                    last_error: row.get(3),
                    subscription_id: row.get::<Option<&str>, _>(4).map(id).transpose()?,
                    object_type: object_type.parse().map_err(|_| {
                        StorageError::Unavailable(format!("unknown object type {object_type:?}"))
                    })?,
                    object_id: id(row.get(6))?,
                    destination: match sql::channel(row.get(7))? {
                        Channel::WebSocket => format!("websocket:{destination}"),
                        _ => destination.to_string(),
                    },
                })
            })
            .collect()
    }

    async fn revive_dead(&self, now: Timestamp) -> Result<u64> {
        let mut tx = self.begin().await?;
        let revived = sqlx::query(
            "UPDATE outbox SET next_attempt_at = $1, attempts = 0 WHERE next_attempt_at IS NULL",
        )
        .bind(stamp(now))
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if revived > 0 {
            super::announce(&mut tx).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(revived)
    }

    async fn purge_dead_letters(&self, before: Timestamp, limit: usize) -> Result<u64> {
        let gone = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE next_attempt_at IS NULL \
             AND enqueued_at < $1 ORDER BY id LIMIT $2{SKIP_LOCKED})"
        )))
        .bind(stamp(before))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .execute(self.writer())
        .await
        .map_err(db)?;
        Ok(gone.rows_affected())
    }

    // -- the subscriber circuit breaker ------------------------------------

    async fn note_delivery(
        &self,
        subscription: &ObjectId,
        abandoned: bool,
        now: Timestamp,
        policy: &BreakerPolicy,
        error: Option<&str>,
    ) -> Result<bool> {
        if !abandoned {
            // Health is the absence of a row. What was dropped stays on record: the receiver works
            // again and has still missed it.
            for statement in [
                "DELETE FROM subscriber_health WHERE subscription_id = $1 AND dropped = 0",
                "UPDATE subscriber_health SET consecutive_failures = 0, cut_off_since = NULL, \
                 retry_at = NULL, last_error = NULL \
                 WHERE subscription_id = $1 AND consecutive_failures > 0",
            ] {
                sqlx::query(statement)
                    .bind(subscription.as_str())
                    .execute(self.writer())
                    .await
                    .map_err(db)?;
            }
            return Ok(false);
        }
        let mut tx = self.begin().await?;
        // Counted and read in one statement, so two dispatchers abandoning notifications for the
        // same dead subscriber cannot both believe they opened the breaker.
        let row = sqlx::query(
            "INSERT INTO subscriber_health (subscription_id, consecutive_failures, last_error) \
             SELECT id, 1, $2 FROM subscription WHERE id = $1 \
             ON CONFLICT (subscription_id) DO UPDATE SET \
                consecutive_failures = subscriber_health.consecutive_failures + 1, \
                last_error = excluded.last_error \
             RETURNING consecutive_failures, cut_off_since",
        )
        .bind(subscription.as_str())
        .bind(error)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let failures = u32::try_from(row.get::<i64, _>(0)).unwrap_or(u32::MAX);
        let was_closed = row.get::<Option<&str>, _>(1).is_none();
        let trips = policy.trips(failures);
        if trips {
            // `COALESCE` so `cut_off_since` says when this outage started, not when it was last
            // extended — which is the number an operator reads.
            sqlx::query(
                "UPDATE subscriber_health \
                 SET retry_at = $2, cut_off_since = COALESCE(cut_off_since, $3) \
                 WHERE subscription_id = $1",
            )
            .bind(subscription.as_str())
            .bind(policy.retry_at(now).map(stamp))
            .bind(stamp(now))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(trips && was_closed)
    }

    async fn subscriber_health(&self) -> Result<Vec<SubscriberHealth>> {
        health(&self.pool).await
    }

    async fn clear_subscriber_health(&self) -> Result<u64> {
        let gone = sqlx::query("DELETE FROM subscriber_health")
            .execute(self.writer())
            .await
            .map_err(db)?;
        Ok(gone.rows_affected())
    }

    // -- retention ---------------------------------------------------------

    async fn purge_reports(&self, before: Timestamp, limit: usize) -> Result<u64> {
        // Several VTN instances may sweep; `SKIP LOCKED` keeps them off each other's rows.
        let gone = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM report WHERE id IN (SELECT id FROM report WHERE created_at < $1 \
             ORDER BY created_at, id LIMIT $2{SKIP_LOCKED})"
        )))
        .bind(stamp(before))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .execute(self.writer())
        .await
        .map_err(db)?;
        Ok(gone.rows_affected())
    }

    async fn report_stats(&self, now: Timestamp) -> Result<ReportStats> {
        let row = sqlx::query(
            "SELECT (SELECT COUNT(*) FROM (SELECT 1 FROM report LIMIT $1) a), \
                    (SELECT MIN(created_at) FROM report)",
        )
        .bind(COUNT_CEILING as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        let oldest = row.get::<Option<&str>, _>(1).map(time).transpose()?;
        Ok(ReportStats {
            count: row.get::<i64, _>(0) as u64,
            oldest_seconds: support::age_seconds(now, oldest),
        })
    }
}

impl Store {
    /// Read a claimed row back.
    fn entry(&self, row: &Row, channel: Channel) -> Result<Queued> {
        let subscription_id: Option<&str> = row.get(2);
        Ok(Queued {
            id: OutboxId(row.get(0)),
            attempts: u32::try_from(row.get::<i64, _>(1)).unwrap_or(u32::MAX),
            delivery: Delivery {
                route: sql::route(
                    channel,
                    row.get(4),
                    row.get(5),
                    subscription_id,
                    &self.sealer,
                )?,
                subscription_id: subscription_id.map(id).transpose()?,
                notification: decode(row.get(6))?,
            },
        })
    }
}

fn program_of(request: &SubscriptionRequest) -> String {
    request
        .program_id
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn ven_field(ven: &Ven, field: &str) -> String {
    match field {
        "clientID" => ven.client_id.to_string(),
        _ => ven.ven_name.to_string(),
    }
}

fn resource_field(resource: &Resource, field: &str) -> String {
    match field {
        "venID" => resource.ven_id.to_string(),
        _ => resource.resource_name.to_string(),
    }
}

/// What the trait cannot show, because it is about what reaches the disk. Both databases run these.
#[cfg(test)]
pub(super) mod checks {
    use super::*;
    use crate::model::notification::Notification;
    use crate::model::{ClientName, ObjectOperation, ProgramName};
    use crate::vtn::notify::{Route, SubscriberLimits};
    use crate::vtn::store::suite::{ORPHANED_TARGETS, now, seed_a_cascade_of_targeted_children};

    const TOKEN: &str = "the-subscribers-own-credential";

    fn everyone() -> Fanout {
        Fanout::new(now(), None, SubscriberLimits::default())
    }

    async fn subscribe(store: &Store, client: &str) -> Subscription {
        let request = SubscriptionRequest {
            client_name: ClientName::new(client).unwrap(),
            program_id: None,
            object_operations: vec![
                ObjectOperation::webhook(
                    vec![ObjectType::Program],
                    vec![Operation::Create],
                    "https://example.com/hook",
                )
                .with_bearer_token(TOKEN),
            ],
            targets: Vec::new(),
            nested_targets: Vec::new(),
        };
        let owner = ClientId::new(client).unwrap();
        store
            .create_subscription(
                request,
                owner,
                OwnerKind::BusinessLogic,
                now(),
                &Fanout::none(),
            )
            .await
            .unwrap()
    }

    async fn announce_a_program(store: &Store, name: &str) {
        let request = ProgramRequest::new(ProgramName::new(name).unwrap());
        store
            .create_program(request, now(), &everyone())
            .await
            .unwrap();
    }

    fn claim(limit: usize) -> Claim<'static> {
        Claim {
            channel: Channel::Webhook,
            now: now(),
            lease: core::time::Duration::from_secs(60),
            owner: "checks",
            limit,
            per_client: limit,
            sockets: None,
        }
    }

    async fn column(store: &Store, query: &'static str) -> Vec<String> {
        sqlx::query_scalar(query)
            .fetch_all(&store.pool)
            .await
            .unwrap()
    }

    /// The credential a subscriber lends the VTN is ciphertext in both places it lands, and a round
    /// trip through the trait would pass identically without that (B-32).
    pub(in super::super) async fn a_token_is_not_stored_in_the_clear(store: Store) {
        let store = store.with_encryption_keys(&[[3u8; 32]]).unwrap();
        let created = subscribe(&store, "ven-1").await;
        announce_a_program(&store, "sealed").await;

        for raw in column(&store, "SELECT doc FROM subscription")
            .await
            .into_iter()
            .chain(column(&store, "SELECT bearer_token FROM outbox").await)
            .chain(column(&store, "SELECT notification FROM outbox").await)
        {
            assert!(!raw.contains(TOKEN), "in the clear on disk: {raw}");
        }
        let sealed = column(&store, "SELECT bearer_token FROM outbox").await;
        assert!(sealed[0].starts_with("enc:v1:"), "{sealed:?}");

        // The owner still reads it back, and the dispatcher still sends it.
        let read = store.get_subscription(&created.id).await.unwrap();
        let token = read.content.object_operations[0].bearer_token.as_deref();
        assert_eq!(token, Some(TOKEN));
        let claimed = store.claim_due(&claim(8)).await.unwrap();
        assert_eq!(claimed[0].delivery.route.bearer_token(), Some(TOKEN));
    }

    /// Rotation: old and new key together, re-seal, then the old key is not needed.
    pub(in super::super) async fn a_key_can_be_retired(store: Store) {
        const OLD: [u8; 32] = [1; 32];
        const NEW: [u8; 32] = [2; 32];
        let store = store.with_encryption_keys(&[OLD]).unwrap();
        let created = subscribe(&store, "ven-1").await;
        announce_a_program(&store, "before").await;

        let store = store.with_encryption_keys(&[NEW, OLD]).unwrap();
        assert_eq!(store.reseal_credentials().await.unwrap(), 2);
        assert_eq!(store.reseal_credentials().await.unwrap(), 0);

        let store = store.with_encryption_keys(&[NEW]).unwrap();
        let read = store.get_subscription(&created.id).await.unwrap();
        let token = read.content.object_operations[0].bearer_token.as_deref();
        assert_eq!(token, Some(TOKEN));
        let claimed = store.claim_due(&claim(8)).await.unwrap();
        assert_eq!(claimed[0].delivery.route.bearer_token(), Some(TOKEN));

        // And a key that was lost, not retired: the object can still be read and deleted.
        let store = store.with_encryption_keys(&[[9u8; 32]]).unwrap();
        let read = store.get_subscription(&created.id).await.unwrap();
        assert_eq!(read.content.object_operations[0].bearer_token, None);
        store
            .delete_subscription(&created.id, &everyone())
            .await
            .expect("losing a key must not make a subscription undeletable");
    }

    /// One row nobody can read costs its own delivery and no other.
    pub(in super::super) async fn an_unreadable_row_harms_only_itself(store: Store) {
        let bad = subscribe(&store, "bad").await;
        subscribe(&store, "good").await;
        sqlx::query("UPDATE subscription SET doc = 'not json' WHERE id = $1")
            .bind(bad.id.as_str())
            .execute(store.writer())
            .await
            .unwrap();
        announce_a_program(&store, "one").await;
        announce_a_program(&store, "two").await;
        assert_eq!(store.outbox_stats(now()).await.unwrap().pending, 2);

        // The older of the two is ahead of the other in the queue, and alone in its claim.
        sqlx::query(
            "UPDATE outbox SET notification = 'not json' WHERE id = (SELECT MIN(id) FROM outbox)",
        )
        .execute(store.writer())
        .await
        .unwrap();
        let claimed = store.claim_due(&claim(1)).await.unwrap();
        assert_eq!(claimed.len(), 1, "the readable one is handed out");
        let dead = store.dead_letters(10).await.unwrap();
        assert_eq!(dead.len(), 1);
        let reason = dead[0].last_error.as_deref().unwrap_or_default();
        assert!(reason.starts_with("unreadable"), "{reason}");
    }

    /// `object_target` is polymorphic, so no foreign key reaches it and a leak would be silent
    /// growth rather than a wrong answer (D-123).
    pub(in super::super) async fn a_cascade_leaves_no_target_rows(store: Store) {
        let program_id = seed_a_cascade_of_targeted_children(&store).await;
        store
            .delete_program(&program_id, &Fanout::none())
            .await
            .unwrap();
        let orphans: i64 = sqlx::query_scalar(ORPHANED_TARGETS)
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(orphans, 0, "target rows pointing at objects that are gone");
    }

    /// A delivery no subscription asked for, to its own endpoint.
    pub(in super::super) fn delivery(n: usize) -> Delivery {
        Delivery {
            subscription_id: None,
            route: Route::Webhook {
                callback_url: format!("https://example.com/{n}"),
                bearer_token: None,
            },
            notification: Notification::new(
                Operation::Create,
                AnyObject::Program(Program {
                    id: ObjectId::new(format!("prg-{n}")).unwrap(),
                    created_date_time: now(),
                    modification_date_time: now(),
                    object_type: ObjectType::Program,
                    content: ProgramRequest::new(ProgramName::new("p").unwrap()),
                }),
            ),
        }
    }
}
