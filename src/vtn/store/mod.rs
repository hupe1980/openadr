//! Storage: the trait the VTN talks to, and the backends behind it.
//!
//! Every object is a document with a handful of indexed attributes — id, owner, targets, programme,
//! name, and the window it is active over. That is exactly the shape the API queries, so the trait
//! below is deliberately narrow and all three backends store the same thing.
//!
//! Every list method follows the same three steps, in this order: **filter, order, paginate**.
//! Both halves are correctness properties, not performance ones: filtering after a page is cut
//! silently drops records, and paginating without an order returns non-repeatable pages.
//!
//! What keeps the backends interchangeable is `suite` — the behaviours every one of them runs.
//! A rule it does not name is a rule they may differ on.

use async_trait::async_trait;
use std::sync::Arc;

use crate::core::{Access, Activity, Grant};
use crate::model::{
    ClientId, ClientName, Event, EventRequest, ObjectId, ObjectType, Program, ProgramName,
    ProgramRequest, Report, ReportRequest, Resource, ResourceName, Subscription,
    SubscriptionRequest, Target, Timestamp, ValuesMap, Ven, VenName,
};
use crate::vtn::notify::Fanout;

mod memory;
mod outbox;
#[cfg(feature = "postgres")]
mod postgres;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod seal;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod sql;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(test)]
mod suite;

pub use memory::MemoryStorage;
pub use outbox::{
    BreakerPolicy, COUNT_CEILING, Claim, DeadLetter, FailureOutcome, OutboxId, OutboxStats, Queued,
    RetryPolicy, SubscriberHealth,
};
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use postgres::PostgresStorage;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "sqlite", feature = "postgres"))))]
pub use seal::Sealer;
#[cfg(feature = "sqlite")]
#[cfg_attr(docsrs, doc(cfg(feature = "sqlite")))]
pub use sqlite::SqliteStorage;

/// The shape of the tables this release writes.
///
/// **Bump this whenever the schema changes.** It is not a migration mechanism and this project has
/// none: the schema is authoritative rather than historical, and a change to it is a change to the
/// file format. What the stamp buys is that the mismatch is *loud*.
///
/// The failure it prevents is specific and silent. The schema is applied with
/// `CREATE TABLE IF NOT EXISTS`, which adds a table that is missing and never alters one that is
/// present — so a release that adds a column to an existing table leaves a database that is half
/// one shape and half another, and the first symptom is a query failing at three in the morning
/// rather than a refusal at start-up. A rolling deploy makes it worse by running two binaries
/// against one database by definition.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "sqlite", feature = "postgres"))))]
pub const SCHEMA_VERSION: i64 = 5;

/// Read the stamp and decide whether this binary may use this database.
///
/// `found` is `None` for a database that carries no stamp at all, which is either brand new or was
/// written before stamping existed. Both are treated as this version: the project is pre-release,
/// there is nothing older to be compatible with, and refusing every development database to guard
/// against a history that does not exist yet is ceremony.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn check_schema_version(found: Option<i64>) -> Result<(), StorageError> {
    match found {
        None | Some(SCHEMA_VERSION) => Ok(()),
        Some(other) => Err(StorageError::Unavailable(format!(
            "this database was written with schema version {other} and this binary writes \
             {SCHEMA_VERSION}. There are no migrations: the schema is authoritative rather than \
             historical. Point --database at a fresh one, or run the release that wrote it."
        ))),
    }
}

/// Why a storage operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    /// No object with that id.
    #[error("{object_type} {id} not found")]
    NotFound {
        /// The kind of object.
        object_type: ObjectType,
        /// The id that was looked up.
        id: ObjectId,
    },
    /// A uniqueness constraint would be violated.
    #[error("{object_type} with {field} {value:?} already exists")]
    Conflict {
        /// The kind of object.
        object_type: ObjectType,
        /// The unique field.
        field: &'static str,
        /// The duplicate value.
        value: String,
    },
    /// A referenced object does not exist.
    #[error("{field} {value:?} does not reference an existing object")]
    DanglingReference {
        /// The referencing field.
        field: &'static str,
        /// The value that pointed nowhere.
        value: String,
    },
    /// A client already holds as many of these as it may.
    #[error("this client already has {limit} {object_type} objects, the most it may hold")]
    LimitReached {
        /// The kind of object.
        object_type: ObjectType,
        /// The bound.
        limit: usize,
    },
    /// The backend is unavailable. Whatever was being written was not.
    #[error("storage backend unavailable: {0}")]
    Unavailable(String),
}

/// Which part of a collection to return, shared by every collection endpoint.
///
/// [`Page::after`] continues a walk and [`Page::skip`] jumps into the collection. Only the first is
/// stable: an offset counts objects, so one deleted from an earlier page shifts every later one and
/// the walk misses an object, where "after this one" does not move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Continue after this object.
    pub after: Option<Position>,
    /// How many records to skip.
    pub skip: usize,
    /// How many to return: the request's `limit`, at most [`Page::MAX_LIMIT`].
    pub limit: usize,
}

/// An object's place in the order every collection is returned in: oldest first, ties by id.
///
/// The object itself need not exist any more; its place in the order does.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// Its `createdDateTime`.
    pub created: Timestamp,
    /// Its `objectID`.
    pub id: ObjectId,
}

/// Something with a place in a collection.
pub trait Positioned {
    /// Where it stands.
    fn position(&self) -> Position;
}

macro_rules! positioned {
    ($($object:ident),*) => {$(
        impl Positioned for $object {
            fn position(&self) -> Position {
                Position {
                    created: self.created_date_time,
                    id: self.id.clone(),
                }
            }
        }
    )*};
}
positioned!(Program, Event, Report, Subscription, Ven, Resource);

impl Default for Page {
    fn default() -> Self {
        Self {
            after: None,
            skip: 0,
            limit: Self::MAX_LIMIT,
        }
    }
}

impl Page {
    /// The page size this VTN serves, and the default `limit` `[CL API-16]`.
    ///
    /// The wire model's [`MAX_PAGE_LIMIT`](crate::model::MAX_PAGE_LIMIT), not a second copy of it:
    /// the client pages with the same number and the VEN runtime compares against it.
    pub const MAX_LIMIT: usize = crate::model::MAX_PAGE_LIMIT;

    /// The page plus one: what a collection endpoint asks storage for, so the extra object tells
    /// it a `next` link is due without a second query `[Def §Pagination]`.
    pub fn probe(&self) -> Self {
        Self {
            limit: self.limit.saturating_add(1),
            ..self.clone()
        }
    }

    /// Order `items` and cut this page from them.
    pub fn of<T: Positioned>(&self, items: Vec<T>) -> Vec<T> {
        let mut placed: Vec<(Position, T)> = items
            .into_iter()
            .map(|item| (item.position(), item))
            .collect();
        placed.sort_by(|a, b| a.0.cmp(&b.0));
        placed
            .into_iter()
            .filter(|(at, _)| self.after.as_ref().is_none_or(|after| at > after))
            .skip(self.skip)
            .take(self.limit)
            .map(|(_, item)| item)
            .collect()
    }
}

/// What a `PUT /vens/{id}` changes.
///
/// `grant` is what only business logic decides. A VEN's own update leaves it `None`, and the
/// backend keeps the stored values *as they are when it writes*: a VEN that read its object just
/// before business logic revoked a target cannot write the target back.
#[derive(Debug, Clone, PartialEq)]
pub struct VenUpdate {
    /// `venName`.
    pub ven_name: VenName,
    /// `attributes`.
    pub attributes: Option<Vec<ValuesMap>>,
    /// `clientID` and `targets`, from business logic.
    pub grant: Option<(ClientId, Vec<Target>)>,
}

impl VenUpdate {
    /// The VEN this makes of `existing`.
    pub(crate) fn apply(self, existing: &Ven) -> Ven {
        let (client_id, targets) = self
            .grant
            .unwrap_or_else(|| (existing.client_id.clone(), existing.targets.clone()));
        Ven {
            ven_name: self.ven_name,
            attributes: self.attributes,
            client_id,
            targets,
            ..existing.clone()
        }
    }
}

impl Resource {
    /// The resource after its VEN moved to another client.
    pub(crate) fn moved_to(self, client_id: &ClientId, now: Timestamp) -> Self {
        Self {
            client_id: client_id.clone(),
            modification_date_time: advanced(self.modification_date_time, now),
            ..self
        }
    }
}

/// What a `PUT /resources/{id}` changes. See [`VenUpdate`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceUpdate {
    /// `resourceName`.
    pub resource_name: ResourceName,
    /// `attributes`.
    pub attributes: Option<Vec<ValuesMap>>,
    /// Which VEN it belongs to, and `targets`, from business logic.
    pub grant: Option<(ObjectId, Vec<Target>)>,
}

impl ResourceUpdate {
    /// The resource this makes of `existing`. Its `clientID` is for the store to set.
    pub(crate) fn apply(self, existing: &Resource) -> Resource {
        let (ven_id, targets) = self
            .grant
            .unwrap_or_else(|| (existing.ven_id.clone(), existing.targets.clone()));
        Resource {
            resource_name: self.resource_name,
            attributes: self.attributes,
            ven_id,
            targets,
            ..existing.clone()
        }
    }
}

/// The identifier prefix for a kind of object.
///
/// Prefixed so a failing test says `evt-00000003` rather than `3`.
pub fn prefix(kind: ObjectType) -> &'static str {
    match kind {
        ObjectType::Program => "prg",
        ObjectType::Event => "evt",
        ObjectType::Report => "rpt",
        ObjectType::Subscription => "sub",
        ObjectType::Ven => "ven",
        ObjectType::Resource => "res",
    }
}

/// Build the identifier for the `n`th object of a kind.
///
/// Here rather than beside a backend, because all three call it and a fixture written against one
/// has to read the same against the others. It did not: the in-memory backend had its own copy of
/// the prefix table and one counter shared across *every* type, so the same three writes produced
/// `prg-00000000, evt-00000001, evt-00000002` there and `prg-00000001, evt-00000001, evt-00000002`
/// on SQL. Harmless — an identifier is opaque — and still a second implementation of a rule, which
/// is the shape every other divergence in this crate has had.
pub fn sequenced_id(kind: ObjectType, n: i64) -> ObjectId {
    ObjectId::new(format!("{}-{n:08}", prefix(kind))).expect("generated ids are valid")
}

/// Filters for `GET /programs`.
///
/// Every query carries the [`Access`] of the caller, because **filtering has to happen before
/// pagination**. Cutting a page and then dropping records from it produces short pages and silently
/// lost data: a VEN entitled to one of two requested targets would see a handful of its events, and
/// a client that stops on a short page never learns the rest exist.
#[derive(Debug, Clone)]
pub struct ProgramQuery {
    /// Exact-match a programme name.
    ///
    /// Not declared by `openadr3.yaml`. Paginating hundreds of tariffs to find one by name is the
    /// difference between one request and twenty, which is why this VTN accepts it.
    pub program_name: Option<ProgramName>,
    /// Who is asking, and for which targets.
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// Filters for `GET /events`.
#[derive(Debug, Clone)]
pub struct EventQuery {
    /// Restrict to one programme.
    pub program_id: Option<ObjectId>,
    /// Drop events whose intervals have all elapsed by this instant.
    pub active_at: Option<Timestamp>,
    /// Who is asking, and for which targets.
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// Filters for `GET /reports`.
#[derive(Debug, Clone)]
pub struct ReportQuery {
    /// Restrict to reports for events in one programme.
    pub program_id: Option<ObjectId>,
    /// Restrict to one event.
    pub event_id: Option<ObjectId>,
    /// Restrict to one reporting client.
    pub client_name: Option<ClientName>,
    /// Who is asking. Reports are owned, not targeted.
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// What kind of client owns a stored object.
///
/// A `clientID` alone cannot say. The specification never labels a token "BL" or "VEN" — the
/// distinction falls out of the *scopes* the credential carried `[API securitySchemes]` — and the
/// notification fan-out runs long after the request that created the subscription, with no
/// credential anywhere in reach. So it is recorded once, beside the identity it qualifies.
///
/// Deriving it instead is the trap. "A client with no `ven` object is business logic" reads
/// plausibly and hands every targeted event to any VEN that creates its subscription before it
/// registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    /// Business logic: reads every object, whatever its targets.
    BusinessLogic,
    /// A VEN: reads what its grant reaches, with target hiding applied.
    Ven,
}

impl OwnerKind {
    /// The wire spelling used in the storage backends' `owner_kind` column.
    pub const fn as_str(self) -> &'static str {
        match self {
            OwnerKind::BusinessLogic => "BL",
            OwnerKind::Ven => "VEN",
        }
    }

    /// Read one back, treating anything unrecognised as a VEN.
    ///
    /// Fail closed: an unreadable value must not promote a subscriber to seeing everything.
    pub fn from_str_or_ven(raw: &str) -> Self {
        if raw == OwnerKind::BusinessLogic.as_str() {
            OwnerKind::BusinessLogic
        } else {
            OwnerKind::Ven
        }
    }

    /// Whether this owner reads without restriction.
    pub const fn is_business_logic(self) -> bool {
        matches!(self, OwnerKind::BusinessLogic)
    }
}

/// A subscription and what kind of client owns it, for the notification fan-out.
///
/// The fan-out needs one thing `GET /subscriptions` does not: whether the subscriber reads as
/// business logic. `Subscription` is a wire type and the specification gives it nowhere to say so,
/// which is why this pairs the two rather than widening it.
#[derive(Debug, Clone, PartialEq)]
pub struct Subscriber {
    /// The subscription itself.
    pub subscription: Subscription,
    /// What its creator was.
    pub owner: OwnerKind,
}

/// Filters for `GET /subscriptions`.
#[derive(Debug, Clone)]
pub struct SubscriptionQuery {
    /// Restrict to one programme.
    pub program_id: Option<ObjectId>,
    /// Restrict to one client name.
    pub client_name: Option<ClientName>,
    /// Restrict to subscriptions watching these object types.
    pub objects: Vec<ObjectType>,
    /// Who is asking. Subscriptions are owned, not targeted.
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// Filters for `GET /vens`.
#[derive(Debug, Clone)]
pub struct VenQuery {
    /// Exact-match a VEN name.
    pub ven_name: Option<VenName>,
    /// Who is asking, and for which targets.
    ///
    /// Visibility here is decided by ownership, never by targeting — the Definitions say target
    /// hiding is deliberately not performed on `ven` objects. `?targets=` is therefore an ordinary
    /// additive filter, read through [`Access::requested_filter`].
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// Filters for `GET /resources`.
#[derive(Debug, Clone)]
pub struct ResourceQuery {
    /// Restrict to resources of one VEN.
    pub ven_id: Option<ObjectId>,
    /// Exact-match a resource name.
    pub resource_name: Option<ResourceName>,
    /// Who is asking, and for which targets.
    ///
    /// A resource is owned through its VEN, and — as for [`VenQuery`] — `?targets=` is a filter
    /// rather than part of the privacy rule.
    pub access: Access,
    /// Pagination, applied last.
    pub page: Page,
}

/// What a VTN needs from a database.
///
/// Implementations are responsible for uniqueness constraints, referential integrity and stamping
/// `modificationDateTime`; they are *not* responsible for authorization, which happens a layer up so
/// that every backend enforces exactly the same rules.
///
/// Every `now` is whole seconds, as a [`Vtn`](crate::vtn::Vtn)'s clock is: what a backend stamps is
/// served, and the wire refuses a fraction of a second `[CL API-04]`. A caller with its own clock
/// passes [`Timestamp::floor_second`].
///
/// # Writes
///
/// A mutating method is one transaction that locks the object first — [`StorageError::NotFound`] if
/// it is not there — then reads who is to be told, makes the change, and queues the notifications.
/// So of two racing writes to one object the second sees the first, and a change and the record that
/// it must be announced commit together or not at all. The [`Fanout`] says how to announce; pass
/// [`Fanout::none()`] to announce nothing.
#[async_trait]
pub trait Storage: Send + Sync + 'static {
    /// Whether the backend is reachable.
    async fn healthy(&self) -> bool;

    // -- programs ----------------------------------------------------------
    /// Create a programme.
    async fn create_program(
        &self,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program, StorageError>;
    /// Fetch a programme.
    async fn get_program(&self, id: &ObjectId) -> Result<Program, StorageError>;
    /// List programmes.
    async fn list_programs(&self, query: &ProgramQuery) -> Result<Vec<Program>, StorageError>;
    /// Replace a programme.
    async fn update_program(
        &self,
        id: &ObjectId,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program, StorageError>;
    /// Delete a programme, its events, their reports, and the subscriptions naming it, announcing
    /// each deletion as if a client had made it `[Def §Object Deletion]`.
    async fn delete_program(&self, id: &ObjectId, fanout: &Fanout)
    -> Result<Program, StorageError>;

    // -- events ------------------------------------------------------------
    /// Create an event.
    async fn create_event(
        &self,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event, StorageError>;
    /// Fetch an event.
    async fn get_event(&self, id: &ObjectId) -> Result<Event, StorageError>;
    /// List events.
    async fn list_events(&self, query: &EventQuery) -> Result<Vec<Event>, StorageError>;
    /// Replace an event.
    async fn update_event(
        &self,
        id: &ObjectId,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event, StorageError>;
    /// Delete an event.
    async fn delete_event(&self, id: &ObjectId, fanout: &Fanout) -> Result<Event, StorageError>;

    // -- reports -----------------------------------------------------------
    /// Create a report.
    async fn create_report(
        &self,
        request: ReportRequest,
        owner: ClientId,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report, StorageError>;
    /// Fetch a report.
    async fn get_report(&self, id: &ObjectId) -> Result<Report, StorageError>;
    /// List reports.
    async fn list_reports(&self, query: &ReportQuery) -> Result<Vec<Report>, StorageError>;
    /// Replace a report.
    async fn update_report(
        &self,
        id: &ObjectId,
        request: ReportRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report, StorageError>;
    /// Delete a report.
    async fn delete_report(&self, id: &ObjectId, fanout: &Fanout) -> Result<Report, StorageError>;

    // -- subscriptions -----------------------------------------------------
    /// Create a subscription.
    ///
    /// `owner_kind` is stored alongside the identity because the fan-out needs it and cannot
    /// re-derive it: see [`OwnerKind`]. A client at
    /// [`SubscriberLimits::subscriptions_per_client`](crate::vtn::notify::SubscriberLimits) is
    /// refused with [`StorageError::LimitReached`].
    async fn create_subscription(
        &self,
        request: SubscriptionRequest,
        owner: ClientId,
        owner_kind: OwnerKind,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription, StorageError>;
    /// Fetch a subscription.
    async fn get_subscription(&self, id: &ObjectId) -> Result<Subscription, StorageError>;
    /// List subscriptions.
    async fn list_subscriptions(
        &self,
        query: &SubscriptionQuery,
    ) -> Result<Vec<Subscription>, StorageError>;

    /// Replace a subscription.
    async fn update_subscription(
        &self,
        id: &ObjectId,
        request: SubscriptionRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription, StorageError>;
    /// Delete a subscription.
    async fn delete_subscription(
        &self,
        id: &ObjectId,
        fanout: &Fanout,
    ) -> Result<Subscription, StorageError>;

    // -- vens --------------------------------------------------------------
    /// Create a VEN.
    async fn create_ven(&self, ven: Ven, fanout: &Fanout) -> Result<Ven, StorageError>;
    /// Fetch a VEN.
    async fn get_ven(&self, id: &ObjectId) -> Result<Ven, StorageError>;
    /// Fetch the VEN belonging to a client.
    async fn get_ven_by_client(&self, client_id: &ClientId) -> Result<Option<Ven>, StorageError>;
    /// List VENs.
    async fn list_vens(&self, query: &VenQuery) -> Result<Vec<Ven>, StorageError>;
    /// Update a VEN.
    async fn update_ven(
        &self,
        id: &ObjectId,
        update: VenUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Ven, StorageError>;
    /// Delete a VEN and its resources.
    async fn delete_ven(&self, id: &ObjectId, fanout: &Fanout) -> Result<Ven, StorageError>;

    // -- resources ---------------------------------------------------------
    /// Create a resource. Its `clientID` becomes its VEN's owner, whatever `resource` says: the
    /// VEN may have changed hands since the caller looked.
    async fn create_resource(
        &self,
        resource: Resource,
        fanout: &Fanout,
    ) -> Result<Resource, StorageError>;
    /// Fetch a resource.
    async fn get_resource(&self, id: &ObjectId) -> Result<Resource, StorageError>;
    /// List resources.
    async fn list_resources(&self, query: &ResourceQuery) -> Result<Vec<Resource>, StorageError>;
    /// Update a resource. Its `clientID` becomes its VEN's owner, as in a creation.
    async fn update_resource(
        &self,
        id: &ObjectId,
        update: ResourceUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Resource, StorageError>;
    /// Delete a resource.
    async fn delete_resource(
        &self,
        id: &ObjectId,
        fanout: &Fanout,
    ) -> Result<Resource, StorageError>;

    // -- privacy support ---------------------------------------------------
    /// The targets granted to a client, being the union of its VEN's and its resources' targets.
    async fn grant_for(&self, client_id: &ClientId) -> Result<Grant, StorageError>;

    // -- outbox ------------------------------------------------------------
    /// Queue deliveries that belong to no write. Writes queue their own.
    async fn enqueue(
        &self,
        deliveries: Vec<crate::vtn::notify::Delivery>,
        now: Timestamp,
    ) -> Result<(), StorageError>;

    /// Take entries that are due, leasing them so no other dispatcher takes them.
    ///
    /// Three things keep an entry back besides the [`Claim`]'s own bounds: another dispatcher holds
    /// it; for the same object and destination an earlier entry waits or any is held; its client already
    /// has [`Claim::per_client`] in flight. Among the rest every client gets a turn before any
    /// client gets a second one, oldest first — so one client's backlog delays that client.
    ///
    /// An entry whose lease runs out becomes due again, so a dispatcher that dies costs time and an
    /// occasional repeat, never a notification: delivery is at-least-once. An entry that cannot be
    /// read back is abandoned with the reason, not returned, and does not hold up the others.
    async fn claim_due(&self, claim: &Claim<'_>) -> Result<Vec<Queued>, StorageError>;

    /// Record a successful delivery, removing the entry. `false` if `owner` no longer holds it.
    ///
    /// Entries it overtook — earlier ones for the same object and destination, abandoned or revived
    /// meanwhile — go too. The receiver has newer news, and sending them would take it back.
    async fn complete(&self, id: OutboxId, owner: &str) -> Result<bool, StorageError>;

    /// Record a failure: schedule another attempt, or abandon the entry if its attempts are
    /// exhausted or the failure was permanent — a `400` is not going to become a `200`.
    async fn record_failure(
        &self,
        id: OutboxId,
        owner: &str,
        failure: &crate::vtn::notify::DeliveryFailure,
        now: Timestamp,
        policy: &RetryPolicy,
    ) -> Result<FailureOutcome, StorageError>;

    /// Drop WebSocket frames queued before `before` that nobody holds. Returns how many.
    ///
    /// A frame is claimed only by the instance holding its client's socket, so one for an absent
    /// client would wait for ever. There is no replay: the client re-reads when it connects.
    async fn expire_frames(&self, before: Timestamp) -> Result<u64, StorageError>;

    /// Wait until there may be outbox work, or until `timeout` elapses.
    ///
    /// The default sleeps, which is polling: a backend with no way to be told about a write can
    /// only look again. Postgres overrides it with `LISTEN`/`NOTIFY`, so a dispatcher wakes when a
    /// write commits rather than when the timer says so.
    ///
    /// Waking early is always allowed; the dispatcher simply finds nothing. Never waking is not,
    /// which is why the timeout is a bound and not a hint.
    async fn await_outbox(&self, timeout: core::time::Duration) {
        tokio::time::sleep(timeout).await;
    }

    /// What the queue looks like right now.
    async fn outbox_stats(&self, now: Timestamp) -> Result<OutboxStats, StorageError>;

    /// The entries that were given up on, newest first.
    ///
    /// The counterpart of `dead` in [`OutboxStats`]: the count says something is wrong, this says
    /// what. Serves `GET /admin/outbox`.
    async fn dead_letters(&self, limit: usize) -> Result<Vec<DeadLetter>, StorageError>;

    /// Make every abandoned entry due again, returning how many were revived.
    ///
    /// What an operator does after fixing the endpoint that was refusing them. The attempt counter
    /// is reset, because the attempts that were spent were spent against a broken receiver and
    /// counting them against a working one would abandon the entry again immediately.
    async fn revive_dead(&self, now: Timestamp) -> Result<u64, StorageError>;

    /// Delete up to `limit` abandoned entries queued before `before`, oldest first.
    async fn purge_dead_letters(
        &self,
        before: Timestamp,
        limit: usize,
    ) -> Result<u64, StorageError>;

    // -- the subscriber circuit breaker ------------------------------------
    /// Record what happened to a notification bound for a subscription.
    ///
    /// `abandoned` is the only outcome that counts against a subscriber: a retry is still in
    /// flight, and a delivery that eventually succeeded is a subscriber that works. A success
    /// clears the row, so "healthy" is the absence of state rather than a value. Only the count of
    /// dropped notifications survives it, until [`Storage::clear_subscriber_health`].
    ///
    /// Returns `true` when this outcome *opened* the breaker, so the dispatcher can say so once
    /// rather than on every subsequent abandonment. A subscription that no longer exists has no
    /// health to record.
    async fn note_delivery(
        &self,
        subscription: &ObjectId,
        abandoned: bool,
        now: Timestamp,
        policy: &BreakerPolicy,
        error: Option<&str>,
    ) -> Result<bool, StorageError>;

    /// Every subscription with a delivery failure against it, worst first.
    ///
    /// Serves `GET /admin/subscribers`, where the ones that are merely failing matter as much as
    /// the ones already cut off. In a working VTN that is no rows at all.
    async fn subscriber_health(&self) -> Result<Vec<SubscriberHealth>, StorageError>;

    /// Forget every recorded failure, closing every breaker. Returns how many were cleared.
    ///
    /// The other half of `POST /admin/outbox/retry`: reviving the dead letters without closing the
    /// breaker that stopped new ones being queued would revive a backlog and then immediately stop
    /// adding to it, which is half a recovery.
    async fn clear_subscriber_health(&self) -> Result<u64, StorageError>;

    // -- retention ----------------------------------------------------------

    /// Delete up to `limit` reports created strictly before `before`. Returns how many went.
    ///
    /// **Oldest first**, so a bounded sweep reaches the far end rather than removing an arbitrary
    /// `limit` for ever, and **bounded**, so a first pass over a year of data is many small
    /// transactions rather than one long lock.
    ///
    /// It queues no notification: expiry is the VTN's own housekeeping, and OpenADR has no way to
    /// say "a report you filed has been forgotten". See [`crate::vtn::retention`] `[D-113]`.
    async fn purge_reports(&self, before: Timestamp, limit: usize) -> Result<u64, StorageError>;

    /// How many reports exist, and how old the oldest is. For `GET /health`.
    async fn report_stats(&self, now: Timestamp) -> Result<ReportStats, StorageError>;
}

/// What the report table looks like right now.
///
/// The two numbers an operator needs to decide whether retention is configured correctly: how much
/// is there, and how far back it goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportStats {
    /// Reports stored, counted up to [`COUNT_CEILING`].
    pub count: u64,
    /// Age in seconds of the oldest one.
    pub oldest_seconds: Option<i64>,
}

/// A shared handle to a storage backend.
pub type SharedStorage = Arc<dyn Storage>;

/// When an event is in force, resolved as it is written. The API refuses an event whose intervals
/// cannot be resolved; one that got here another way counts as active.
pub(crate) fn activity(event: &EventRequest, now: Timestamp) -> Activity {
    Activity::of(event, now).unwrap_or(Activity::Always)
}

/// The `modificationDateTime` an update that changed something is stamped with: `now`, or one
/// second past the previous stamp if `now` has not got there yet.
///
/// The wire carries whole seconds `[CL API-04]`, so two writes inside one second would otherwise
/// share a stamp and a client polling on it would never see the second. Strictly advancing costs,
/// under a burst of updates to one object, a stamp up to that many seconds ahead of the clock —
/// and buys "a changed object has a changed stamp" without exception.
fn advanced(
    previous: crate::model::Timestamp,
    now: crate::model::Timestamp,
) -> crate::model::Timestamp {
    match previous.checked_add_seconds(1) {
        Ok(next) if next > now => next,
        _ => now,
    }
}

/// The stamp an update leaves behind: [`advanced`] if it changed something, and otherwise the one
/// that was there. A `PUT` that changes nothing must not move it, or a client polling on it sees a
/// change that did not happen.
pub(crate) fn restamped(
    previous: crate::model::Timestamp,
    unchanged: bool,
    now: crate::model::Timestamp,
) -> crate::model::Timestamp {
    if unchanged {
        previous
    } else {
        advanced(previous, now)
    }
}
