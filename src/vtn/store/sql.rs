//! Encoding shared by the SQL backends.
//!
//! Small, but deliberately in one place. `stamp` in particular decides whether text ordering means
//! chronological ordering, and two copies of it are two chances for one to drift — which would
//! reorder pages on one backend and not the other, silently, in a way the conformance suite would
//! catch only if it happened to be the backend under test.

use aws_lc_rs::digest;

use crate::core::Activity;
use crate::model::{
    ClientId, EventRequest, ObjectId, ObjectType, SubscriptionRequest, Target, Targeting, Timestamp,
};
use crate::vtn::notify::{Channel, Delivery, Route};

use super::{Sealer, StorageError};

/// The schema, once for both databases.
///
/// Applied on connect. The project is pre-release and the schema is authoritative rather than
/// historical: there are no migrations to run, and a change here is a change to the file format.
///
/// `@text`, `@int`, `@serial` and `@table` are where the two spell a thing differently; see
/// [`schema`]. Timestamps are text on both, fixed-width by [`stamp`], so they order bytewise.
const SCHEMA: &str = r#"
-- What shape these tables are. One row, checked at start-up: `CREATE TABLE IF NOT EXISTS` adds a
-- missing table and never alters a present one, so without this a schema change half-applies in
-- silence. See `SCHEMA_VERSION`.
CREATE TABLE IF NOT EXISTS schema_version (
    only_row @int PRIMARY KEY CHECK (only_row = 1),
    version  @int NOT NULL
)@table;

-- Every collection is walked in (created_at, id) order, so each has that index: a page is a range
-- scan that stops, not a sort of the table.
CREATE TABLE IF NOT EXISTS program (
    id            @text PRIMARY KEY,
    created_at    @text NOT NULL,
    modified_at   @text NOT NULL,
    program_name  @text NOT NULL UNIQUE,
    doc           @text NOT NULL
)@table;
CREATE INDEX IF NOT EXISTS program_order ON program(created_at, id);

CREATE TABLE IF NOT EXISTS event (
    id           @text PRIMARY KEY,
    created_at   @text NOT NULL,
    modified_at  @text NOT NULL,
    program_id   @text NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    -- The window the event is live over, resolved once at write time, so `?active=` is a
    -- comparison of two columns rather than an interval expansion per event per request.
    -- NULL active_from means "nothing to elapse"; NULL active_to means "never ends".
    active_from  @text,
    active_to    @text,
    doc          @text NOT NULL
)@table;
CREATE INDEX IF NOT EXISTS event_order ON event(created_at, id);
CREATE INDEX IF NOT EXISTS event_program ON event(program_id, created_at, id);

CREATE TABLE IF NOT EXISTS report (
    id           @text PRIMARY KEY,
    created_at   @text NOT NULL,
    modified_at  @text NOT NULL,
    event_id     @text NOT NULL REFERENCES event(id) ON DELETE CASCADE,
    client_id    @text NOT NULL,
    client_name  @text NOT NULL,
    doc          @text NOT NULL
)@table;
-- Also what retention sweeps along, oldest first.
CREATE INDEX IF NOT EXISTS report_order ON report(created_at, id);
CREATE INDEX IF NOT EXISTS report_client ON report(client_id, created_at, id);
CREATE INDEX IF NOT EXISTS report_event ON report(event_id, created_at, id);

CREATE TABLE IF NOT EXISTS subscription (
    id           @text PRIMARY KEY,
    created_at   @text NOT NULL,
    modified_at  @text NOT NULL,
    client_id    @text NOT NULL,
    -- 'BL' or 'VEN'. The fan-out has no credential to ask, and a business-logic subscriber
    -- evaluated as a VEN with an empty grant is told about no targeted object at all.
    owner_kind   @text NOT NULL,
    client_name  @text NOT NULL,
    program_id   @text REFERENCES program(id) ON DELETE CASCADE,
    doc          @text NOT NULL
)@table;
CREATE INDEX IF NOT EXISTS subscription_order ON subscription(created_at, id);
CREATE INDEX IF NOT EXISTS subscription_client ON subscription(client_id, created_at, id);
CREATE INDEX IF NOT EXISTS subscription_program ON subscription(program_id);

-- Which object types a subscription watches. Leads with the type, because the fan-out of every
-- write asks "who watches this" and the answer is usually nobody (D-116).
CREATE TABLE IF NOT EXISTS subscription_object (
    object_type     @text NOT NULL,
    subscription_id @text NOT NULL REFERENCES subscription(id) ON DELETE CASCADE,
    PRIMARY KEY (object_type, subscription_id)
)@table;
CREATE INDEX IF NOT EXISTS subscription_object_owner ON subscription_object(subscription_id);

CREATE TABLE IF NOT EXISTS ven (
    id           @text PRIMARY KEY,
    created_at   @text NOT NULL,
    modified_at  @text NOT NULL,
    client_id    @text NOT NULL UNIQUE,
    ven_name     @text NOT NULL UNIQUE,
    doc          @text NOT NULL
)@table;
CREATE INDEX IF NOT EXISTS ven_order ON ven(created_at, id);

CREATE TABLE IF NOT EXISTS resource (
    id             @text PRIMARY KEY,
    created_at     @text NOT NULL,
    modified_at    @text NOT NULL,
    ven_id         @text NOT NULL REFERENCES ven(id) ON DELETE CASCADE,
    resource_name  @text NOT NULL,
    doc            @text NOT NULL,
    UNIQUE (ven_id, resource_name)
)@table;
CREATE INDEX IF NOT EXISTS resource_order ON resource(created_at, id);

-- Targets for every kind of object that carries them, in one table so the privacy predicate is one
-- join whatever it is filtering. `list` is -1 for a `targets` string and the index of its list for
-- a `nestedTargets` string.
CREATE TABLE IF NOT EXISTS object_target (
    object_id    @text NOT NULL,
    object_type  @text NOT NULL,
    list         @int NOT NULL,
    target       @text NOT NULL,
    PRIMARY KEY (object_id, object_type, list, target)
)@table;

-- The subscriber circuit breaker. Only the unhealthy have a row, so the table's size is the size
-- of the problem and a working VTN reads nothing here.
CREATE TABLE IF NOT EXISTS subscriber_health (
    subscription_id      @text PRIMARY KEY REFERENCES subscription(id) ON DELETE CASCADE,
    consecutive_failures @int NOT NULL DEFAULT 0,
    -- When the breaker last opened, and when one probe will be let through. NULL means closed.
    cut_off_since        @text,
    retry_at             @text,
    last_error           @text,
    -- Notifications not queued because too many were already waiting.
    dropped              @int NOT NULL DEFAULT 0
)@table;

-- The transactional outbox. One row per (change, recipient), written in the same transaction as the
-- change itself, so a notification cannot be lost to a crash between the two.
CREATE TABLE IF NOT EXISTS outbox (
    id               @serial,
    enqueued_at      @text NOT NULL,
    subscription_id  @text,
    -- Whose concurrency this row counts against: the subscriber's clientID, or '' for the broker.
    party            @text NOT NULL,
    channel          @text NOT NULL,
    -- A callback URL, a topic, or a clientID, by channel.
    destination      @text NOT NULL,
    bearer_token     @text,
    -- Hash of (channel, destination, object). Rows that share it are delivered in id order.
    lane             @int NOT NULL,
    -- What the notification is about, for an operator looking at a stuck or abandoned row.
    object_type      @text NOT NULL,
    object_id        @text NOT NULL,
    notification     @text NOT NULL,
    attempts         @int NOT NULL DEFAULT 0,
    -- NULL means abandoned: it will not be tried again.
    next_attempt_at  @text,
    -- Who is delivering it, and until when, in milliseconds on the database's clock: several VTN
    -- instances compare this, and their own clocks need not agree.
    lease_until      @int,
    lease_owner      @text,
    last_error       @text
)@table;
-- What is due. Partial, so abandoned rows cost the dispatcher nothing.
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(channel, next_attempt_at, id)
    WHERE next_attempt_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox(id) WHERE next_attempt_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS outbox_dead ON outbox(id) WHERE next_attempt_at IS NULL;
CREATE INDEX IF NOT EXISTS outbox_held ON outbox(party) WHERE lease_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS outbox_lane ON outbox(lane, id);
CREATE INDEX IF NOT EXISTS outbox_subscription ON outbox(subscription_id, next_attempt_at);
"#;

/// [`SCHEMA`] in one database's spelling.
pub(crate) fn schema(text: &str, int: &str, serial: &str, table: &str) -> String {
    SCHEMA
        .replace("@text", text)
        .replace("@int", int)
        .replace("@serial", serial)
        .replace("@table", table)
}

/// How a channel is written in the `channel` column.
pub(crate) fn channel(name: &str) -> Result<Channel, StorageError> {
    Channel::ALL
        .into_iter()
        .find(|c| c.to_string() == name)
        .ok_or_else(|| StorageError::Unavailable(format!("unknown channel {name:?}")))
}

/// One `outbox` row, as both databases insert it.
pub(crate) struct NewEntry {
    pub(crate) subscription_id: Option<String>,
    /// `None` for a webhook: the backend fills in the subscription's `clientID`.
    pub(crate) party: Option<String>,
    pub(crate) channel: String,
    pub(crate) destination: String,
    pub(crate) bearer_token: Option<String>,
    pub(crate) lane: i64,
    pub(crate) object_type: &'static str,
    pub(crate) object_id: String,
    pub(crate) notification: String,
}

impl NewEntry {
    pub(crate) fn new(delivery: &Delivery, sealer: &Sealer) -> Result<Self, StorageError> {
        let object = &delivery.notification.object;
        let route = &delivery.route;
        let channel = route.channel().to_string();
        let subscription_id = delivery.subscription_id.as_ref().map(ToString::to_string);

        let mut hash = digest::Context::new(&digest::SHA256);
        for part in [
            channel.as_str(),
            route.line(),
            object.object_type().as_str(),
            object.id().as_str(),
        ] {
            hash.update(&(part.len() as u64).to_le_bytes());
            hash.update(part.as_bytes());
        }
        let hash = hash.finish();
        let mut lane = [0; 8];
        lane.copy_from_slice(&hash.as_ref()[..8]);

        Ok(Self {
            party: match route {
                Route::Webhook { .. } => None,
                Route::Topic { .. } => Some(String::new()),
                Route::Socket { client_id } => Some(client_id.to_string()),
            },
            destination: route.destination().to_string(),
            bearer_token: route
                .bearer_token()
                .map(|token| sealer.seal(token, subscription_id.as_deref().unwrap_or_default()))
                .transpose()?,
            lane: i64::from_le_bytes(lane),
            object_type: object.object_type().as_str(),
            object_id: object.id().to_string(),
            notification: encode(&delivery.notification)?,
            channel,
            subscription_id,
        })
    }
}

/// Rebuild a [`Route`] from its columns.
pub(crate) fn route(
    channel: Channel,
    destination: String,
    bearer_token: Option<String>,
    subscription_id: Option<&str>,
    sealer: &Sealer,
) -> Result<Route, StorageError> {
    Ok(match channel {
        Channel::Webhook => Route::Webhook {
            callback_url: destination,
            bearer_token: bearer_token
                .map(|t| sealer.unseal(&t, subscription_id.unwrap_or_default()))
                .transpose()?,
        },
        Channel::Mqtt => Route::Topic { topic: destination },
        Channel::WebSocket => Route::Socket {
            client_id: client(&destination)?,
        },
    })
}

/// Serialise a subscription's document column, with its borrowed credentials sealed.
pub(crate) fn encode_subscription(
    request: &SubscriptionRequest,
    id: &ObjectId,
    sealer: &Sealer,
) -> Result<String, StorageError> {
    let mut sealed = request.clone();
    for operation in &mut sealed.object_operations {
        operation.bearer_token = operation
            .bearer_token
            .take()
            .map(|token| sealer.seal(&token, id.as_str()))
            .transpose()?;
    }
    encode(&sealed)
}

/// What to do about a credential that does not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unreadable {
    /// Fail: the caller is going to use the credential.
    Refuse,
    /// Leave it out and say so in the log: the caller is replacing, deleting or listing the
    /// subscription, and losing a key must not make that impossible.
    Omit,
}

/// Read one back, unsealing what [`encode_subscription`] sealed.
pub(crate) fn decode_subscription(
    raw: &str,
    id: &ObjectId,
    sealer: &Sealer,
    unreadable: Unreadable,
) -> Result<SubscriptionRequest, StorageError> {
    let mut request: SubscriptionRequest = decode(raw)?;
    for operation in &mut request.object_operations {
        let Some(stored) = operation.bearer_token.take() else {
            continue;
        };
        operation.bearer_token = match sealer.unseal(&stored, id.as_str()) {
            Ok(token) => Some(token),
            Err(e) if unreadable == Unreadable::Omit => {
                tracing::error!(subscription = %id, error = %e, "omitting an unreadable credential");
                None
            }
            Err(e) => return Err(e),
        };
    }
    Ok(request)
}

/// Read a `clientID` column.
pub(crate) fn client(raw: &str) -> Result<ClientId, StorageError> {
    ClientId::new(raw).map_err(|e| StorageError::Unavailable(e.to_string()))
}

/// Serialise an object's document column.
pub(crate) fn encode(value: &impl serde::Serialize) -> Result<String, StorageError> {
    serde_json::to_string(value).map_err(|e| StorageError::Unavailable(e.to_string()))
}

/// Read an object's document column back.
pub(crate) fn decode<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, StorageError> {
    serde_json::from_str(raw).map_err(|e| StorageError::Unavailable(e.to_string()))
}

/// Read a timestamp column.
pub(crate) fn time(raw: &str) -> Result<Timestamp, StorageError> {
    raw.parse()
        .map_err(|_| StorageError::Unavailable(format!("unreadable timestamp {raw:?}")))
}

/// An event's `active_from` and `active_to` columns.
///
/// Null means "nothing to elapse" and "never ends". A cancelled event ended before any query.
pub(crate) fn active_columns(
    event: &EventRequest,
    now: Timestamp,
) -> (Option<String>, Option<String>) {
    match super::activity(event, now) {
        Activity::Always => (None, None),
        Activity::Never => {
            let past = stamp(Timestamp::UNIX_EPOCH);
            (Some(past.clone()), Some(past))
        }
        Activity::Window { from, to } => (Some(stamp(from)), to.map(stamp)),
    }
}

/// Render a timestamp so that text ordering *is* chronological ordering.
///
/// Every timestamp column here is ordered and range-compared as text, so the rendering must be one
/// width. The wire form is whole seconds `[CL DEF-02, API-04]` and already is one:
/// `YYYY-MM-DDTHH:MM:SSZ`, twenty characters, and what is stored is what is served. The VTN stamps
/// whole seconds, so nothing is lost; an instant with a fraction is floored like `Display` floors
/// it.
pub(crate) fn stamp(t: Timestamp) -> String {
    t.floor_second()
        .0
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Read an identifier column.
pub(crate) fn id(raw: &str) -> Result<ObjectId, StorageError> {
    ObjectId::new(raw).map_err(|e| StorageError::Unavailable(e.to_string()))
}

/// The error for an object that is not there.
pub(crate) fn not_found(object_type: ObjectType, id: &ObjectId) -> StorageError {
    StorageError::NotFound {
        object_type,
        id: id.clone(),
    }
}

/// The `object_target` row layout: `list` is `-1` for a `targets` string and the index of its list
/// for a `nestedTargets` string.
pub(crate) const PLAIN: i64 = -1;

/// The rows `object_target` holds for an object's targeting, as `(list, target)`.
pub(crate) fn target_rows(targeting: Targeting<'_>) -> Vec<(i64, &Target)> {
    let plain = targeting.targets.iter().map(|t| (PLAIN, t));
    let nested = targeting
        .nested
        .iter()
        .enumerate()
        .flat_map(|(i, list)| list.iter().map(move |t| (i as i64, t)));
    plain.chain(nested).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_ordering_of_stamps_matches_chronological_ordering() {
        let mut stamps: Vec<Timestamp> = [
            "2026-01-01T00:00:00Z",
            "2025-12-31T23:59:59Z",
            "2026-01-01T00:00:01Z",
            "2026-01-01T01:00:00+02:00",
            "0001-01-01T00:00:00Z",
            "9999-12-30T21:59:59Z",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        stamps.sort();

        let mut rendered: Vec<String> = stamps.iter().copied().map(stamp).collect();
        let expected = rendered.clone();
        rendered.sort();
        assert_eq!(rendered, expected, "text order diverged from time order");

        // And every rendering is the same width, which is what makes that true.
        assert!(rendered.iter().all(|s| s.len() == 20));
    }

    #[test]
    fn a_stamp_round_trips_exactly() {
        for raw in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T02:00:00+02:00",
            "1970-01-01T00:00:00Z",
        ] {
            let t: Timestamp = raw.parse().unwrap();
            assert_eq!(time(&stamp(t)).unwrap(), t, "{raw} did not survive storage");
        }
    }
}
