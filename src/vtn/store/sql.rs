//! Encoding shared by the SQL backends.
//!
//! Small, but deliberately in one place. `stamp` in particular decides whether text ordering means
//! chronological ordering, and two copies of it are two chances for one to drift — which would
//! reorder pages on one backend and not the other, silently, in a way the conformance suite would
//! catch only if it happened to be the backend under test.

use crate::core::TargetFilter;
use crate::model::{ObjectId, ObjectType, SubscriptionRequest, Target, Targeting, Timestamp};
use crate::vtn::notify::Route;

use super::{Sealer, StorageError};

/// The nullable outbox columns a [`Route`] occupies.
///
/// The columns predate the type and are kept, because they are what an operator greps. The
/// invariant they cannot express — that exactly one route is present — lives in `Route`, so it is
/// asserted once here rather than assumed at every read.
/// The four nullable columns, in the order the `outbox` table declares them: `callback_url`,
/// `bearer_token`, `topic`, `socket_client`.
pub(crate) type RouteColumns = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub(crate) fn route_columns(route: &Route, sealer: &Sealer) -> Result<RouteColumns, StorageError> {
    Ok(match route {
        Route::Webhook {
            callback_url,
            bearer_token,
        } => (
            Some(callback_url.clone()),
            // The outbox is the second place a subscriber's credential lands on disk. The
            // subscription row is the first; both are sealed, or neither guarantee is one.
            sealer.seal_opt(bearer_token.as_deref())?,
            None,
            None,
        ),
        Route::Topic { topic } => (None, None, Some(topic.clone()), None),
        Route::Socket { client_id } => (None, None, None, Some(client_id.to_string())),
    })
}

/// Rebuild a [`Route`] from those columns.
///
/// A row that names neither is a corrupt row, and it is reported as such: silently dropping it
/// would remove a notification from the queue with nothing anywhere saying so.
pub(crate) fn route_from_columns(
    callback_url: Option<String>,
    bearer_token: Option<String>,
    topic: Option<String>,
    socket_client: Option<String>,
    sealer: &Sealer,
) -> Result<Route, StorageError> {
    match (callback_url, topic, socket_client) {
        (Some(callback_url), None, None) => Ok(Route::Webhook {
            callback_url,
            bearer_token: sealer.unseal_opt(bearer_token)?,
        }),
        (None, Some(topic), None) => Ok(Route::Topic { topic }),
        (None, None, Some(client)) => Ok(Route::Socket {
            client_id: crate::model::ClientId::new(client)
                .map_err(|e| StorageError::Unavailable(e.to_string()))?,
        }),
        (callback_url, topic, socket_client) => Err(StorageError::Unavailable(format!(
            "outbox row names {} route(s); exactly one is required",
            usize::from(callback_url.is_some())
                + usize::from(topic.is_some())
                + usize::from(socket_client.is_some())
        ))),
    }
}

/// What a dead letter was headed for, for an operator's listing.
pub(crate) fn destination(
    callback_url: Option<String>,
    topic: Option<String>,
    socket_client: Option<String>,
) -> String {
    callback_url
        .or(topic)
        .or(socket_client.map(|c| format!("websocket:{c}")))
        .unwrap_or_default()
}

/// Serialise a subscription's document column, with its borrowed credentials sealed.
///
/// A subscription is the one object that carries somebody else's secret, so it is the one object
/// with its own pair of these. Everything else goes through [`encode`] unchanged.
pub(crate) fn encode_subscription(
    request: &SubscriptionRequest,
    sealer: &Sealer,
) -> Result<String, StorageError> {
    if !sealer.is_sealing() {
        return encode(request);
    }
    let mut sealed = request.clone();
    for operation in &mut sealed.object_operations {
        operation.bearer_token = sealer.seal_opt(operation.bearer_token.as_deref())?;
    }
    encode(&sealed)
}

/// Read one back, unsealing what [`encode_subscription`] sealed.
pub(crate) fn decode_subscription(
    raw: &str,
    sealer: &Sealer,
) -> Result<SubscriptionRequest, StorageError> {
    let mut request: SubscriptionRequest = decode(raw)?;
    for operation in &mut request.object_operations {
        operation.bearer_token = sealer.unseal_opt(operation.bearer_token.take())?;
    }
    Ok(request)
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

/// When a cut-off subscriber's next probe is allowed, as a stored timestamp.
///
/// `None` only if the cooldown cannot be added to `now`, which needs a clock at the end of the
/// representable range. A row with no `retry_at` reads as *closed*, which is the safe fallback: it
/// costs deliveries rather than losing them.
pub(crate) fn cooldown_end(
    now: Timestamp,
    policy: &super::BreakerPolicy,
) -> Option<crate::std_shim::String> {
    now.checked_add(core::time::Duration::from_secs(policy.cooldown.as_secs()))
        .ok()
        .map(stamp)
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

/// How a backend writes "this column is (not) one of these targets", and remembers the list to bind.
///
/// The only thing the two SQL backends do differently in the privacy predicate. SQLite spells it
/// `IN (?, ?, …)` with a bind per target; Postgres `= ANY($n)` with one array bind, so a VEN
/// granted two hundred targets is one bind and one plan rather than two hundred of each.
pub(crate) trait Binder {
    /// `column IN list`, or `column NOT IN list` when `negate`. `list` is never empty.
    ///
    /// Called in the order the fragments appear in the finished SQL text: a positional binder
    /// (SQLite's `?`) depends on it.
    fn member(&mut self, column: &str, list: &[Target], negate: bool) -> String;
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

/// Render [`TargetFilter`] as a predicate over `alias`, for one object type.
///
/// One rendering for both SQL backends, so the meaning of each shape is written once here and once
/// in [`TargetFilter::admits`] — and the storage suite holds every backend to the latter.
pub(crate) fn target_predicate(
    filter: &TargetFilter,
    object_type: ObjectType,
    alias: &str,
    binder: &mut impl Binder,
) -> String {
    let ty = object_type.as_str();
    let untargeted = format!(
        "NOT EXISTS (SELECT 1 FROM object_target t \
         WHERE t.object_id = {alias}.id AND t.object_type = '{ty}')"
    );
    match filter {
        TargetFilter::Any => "1 = 1".into(),
        TargetFilter::Granted(granted) if granted.is_empty() => untargeted,
        TargetFilter::Granted(granted) => format!(
            "({untargeted} OR {} OR {})",
            plain_in(alias, ty, granted, binder),
            whole_list(alias, ty, granted, None, binder)
        ),
        TargetFilter::Carries(wanted) if wanted.is_empty() => "1 = 0".into(),
        TargetFilter::Carries(wanted) => format!(
            "EXISTS (SELECT 1 FROM object_target t \
             WHERE t.object_id = {alias}.id AND t.object_type = '{ty}' AND {})",
            binder.member("t.target", wanted, false)
        ),
        TargetFilter::GrantedCarries { granted, wanted }
            if granted.is_empty() || wanted.is_empty() =>
        {
            "1 = 0".into()
        }
        TargetFilter::GrantedCarries { granted, wanted } => {
            let both: Vec<Target> = wanted
                .iter()
                .filter(|t| granted.contains(t))
                .cloned()
                .collect();
            // Render in text order: SQLite's `?` binds by position, so a clause rendered after the
            // one that follows it in the SQL would take the other's values.
            if both.is_empty() {
                whole_list(alias, ty, granted, Some(wanted), binder)
            } else {
                let plain = plain_in(alias, ty, &both, binder);
                let nested = whole_list(alias, ty, granted, Some(wanted), binder);
                format!("({plain} OR {nested})")
            }
        }
    }
}

/// A `targets` string of the object is one of `list`.
fn plain_in(alias: &str, ty: &str, list: &[Target], binder: &mut impl Binder) -> String {
    format!(
        "EXISTS (SELECT 1 FROM object_target t \
         WHERE t.object_id = {alias}.id AND t.object_type = '{ty}' AND t.list = {PLAIN} AND {})",
        binder.member("t.target", list, false)
    )
}

/// One of the object's `nestedTargets` lists is wholly within `granted` — and, given `wanted`,
/// holds one of those. "Wholly within" is "no string of the list outside the grant", which is the
/// `NOT EXISTS` an SQL engine can answer from the index.
fn whole_list(
    alias: &str,
    ty: &str,
    granted: &[Target],
    wanted: Option<&[Target]>,
    binder: &mut impl Binder,
) -> String {
    let carrying = match wanted {
        Some(w) => format!(" AND {}", binder.member("n.target", w, false)),
        None => String::new(),
    };
    format!(
        "EXISTS (SELECT 1 FROM object_target n \
         WHERE n.object_id = {alias}.id AND n.object_type = '{ty}' AND n.list >= 0{carrying} \
         AND NOT EXISTS (SELECT 1 FROM object_target m \
         WHERE m.object_id = n.object_id AND m.object_type = n.object_type \
         AND m.list = n.list AND {}))",
        binder.member("m.target", granted, true)
    )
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
