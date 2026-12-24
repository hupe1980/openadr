//! The OpenADR 3 (1.1.0) wire model.
//!
//! Types here mirror the Alliance's OpenAPI document, with three deliberate departures:
//!
//! 1. **Invariants are parsed, not checked later.** Identifiers, payload types and durations are
//!    newtypes that cannot hold an illegal value ([`ids`], [`time`], [`values`]).
//! 2. **Sentinels are lifted into the type system.** `P9999Y` and `0001-01-01` become
//!    [`Duration::Forever`] and [`StartTime::Now`] instead of lurking inside a timestamp.
//! 3. **Request and response bodies are distinct types.** A client cannot name `id` or
//!    `createdDateTime` in a `POST`, because those fields do not exist on the request type.
//!
//! Everything is `no_std` + `alloc` compatible.
//!
//! Where the specification is ambiguous and this model had to choose, the choice is recorded at
//! <https://hupe1980.github.io/openadr/docs/spec-notes/>.

use serde::{Deserialize, Deserializer};

pub mod adapt;
pub mod auth;
pub mod ids;
pub mod notification;
pub mod notifier;
pub mod objects;
pub mod problem;
pub mod time;
pub mod values;

pub use auth::{
    AuthServerInfo, ClientCredentialRequest, ClientCredentialResponse, OAuthError, OAuthErrorKind,
};
pub use ids::{
    ClientId, ClientName, IdentifierError, ObjectId, PrivateString, ProgramName, ResourceName,
    Target, VenName,
};
pub use notification::Notification;
pub use notifier::{
    MqttAuthentication, MqttNotifierBinding, MqttUploadRequest, NotifierTopics, NotifiersResponse,
    Serialization, TopicsResponse, UploadOperation,
};
pub use objects::{
    ConditionError, Conditions, CurveUnits, Event, EventPayloadDescriptor, EventRequest, Interval,
    IntervalPeriod, Mechanism, ObjectMetadata, ObjectOperation, ObjectType, Operation,
    PayloadDescription, Priority, Program, ProgramDescription, ProgramRequest, Report,
    ReportDescriptor, ReportIntervals, ReportPayloadDescriptor, ReportRequest, ReportResource,
    Resource, ResourceRequest, Subscription, SubscriptionRequest, Targeting, UnknownObjectType,
    Ven, VenRequest, find_descriptor, resolve_payload_type,
};
pub use problem::Problem;
pub use time::{
    Duration, FiniteDuration, SCHEMA_DURATION_PATTERN, StartTime, TimeError, Timestamp,
};
pub use values::{PayloadType, Point, ReadingType, Unit, Value, ValuesMap};

/// The exact decimal [`Value::Number`] and [`Point`] hold, re-exported so a payload needs no
/// `rust_decimal` dependency of its own.
pub use rust_decimal::Decimal;

/// The page size `limit` defaults to, and the least a VTN must be willing to serve
/// `[CL API-16; Def §Pagination]`.
///
/// One number for three layers: the VTN's default and its cap (a VTN *may* serve more; this one
/// serves exactly this, so a client that asks for more gets this many and a `next` link rather than
/// a `400`), the client's page size, and the VEN runtime's.
///
/// What ends a walk is the absence of a `Link: rel="next"`, never a short page `[CL API-15]`.
pub const MAX_PAGE_LIMIT: usize = 50;

/// Deserialize `null` as the type's default instead of failing.
///
/// The specification marks almost every optional array `nullable: true, default: null`, so a
/// conformant peer may send `"targets": null` where we model an empty `Vec`. Accepting that is
/// required for interoperability; emitting it is not, so we skip empty collections on the way out.
pub(crate) fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// The most strings a `targets` list, or lists a `nestedTargets`, may carry `[CL API-14]`.
pub const MAX_TARGETS: usize = 128;

/// A `targets` list as 1.1.0 bounds it: `null` reads as empty (the specification's own matching
/// pseudocode treats the two alike, `[Def §Targeted Objects]`) and more than [`MAX_TARGETS`] is a
/// `400` `[CL API-14, DEF-01]`.
pub(crate) fn bounded_targets<'de, D>(d: D) -> Result<alloc::vec::Vec<Target>, D::Error>
where
    D: Deserializer<'de>,
{
    let targets: alloc::vec::Vec<Target> = null_as_default(d)?;
    if targets.len() > MAX_TARGETS {
        return Err(serde::de::Error::invalid_length(
            targets.len(),
            &"at most 128 targets [CL API-14]",
        ));
    }
    Ok(targets)
}

/// A `nestedTargets` list `[Def §Targeted Objects]`: at most [`MAX_TARGETS`] lists, each of one to
/// [`MAX_TARGETS`] strings. An empty inner list would match every VEN — "every string of the list
/// is granted" is vacuously true — so the schema's `minItems: 1` is a privacy rule, not a nicety.
pub(crate) fn nested_targets<'de, D>(
    d: D,
) -> Result<alloc::vec::Vec<alloc::vec::Vec<Target>>, D::Error>
where
    D: Deserializer<'de>,
{
    let lists: alloc::vec::Vec<alloc::vec::Vec<Target>> = null_as_default(d)?;
    if lists.len() > MAX_TARGETS {
        return Err(serde::de::Error::invalid_length(
            lists.len(),
            &"at most 128 nested target lists [CL API-14]",
        ));
    }
    for list in &lists {
        if list.is_empty() || list.len() > MAX_TARGETS {
            return Err(serde::de::Error::invalid_length(
                list.len(),
                &"a nested target list of 1 to 128 targets [CL API-14]",
            ));
        }
    }
    Ok(lists)
}

/// An optional string the 1.1.0 document bounds by length, counted in characters
/// `[CL DEF-01, API-04]`.
pub(crate) fn bounded_string<'de, D, const MIN: usize, const MAX: usize>(
    d: D,
) -> Result<Option<alloc::string::String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<alloc::string::String>::deserialize(d)?;
    if let Some(v) = &value {
        let len = v.chars().count();
        if !(MIN..=MAX).contains(&len) {
            return Err(serde::de::Error::invalid_length(
                len,
                &LengthBound(MIN, MAX),
            ));
        }
    }
    Ok(value)
}

/// [`bounded_string`] for a required property.
pub(crate) fn required_string<'de, D, const MIN: usize, const MAX: usize>(
    d: D,
) -> Result<alloc::string::String, D::Error>
where
    D: Deserializer<'de>,
{
    bounded_string::<D, MIN, MAX>(d)?.ok_or_else(|| {
        serde::de::Error::invalid_type(serde::de::Unexpected::Unit, &LengthBound(MIN, MAX))
    })
}

/// An optional object whose own properties are all optional. A derived struct also reads from an
/// array, so `[]` would become an object with nothing set.
pub(crate) fn optional_object<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(core::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = Option<T>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an object or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Some)
        }
    }
    d.deserialize_any(Object(core::marker::PhantomData))
}

struct LengthBound(usize, usize);

impl serde::de::Expected for LengthBound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} to {} characters [CL DEF-01, API-04]", self.0, self.1)
    }
}

/// `confidence`: an integer percentage, `0..=100` `[API reportPayloadDescriptor]`. A `u8` alone
/// admits 101 to 255.
pub(crate) fn percent<'de, D>(d: D) -> Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<u8>::deserialize(d)?;
    if let Some(v) = value
        && v > 100
    {
        return Err(serde::de::Error::invalid_value(
            serde::de::Unexpected::Unsigned(u64::from(v)),
            &"a confidence of 0 to 100",
        ));
    }
    Ok(value)
}
