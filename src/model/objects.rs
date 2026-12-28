//! The six addressable objects, their request bodies, and the pieces they share.
//!
//! Each object is VTN-provisioned metadata (`id`, timestamps, `objectType`) plus a separate
//! client-provided request type, so a request body cannot carry VTN-owned fields
//! `[Def §Object Metadata]` `[Def §POST and PUT]`.

use crate::std_shim::{String, Vec};
use core::{cmp::Ordering, fmt, str::FromStr};
use serde::{Deserialize, Serialize};

use super::{
    ids::{ClientId, ClientName, ObjectId, ProgramName, ResourceName, Target, VenName},
    time::{Duration, StartTime, Timestamp},
    values::{PayloadType, ReadingType, Unit, ValuesMap},
};

/// The kinds of object addressable through the API (`objectTypes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObjectType {
    /// A demand-response programme or tariff.
    Program,
    /// A demand-response event.
    Event,
    /// A report submitted by a VEN.
    Report,
    /// A webhook subscription.
    Subscription,
    /// A virtual end node.
    Ven,
    /// A device or system behind a VEN.
    Resource,
}

impl ObjectType {
    /// The wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            ObjectType::Program => "PROGRAM",
            ObjectType::Event => "EVENT",
            ObjectType::Report => "REPORT",
            ObjectType::Subscription => "SUBSCRIPTION",
            ObjectType::Ven => "VEN",
            ObjectType::Resource => "RESOURCE",
        }
    }

    /// The collection path segment, e.g. `programs`.
    pub const fn collection(self) -> &'static str {
        match self {
            ObjectType::Program => "programs",
            ObjectType::Event => "events",
            ObjectType::Report => "reports",
            ObjectType::Subscription => "subscriptions",
            ObjectType::Ven => "vens",
            ObjectType::Resource => "resources",
        }
    }

    /// Every variant, for iteration.
    pub const ALL: [ObjectType; 6] = [
        ObjectType::Program,
        ObjectType::Event,
        ObjectType::Report,
        ObjectType::Subscription,
        ObjectType::Ven,
        ObjectType::Resource,
    ];

    /// Every object type a write to this one may announce, cascaded deletes included (deleting a
    /// programme also removes its events, reports and scoped subscriptions). Always contains `self`.
    pub const fn announces(self) -> &'static [ObjectType] {
        match self {
            ObjectType::Program => &[
                ObjectType::Program,
                ObjectType::Event,
                ObjectType::Report,
                ObjectType::Subscription,
            ],
            ObjectType::Event => &[ObjectType::Event, ObjectType::Report],
            ObjectType::Ven => &[ObjectType::Ven, ObjectType::Resource],
            ObjectType::Report => &[ObjectType::Report],
            ObjectType::Subscription => &[ObjectType::Subscription],
            ObjectType::Resource => &[ObjectType::Resource],
        }
    }
}

impl fmt::Display for ObjectType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ObjectType {
    type Err = UnknownObjectType;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PROGRAM" => Ok(ObjectType::Program),
            "EVENT" => Ok(ObjectType::Event),
            "REPORT" => Ok(ObjectType::Report),
            "SUBSCRIPTION" => Ok(ObjectType::Subscription),
            "VEN" => Ok(ObjectType::Ven),
            "RESOURCE" => Ok(ObjectType::Resource),
            _ => Err(UnknownObjectType),
        }
    }
}

/// The string was not one of the six object types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown object type")]
pub struct UnknownObjectType;

/// Metadata the VTN provisions on every addressable object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMetadata {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// When the VTN created the object.
    pub created_date_time: Timestamp,
    /// When the VTN last modified the object.
    pub modification_date_time: Timestamp,
    /// Discriminator.
    pub object_type: ObjectType,
}

// ---------------------------------------------------------------------------
// Interval scaffolding
// ---------------------------------------------------------------------------

/// The temporal aspects of an interval, or the defaults for an event's intervals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IntervalPeriod {
    /// Start of the interval, or `0001-01-01` for "now".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<StartTime>,
    /// Length of the interval, or `P9999Y` for "no end".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<Duration>,
    /// Maximum offset a client may apply to `start`, in either direction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randomize_start: Option<Duration>,
}

impl IntervalPeriod {
    /// An interval period with an absolute start and a duration.
    pub fn new(start: StartTime, duration: Duration) -> Self {
        Self {
            start: Some(start),
            duration: Some(duration),
            randomize_start: None,
        }
    }

    /// Apply a maximum start randomization.
    pub fn with_randomize_start(mut self, d: Duration) -> Self {
        self.randomize_start = Some(d);
        self
    }
}

/// A temporal window and the values that apply during it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interval {
    /// Client-assigned identifier correlating report intervals with event intervals; need not ascend.
    pub id: i32,
    /// Overrides the containing object's `intervalPeriod`, if present.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::optional_object"
    )]
    pub interval_period: Option<IntervalPeriod>,
    /// The payloads that apply during this interval.
    pub payloads: Vec<ValuesMap>,
}

impl Interval {
    /// An interval carrying payloads and inheriting its timing from its parent.
    pub fn new(id: i32, payloads: Vec<ValuesMap>) -> Self {
        Self {
            id,
            interval_period: None,
            payloads,
        }
    }

    /// Give this interval its own timing.
    pub fn with_period(mut self, period: IntervalPeriod) -> Self {
        self.interval_period = Some(period);
        self
    }

    /// The payload of a type, if the interval carries one.
    pub fn payload(&self, payload_type: impl AsRef<str>) -> Option<&ValuesMap> {
        find_payload(&self.payloads, payload_type.as_ref())
    }
}

/// The first payload of a type. Shared by [`Interval::payload`] and the core's expanded intervals.
pub(crate) fn find_payload<'a>(
    payloads: impl IntoIterator<Item = &'a ValuesMap>,
    wanted: &str,
) -> Option<&'a ValuesMap> {
    payloads
        .into_iter()
        .find(|p| p.value_type.as_str() == wanted)
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

/// A descriptor that says what a payload is: its enumerated type and, optionally, a label.
///
/// A payload's `type` is a label when one matches, and an enumerated type otherwise
/// `[UG §payloadLabel]`.
pub trait PayloadDescription {
    /// The enumerated payload type, e.g. `USAGE`.
    fn payload_type(&self) -> &PayloadType;
    /// The label that disambiguates two descriptors of one type `[CL API-17]`.
    fn payload_label(&self) -> Option<&str>;
}

macro_rules! payload_description {
    ($($t:ty),*) => {$(
        impl PayloadDescription for $t {
            fn payload_type(&self) -> &PayloadType {
                &self.payload_type
            }
            fn payload_label(&self) -> Option<&str> {
                self.payload_label.as_deref()
            }
        }
    )*};
}
payload_description!(
    EventPayloadDescriptor,
    ReportPayloadDescriptor,
    ReportDescriptor
);

/// The descriptor a payload `type` refers to.
///
/// The first descriptor whose `payloadLabel` is `wanted`, else the first *unlabelled* one whose
/// `payloadType` is `wanted`; a labelled descriptor is reachable only through its label.
pub fn find_descriptor<'a, T: PayloadDescription + 'a, I>(
    descriptors: I,
    wanted: &str,
) -> Option<&'a T>
where
    I: IntoIterator<Item = &'a T>,
    I::IntoIter: Clone,
{
    let all = descriptors.into_iter();
    all.clone()
        .find(|d| d.payload_label() == Some(wanted))
        .or_else(|| {
            all.into_iter()
                .find(|d| d.payload_label().is_none() && d.payload_type().as_str() == wanted)
        })
}

/// The enumerated type behind a payload's `type`: its descriptor's `payloadType` when the `type` is
/// a label, else the `type` itself.
///
/// Rules keyed on a payload type should use this rather than `type`, so labelled payloads follow
/// the rules of their underlying type.
pub fn resolve_payload_type<'a, T: PayloadDescription + 'a, I>(
    wire: &'a PayloadType,
    descriptors: I,
) -> &'a PayloadType
where
    I: IntoIterator<Item = &'a T>,
    I::IntoIter: Clone,
{
    descriptors
        .into_iter()
        .find(|d| d.payload_label() == Some(wire.as_str()))
        .map_or(wire, |d| d.payload_type())
}

/// The units of the two axes of a curve payload, such as a frequency-watt curve `[CL API-20]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurveUnits {
    /// Unit of the x axis, 1 to 128 characters.
    #[serde(deserialize_with = "super::required_string::<_, 1, 128>")]
    pub x_units: String,
    /// Unit of the y axis, 1 to 128 characters.
    #[serde(deserialize_with = "super::required_string::<_, 1, 128>")]
    pub y_units: String,
}

/// Context needed to interpret event payload values.
///
/// Has no `objectType` discriminator; which list holds it says its kind `[CL API-01]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPayloadDescriptor {
    /// The payload type this descriptor describes.
    pub payload_type: PayloadType,
    /// A human-readable label for the payload, 1 to 128 characters `[CL API-17]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub payload_label: Option<String>,
    /// Unit of measure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Unit>,
    /// The units of a curve's axes `[CL API-20]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve_units: Option<CurveUnits>,
    /// ISO 4217 currency, for price payloads; 1 to 128 characters.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub currency: Option<String>,
}

impl EventPayloadDescriptor {
    /// A descriptor for a payload type.
    pub fn new(payload_type: PayloadType) -> Self {
        Self {
            payload_type,
            payload_label: None,
            units: None,
            curve_units: None,
            currency: None,
        }
    }

    /// Set the unit of measure.
    pub fn with_units(mut self, units: Unit) -> Self {
        self.units = Some(units);
        self
    }

    /// Set the currency.
    pub fn with_currency(mut self, currency: impl Into<String>) -> Self {
        self.currency = Some(currency.into());
        self
    }

    /// Set the human-readable label `[CL API-17]`.
    pub fn with_payload_label(mut self, label: impl Into<String>) -> Self {
        self.payload_label = Some(label.into());
        self
    }
}

/// Context needed to interpret report payload values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportPayloadDescriptor {
    /// The payload type this descriptor describes.
    pub payload_type: PayloadType,
    /// A human-readable label for the payload, 1 to 128 characters `[CL API-17]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub payload_label: Option<String>,
    /// How the value was obtained, e.g. [`ReadingType::DirectRead`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_type: Option<ReadingType>,
    /// Unit of measure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Unit>,
    /// Quantified accuracy of the values, as an exact decimal.
    #[serde(
        default,
        with = "super::values::decimal_as_number::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub accuracy: Option<rust_decimal::Decimal>,
    /// Confidence in the values, `0..=100`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::percent"
    )]
    pub confidence: Option<u8>,
}

impl ReportPayloadDescriptor {
    /// A descriptor for a payload type.
    pub fn new(payload_type: PayloadType) -> Self {
        Self {
            payload_type,
            payload_label: None,
            reading_type: None,
            units: None,
            accuracy: None,
            confidence: None,
        }
    }
}

/// Which intervals a report should carry relative to the event's intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReportIntervals {
    /// Mirror the event's intervals exactly.
    #[default]
    Intervals,
    /// The VEN may subdivide event intervals.
    SubIntervals,
    /// The VEN chooses its own intervals.
    OpenIntervals,
}

/// A request from the VTN for a VEN to produce reports.
///
/// The spec's `-1` sentinels are kept verbatim for a lossless round trip;
/// [`crate::core::ReportSchedule`] interprets them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDescriptor {
    /// The payload type being requested.
    pub payload_type: PayloadType,
    /// How the value should be obtained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_type: Option<ReadingType>,
    /// Unit of measure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Unit>,
    /// A human-readable label for the requested payload `[CL API-17]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub payload_label: Option<String>,
    /// Restrict the report to matching resources.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::bounded_targets"
    )]
    pub targets: Vec<Target>,
    /// Restrict the report to resources matching every target of one list `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::nested_targets"
    )]
    pub nested_targets: Vec<Vec<Target>>,
    /// Conditions under which to report, e.g. a change beyond a threshold `[CL API-13]`. Acting on
    /// them is the VEN's job; see [`ReportDescriptor::conditions`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Vec<ValuesMap>>,
    /// Aggregate all targeted resources into one series instead of reporting each.
    #[serde(default)]
    pub aggregate: bool,
    /// Interval at which to generate a report; `-1` means "at the end of the last interval".
    #[serde(default = "minus_one")]
    pub start_interval: i32,
    /// Number of intervals per report; `-1` means "all".
    #[serde(default = "minus_one")]
    pub num_intervals: i32,
    /// `true` reports intervals preceding `startInterval`, `false` those following (a forecast).
    #[serde(default = "bool_true")]
    pub historical: bool,
    /// Intervals between reports; `-1` means "same as numIntervals", `0` means ad hoc.
    #[serde(default = "minus_one")]
    pub frequency: i32,
    /// How many reports to produce; `-1` repeats indefinitely.
    #[serde(default = "one")]
    pub repeat: i32,
    /// Whether the VEN may subdivide or replace the event's intervals.
    #[serde(default)]
    pub report_intervals: ReportIntervals,
}

const fn minus_one() -> i32 {
    -1
}
const fn one() -> i32 {
    1
}
const fn bool_true() -> bool {
    true
}

impl ReportDescriptor {
    /// A descriptor with every schema default in place.
    pub fn new(payload_type: PayloadType) -> Self {
        Self {
            payload_type,
            reading_type: None,
            units: None,
            payload_label: None,
            targets: Vec::new(),
            nested_targets: Vec::new(),
            conditions: None,
            aggregate: false,
            start_interval: -1,
            num_intervals: -1,
            historical: true,
            frequency: -1,
            repeat: 1,
            report_intervals: ReportIntervals::default(),
        }
    }

    /// Whether the VEN decides when to report (`frequency == 0`).
    pub fn is_ad_hoc(&self) -> bool {
        self.frequency == 0
    }

    /// Whether reporting repeats without end (`repeat == -1`).
    pub fn repeats_forever(&self) -> bool {
        self.repeat < 0
    }

    /// The triggers in `conditions`, parsed and checked `[CL API-13]`; `Ok(None)` when there are
    /// none.
    ///
    /// # Errors
    ///
    /// [`ConditionError`] when conditions lack a `readingType`, or `DELTA_ABSOLUTE` /
    /// `DELTA_RELATIVE` is not exactly one non-negative number or appears twice. Unknown condition
    /// types are collected in [`Conditions::unknown`], not refused.
    pub fn conditions(&self) -> Result<Option<Conditions>, ConditionError> {
        let Some(maps) = self.conditions.as_deref().filter(|m| !m.is_empty()) else {
            return Ok(None);
        };
        if self.reading_type.is_none() {
            return Err(ConditionError::NoReadingType);
        }
        let mut out = Conditions::default();
        for map in maps {
            let (slot, kind) = match map.value_type.as_str() {
                Conditions::ABSOLUTE => (&mut out.absolute, Conditions::ABSOLUTE),
                Conditions::RELATIVE => (&mut out.relative, Conditions::RELATIVE),
                _ => {
                    out.unknown.push(map.value_type.clone());
                    continue;
                }
            };
            if slot.is_some() {
                return Err(ConditionError::Duplicate { kind });
            }
            let threshold = match map.values.as_slice() {
                [only] => only.as_decimal(),
                _ => None,
            }
            .filter(|t| !t.is_sign_negative())
            .ok_or(ConditionError::Malformed { kind })?;
            *slot = Some(threshold);
        }
        Ok(Some(out))
    }
}

/// The report-by-exception triggers from [`ReportDescriptor::conditions`] `[CL API-13]`.
///
/// Thresholds compare the current reading with the last *reported* one; a report is due when
/// either is exceeded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Conditions {
    /// `DELTA_ABSOLUTE`: a change larger than this, in the reading's own units.
    pub absolute: Option<rust_decimal::Decimal>,
    /// `DELTA_RELATIVE`: a change larger than this fraction of the last reported value; `0.2` is
    /// 20 %.
    pub relative: Option<rust_decimal::Decimal>,
    /// Condition types this crate does not evaluate, for a caller to log.
    pub unknown: Vec<PayloadType>,
}

impl Conditions {
    /// The absolute-change condition's type.
    pub const ABSOLUTE: &'static str = "DELTA_ABSOLUTE";
    /// The relative-change condition's type.
    pub const RELATIVE: &'static str = "DELTA_RELATIVE";
}

/// Why a descriptor's `conditions` cannot be acted on `[CL API-13]`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConditionError {
    /// Conditions without a `readingType`, which the 1.1.0 changelog requires.
    #[error("a reportDescriptor with conditions needs a readingType [CL API-13]")]
    NoReadingType,
    /// A condition that is not exactly one non-negative number.
    #[error("the {kind} condition takes exactly one non-negative number [CL API-13]")]
    Malformed {
        /// The condition type.
        kind: &'static str,
    },
    /// A condition type given twice, so which threshold applies is a guess.
    #[error("the {kind} condition appears more than once [CL API-13]")]
    Duplicate {
        /// The condition type.
        kind: &'static str,
    },
}

// ---------------------------------------------------------------------------
// Targeting
// ---------------------------------------------------------------------------

/// A borrowed view of who may read a targeted object (`program`, `event`)
/// `[Def §Targeted Objects]`: any one of `targets`, or every string of one `nestedTargets` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Targeting<'a> {
    /// Each string is a candidate on its own.
    pub targets: &'a [Target],
    /// Each list is a candidate whose every string must be granted.
    pub nested: &'a [Vec<Target>],
}

impl<'a> Targeting<'a> {
    /// No targeting at all: what owned objects and reports carry.
    pub const NONE: Targeting<'static> = Targeting {
        targets: &[],
        nested: &[],
    };

    /// Only `targets`, as on a `ven`, `resource` or subscription.
    pub fn plain(targets: &'a [Target]) -> Self {
        Self {
            targets,
            nested: &[],
        }
    }

    /// Whether the object is untargeted, and so readable by anyone allowed to read its type.
    /// `[]` and `null` count alike.
    pub fn is_untargeted(&self) -> bool {
        self.targets.is_empty() && self.nested.is_empty()
    }

    /// Every target string the object carries, in either property.
    pub fn strings(&self) -> impl Iterator<Item = &'a Target> {
        self.targets.iter().chain(self.nested.iter().flatten())
    }
}

// ---------------------------------------------------------------------------
// Program
// ---------------------------------------------------------------------------

/// Programme keys an earlier OpenADR 3 release used.
///
/// Unknown keys are ignored, as the schema allows. These are refused, because each is a key a peer
/// *meant*: ignoring it silently drops what it carried — units, most dangerously.
const RETIRED_PROGRAM_KEYS: [&str; 10] = [
    "payloadDescriptors",
    "programLongName",
    "retailerName",
    "retailerLongName",
    "programType",
    "country",
    "principalSubdivision",
    "timeZoneOffset",
    "bindingEvents",
    "localPrice",
];

/// What 1.1.0 calls a retired programme key.
fn replacement(key: &str) -> &'static str {
    if key == "payloadDescriptors" {
        "eventPayloadDescriptors and reportPayloadDescriptors [CL API-01]"
    } else {
        "an entry in attributes, where 3.1.0 moved it"
    }
}

/// The guard behind [`RETIRED_PROGRAM_KEYS`]: reads only those keys, writes nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Retired;

impl Serialize for Retired {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        serializer.serialize_map(Some(0))?.end()
    }
}

impl<'de> Deserialize<'de> for Retired {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Guard;
        impl<'de> serde::de::Visitor<'de> for Guard {
            type Value = Retired;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a programme")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Retired, A::Error> {
                if let Some(key) = map.next_key::<String>()? {
                    return Err(serde::de::Error::custom(format_args!(
                        "`{key}` is not an OpenADR 3 1.1.0 programme field: use {}",
                        replacement(&key)
                    )));
                }
                Ok(Retired)
            }
        }
        // Flattened, asking for these fields alone hands over only these keys, and leaves every
        // other one to the field that owns it — so any key that arrives is a retired one.
        deserializer.deserialize_struct("Retired", &RETIRED_PROGRAM_KEYS, Guard)
    }
}

/// A link to a human- or machine-readable description of a programme.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgramDescription {
    /// The URL, 2 to 8000 characters.
    #[serde(
        rename = "URL",
        deserialize_with = "super::required_string::<_, 2, 8000>"
    )]
    pub url: String,
}

/// Client-provided programme description.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramRequest {
    /// Short name, unique to the VTN.
    pub program_name: ProgramName,
    /// The temporal span of the programme, which may be years long.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::optional_object"
    )]
    pub interval_period: Option<IntervalPeriod>,
    /// Links to descriptions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_descriptions: Option<Vec<ProgramDescription>>,
    /// Default descriptors for the programme's events `[UG §7.6; CL API-01]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_payload_descriptors: Option<Vec<EventPayloadDescriptor>>,
    /// Default descriptors for the reports the programme's events request `[CL API-01]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_payload_descriptors: Option<Vec<ReportPayloadDescriptor>>,
    /// Programme attributes, e.g. `RETAILER_NAME` (3.1 replaced the flat fields with these).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
    /// Targets that gate which VENs may read this programme: any one granted suffices.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::bounded_targets"
    )]
    pub targets: Vec<Target>,
    /// Targets in conjunction: a VEN matches a list when it is granted every string of it
    /// `[Def §Targeted Objects]` `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::nested_targets"
    )]
    pub nested_targets: Vec<Vec<Target>>,
    /// Refuses the keys earlier releases used; holds nothing. Build with [`ProgramRequest::new`].
    #[serde(flatten)]
    retired: Retired,
}

impl ProgramRequest {
    /// A programme with only its required field set.
    pub fn new(program_name: ProgramName) -> Self {
        Self {
            program_name,
            interval_period: None,
            program_descriptions: None,
            event_payload_descriptors: None,
            report_payload_descriptors: None,
            attributes: None,
            targets: Vec::new(),
            nested_targets: Vec::new(),
            retired: Retired,
        }
    }

    /// The default event descriptor of a payload type, if the programme declares one.
    pub fn event_payload_descriptor(
        &self,
        payload_type: impl AsRef<str>,
    ) -> Option<&EventPayloadDescriptor> {
        find_descriptor(
            self.event_payload_descriptors.iter().flatten(),
            payload_type.as_ref(),
        )
    }

    /// The default report descriptor of a payload type, if the programme declares one.
    pub fn report_payload_descriptor(
        &self,
        payload_type: impl AsRef<str>,
    ) -> Option<&ReportPayloadDescriptor> {
        find_descriptor(
            self.report_payload_descriptors.iter().flatten(),
            payload_type.as_ref(),
        )
    }

    /// Set the programme's temporal span.
    pub fn with_interval_period(mut self, period: IntervalPeriod) -> Self {
        self.interval_period = Some(period);
        self
    }

    /// Set the default descriptors for the programme's events `[UG §7.6; CL API-01]`.
    pub fn with_event_payload_descriptors(
        mut self,
        descriptors: Vec<EventPayloadDescriptor>,
    ) -> Self {
        self.event_payload_descriptors = Some(descriptors);
        self
    }

    /// Set the default descriptors for the reports the programme's events request `[CL API-01]`.
    pub fn with_report_payload_descriptors(
        mut self,
        descriptors: Vec<ReportPayloadDescriptor>,
    ) -> Self {
        self.report_payload_descriptors = Some(descriptors);
        self
    }

    /// Set the targets.
    pub fn with_targets(mut self, targets: Vec<Target>) -> Self {
        self.targets = targets;
        self
    }

    /// Set the nested targets `[CL API-14]`.
    pub fn with_nested_targets(mut self, nested: Vec<Vec<Target>>) -> Self {
        self.nested_targets = nested;
        self
    }

    /// Who may read this programme.
    pub fn targeting(&self) -> Targeting<'_> {
        Targeting {
            targets: &self.targets,
            nested: &self.nested_targets,
        }
    }
}

/// Server-provided programme.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Program {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Program`].
    #[serde(default = "program_type")]
    pub object_type: ObjectType,
    /// The client-provided content.
    #[serde(flatten)]
    pub content: ProgramRequest,
}

fn program_type() -> ObjectType {
    ObjectType::Program
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

/// Relative priority of an event; a lower number is a higher priority.
///
/// `None` means unprioritised and sorts after every explicit priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Priority(pub Option<u32>);

impl Priority {
    /// The highest priority the schema allows.
    pub const MAX: Priority = Priority(Some(0));
    /// No stated priority.
    pub const UNSPECIFIED: Priority = Priority(None);

    /// A stated priority.
    pub const fn new(value: u32) -> Self {
        Priority(Some(value))
    }

    /// The numeric value, if stated.
    pub const fn value(self) -> Option<u32> {
        self.0
    }
}

impl Ord for Priority {
    fn cmp(&self, other: &Self) -> Ordering {
        // Ordering is "most important first": Some(0) < Some(1) < None.
        match (self.0, other.0) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }
}

impl PartialOrd for Priority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Client-provided event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRequest {
    /// The programme this event belongs to.
    #[serde(rename = "programID")]
    pub program_id: ObjectId,
    /// Free-form name for debugging and user interfaces, 1 to 128 characters.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub event_name: Option<String>,
    /// Overall event duration; may extend or truncate the intervals (User Guide §7.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<Duration>,
    /// Relative priority.
    #[serde(default, skip_serializing_if = "Priority::is_unspecified")]
    pub priority: Priority,
    /// Targets that gate which VENs may read this event: any one granted suffices.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::bounded_targets"
    )]
    pub targets: Vec<Target>,
    /// Targets in conjunction: a VEN matches a list when it is granted every string of it
    /// `[Def §Targeted Objects]` `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::nested_targets"
    )]
    pub nested_targets: Vec<Vec<Target>>,
    /// Event attributes, e.g. a location or a reason `[CL API-18]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
    /// Reports requested from VENs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_descriptors: Option<Vec<ReportDescriptor>>,
    /// Descriptors giving payloads their context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_descriptors: Option<Vec<EventPayloadDescriptor>>,
    /// Default timing for the intervals below.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::optional_object"
    )]
    pub interval_period: Option<IntervalPeriod>,
    /// The intervals. Absent for a "report-only" event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intervals: Option<Vec<Interval>>,
}

impl Priority {
    fn is_unspecified(&self) -> bool {
        self.0.is_none()
    }
}

impl EventRequest {
    /// An event with only its required field set.
    pub fn new(program_id: ObjectId) -> Self {
        Self {
            program_id,
            event_name: None,
            duration: None,
            priority: Priority::UNSPECIFIED,
            targets: Vec::new(),
            nested_targets: Vec::new(),
            attributes: None,
            report_descriptors: None,
            payload_descriptors: None,
            interval_period: None,
            intervals: None,
        }
    }

    /// Set the name.
    pub fn with_event_name(mut self, name: impl Into<String>) -> Self {
        self.event_name = Some(name.into());
        self
    }

    /// Set the overall duration, which may extend or truncate the intervals.
    pub fn with_duration(mut self, duration: Duration) -> Self {
        self.duration = Some(duration);
        self
    }

    /// Set the descriptors giving the payloads their units and currency.
    pub fn with_payload_descriptors(mut self, descriptors: Vec<EventPayloadDescriptor>) -> Self {
        self.payload_descriptors = Some(descriptors);
        self
    }

    /// Set the reports requested from VENs.
    pub fn with_report_descriptors(mut self, descriptors: Vec<ReportDescriptor>) -> Self {
        self.report_descriptors = Some(descriptors);
        self
    }

    /// Set the intervals.
    pub fn with_intervals(mut self, intervals: Vec<Interval>) -> Self {
        self.intervals = Some(intervals);
        self
    }

    /// Set the default interval period.
    pub fn with_interval_period(mut self, period: IntervalPeriod) -> Self {
        self.interval_period = Some(period);
        self
    }

    /// Set the targets.
    pub fn with_targets(mut self, targets: Vec<Target>) -> Self {
        self.targets = targets;
        self
    }

    /// Set the priority.
    pub fn with_priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Set the nested targets `[CL API-14]`.
    pub fn with_nested_targets(mut self, nested: Vec<Vec<Target>>) -> Self {
        self.nested_targets = nested;
        self
    }

    /// Who may read this event.
    pub fn targeting(&self) -> Targeting<'_> {
        Targeting {
            targets: &self.targets,
            nested: &self.nested_targets,
        }
    }

    /// The event's own descriptor of a payload type, if any; [`Event::payload_descriptor_in`] also
    /// falls back to the programme's defaults.
    pub fn payload_descriptor(
        &self,
        payload_type: impl AsRef<str>,
    ) -> Option<&EventPayloadDescriptor> {
        find_descriptor(
            self.payload_descriptors.iter().flatten(),
            payload_type.as_ref(),
        )
    }
}

/// Server-provided event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Event`].
    #[serde(default = "event_type")]
    pub object_type: ObjectType,
    /// The client-provided content.
    #[serde(flatten)]
    pub content: EventRequest,
}

fn event_type() -> ObjectType {
    ObjectType::Event
}

impl Event {
    /// The descriptor of a payload type: the event's own, else its programme's default
    /// `[UG §7.6]`.
    ///
    /// The event's descriptor wins whole (fields are not merged). A programme other than this
    /// event's contributes nothing.
    pub fn payload_descriptor_in<'a>(
        &'a self,
        program: &'a Program,
        payload_type: impl AsRef<str>,
    ) -> Option<&'a EventPayloadDescriptor> {
        let wanted = payload_type.as_ref();
        self.content.payload_descriptor(wanted).or_else(|| {
            (program.id == self.content.program_id)
                .then(|| program.content.event_payload_descriptor(wanted))
                .flatten()
        })
    }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

/// Report data for one resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportResource {
    /// The resource, or [`ResourceName::AGGREGATED`] for an aggregate series.
    pub resource_name: ResourceName,
    /// Default timing for the intervals below.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::optional_object"
    )]
    pub interval_period: Option<IntervalPeriod>,
    /// The reported intervals.
    pub intervals: Vec<Interval>,
}

/// Client-provided report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRequest {
    /// The event this report answers.
    #[serde(rename = "eventID")]
    pub event_id: ObjectId,
    /// Name of the reporting client.
    pub client_name: ClientName,
    /// Free-form name for debugging and user interfaces, 1 to 128 characters.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 128>"
    )]
    pub report_name: Option<String>,
    /// Descriptors giving payloads their context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_descriptors: Option<Vec<ReportPayloadDescriptor>>,
    /// Per-resource data.
    pub resources: Vec<ReportResource>,
}

impl ReportRequest {
    /// A report with its required fields set.
    pub fn new(
        event_id: ObjectId,
        client_name: ClientName,
        resources: Vec<ReportResource>,
    ) -> Self {
        Self {
            event_id,
            client_name,
            report_name: None,
            payload_descriptors: None,
            resources,
        }
    }

    /// The descriptor of a payload type — reading type, unit, accuracy — if the report declares one.
    pub fn payload_descriptor(
        &self,
        payload_type: impl AsRef<str>,
    ) -> Option<&ReportPayloadDescriptor> {
        find_descriptor(
            self.payload_descriptors.iter().flatten(),
            payload_type.as_ref(),
        )
    }
}

/// Server-provided report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Report`].
    #[serde(default = "report_type")]
    pub object_type: ObjectType,
    /// Identity of the client that created the report; stamped by the VTN.
    #[serde(rename = "clientID")]
    pub client_id: ClientId,
    /// The client-provided content.
    #[serde(flatten)]
    pub content: ReportRequest,
}

impl Report {
    /// The descriptor of a payload type: the report's own, else its programme's default
    /// `[UG §Events]`.
    ///
    /// The programme contributes only if `event` is this report's and `program` is that event's.
    /// The report's own descriptor wins whole.
    pub fn payload_descriptor_in<'a>(
        &'a self,
        event: &Event,
        program: &'a Program,
        payload_type: impl AsRef<str>,
    ) -> Option<&'a ReportPayloadDescriptor> {
        let wanted = payload_type.as_ref();
        self.content.payload_descriptor(wanted).or_else(|| {
            (event.id == self.content.event_id && program.id == event.content.program_id)
                .then(|| program.content.report_payload_descriptor(wanted))
                .flatten()
        })
    }
}

fn report_type() -> ObjectType {
    ObjectType::Report
}

// ---------------------------------------------------------------------------
// Subscription
// ---------------------------------------------------------------------------

/// An operation on an object that can trigger a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Operation {
    /// The object was read. Webhooks only; the messaging-protocol bindings omit it.
    Read,
    /// The object was created.
    Create,
    /// The object was updated.
    Update,
    /// The object was deleted.
    Delete,
}

impl Operation {
    /// The lowercase spelling used in MQTT topic paths.
    pub const fn topic_segment(self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::Create => "create",
            Operation::Update => "update",
            Operation::Delete => "delete",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Operation::Read => "READ",
            Operation::Create => "CREATE",
            Operation::Update => "UPDATE",
            Operation::Delete => "DELETE",
        })
    }
}

/// How a subscription's notifications are delivered `[CL API-11]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Mechanism {
    /// An HTTPS `POST` to `callbackUrl`, which the entry must then carry.
    #[default]
    Webhook,
    /// A frame on the client's `GET /notifiers/ws` connection; the entry carries no `callbackUrl`
    /// or `bearerToken`.
    #[serde(rename = "WEBSOCKET")]
    WebSocket,
}

impl Mechanism {
    fn is_webhook(&self) -> bool {
        matches!(self, Mechanism::Webhook)
    }
}

/// One `(objects, operations) -> delivery` rule of a subscription.
///
/// `callbackUrl` is optional in the schema because a `WEBSOCKET` entry must not carry one; the VTN
/// checks that a `WEBHOOK` entry does `[CL API-11]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectOperation {
    /// Object types to watch.
    pub objects: Vec<ObjectType>,
    /// Operations to watch.
    pub operations: Vec<Operation>,
    /// How to deliver; `WEBHOOK` when absent.
    #[serde(default, skip_serializing_if = "Mechanism::is_webhook")]
    pub mechanism: Mechanism,
    /// Where to POST the notification: a `WEBHOOK` entry's, and required to be HTTPS.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 2, 8000>"
    )]
    pub callback_url: Option<String>,
    /// Token the VTN presents to the callback so the receiver can authenticate it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::bounded_string::<_, 1, 4096>"
    )]
    pub bearer_token: Option<String>,
}

impl ObjectOperation {
    /// A webhook rule.
    pub fn webhook(
        objects: Vec<ObjectType>,
        operations: Vec<Operation>,
        callback_url: impl Into<String>,
    ) -> Self {
        Self {
            objects,
            operations,
            mechanism: Mechanism::Webhook,
            callback_url: Some(callback_url.into()),
            bearer_token: None,
        }
    }

    /// A rule delivered on the subscribing client's `GET /notifiers/ws` connection `[CL API-11]`.
    pub fn websocket(objects: Vec<ObjectType>, operations: Vec<Operation>) -> Self {
        Self {
            objects,
            operations,
            mechanism: Mechanism::WebSocket,
            callback_url: None,
            bearer_token: None,
        }
    }

    /// Present this bearer token to the callback.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Whether this rule matches an operation on an object type.
    pub fn matches(&self, object: ObjectType, operation: Operation) -> bool {
        self.objects.contains(&object) && self.operations.contains(&operation)
    }
}

/// Client-provided subscription.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionRequest {
    /// Name of the subscribing client.
    pub client_name: ClientName,
    /// Restrict notifications to one programme.
    #[serde(rename = "programID", default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<ObjectId>,
    /// The rules.
    pub object_operations: Vec<ObjectOperation>,
    /// Notify only about objects carrying one of these targets `[Def §Targeted Objects]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::bounded_targets"
    )]
    pub targets: Vec<Target>,
    /// Stored and returned but not filtered on; the spec defines filtering for `targets` only
    /// `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::nested_targets"
    )]
    pub nested_targets: Vec<Vec<Target>>,
}

impl SubscriptionRequest {
    /// A subscription to `object_operations`, for every programme and every target.
    pub fn new(client_name: ClientName, object_operations: Vec<ObjectOperation>) -> Self {
        Self {
            client_name,
            program_id: None,
            object_operations,
            targets: Vec::new(),
            nested_targets: Vec::new(),
        }
    }
}

/// Server-provided subscription.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Subscription`].
    #[serde(default = "subscription_type")]
    pub object_type: ObjectType,
    /// Identity of the client that created the subscription; stamped by the VTN.
    #[serde(rename = "clientID")]
    pub client_id: ClientId,
    /// The client-provided content.
    #[serde(flatten)]
    pub content: SubscriptionRequest,
}

fn subscription_type() -> ObjectType {
    ObjectType::Subscription
}

// ---------------------------------------------------------------------------
// VEN and resource
// ---------------------------------------------------------------------------

/// A `ven` request body — one schema for business logic and for the VEN itself `[CL API-02]`.
///
/// Only business logic may set `clientID` or non-empty `targets`; a VEN that does is refused with
/// `403`, and a VEN's update keeps its granted targets. `null` and `[]` read alike.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VenRequest {
    /// The client this VEN object belongs to. Business logic only; the VTN writes a VEN's own.
    #[serde(rename = "clientID", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientId>,
    /// Name, unique within the VTN.
    pub ven_name: VenName,
    /// Targets granted to this VEN. Business logic only. No maximum `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_as_default"
    )]
    pub targets: Vec<Target>,
    /// Attributes describing the VEN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
}

impl VenRequest {
    /// A VEN's own request: a name and nothing it may not write.
    pub fn new(ven_name: VenName) -> Self {
        Self {
            client_id: None,
            ven_name,
            targets: Vec::new(),
            attributes: None,
        }
    }

    /// Business logic's request for a client, granting it targets.
    pub fn for_client(client_id: ClientId, ven_name: VenName, targets: Vec<Target>) -> Self {
        Self {
            client_id: Some(client_id),
            ven_name,
            targets,
            attributes: None,
        }
    }

    /// Set the attributes.
    pub fn with_attributes(mut self, attributes: Vec<ValuesMap>) -> Self {
        self.attributes = Some(attributes);
        self
    }
}

/// Server-provided VEN.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ven {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Ven`].
    #[serde(default = "ven_type")]
    pub object_type: ObjectType,
    /// The client this VEN belongs to.
    #[serde(rename = "clientID")]
    pub client_id: ClientId,
    /// Name, unique within the VTN.
    pub ven_name: VenName,
    /// Targets granted to this VEN.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_as_default"
    )]
    pub targets: Vec<Target>,
    /// Attributes describing the VEN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
}

fn ven_type() -> ObjectType {
    ObjectType::Ven
}

/// A `resource` request body — one schema for business logic and for the VEN `[CL API-02]`.
///
/// Business logic names `venID` (and optionally that VEN's `clientID`); a VEN names neither, the
/// VTN writes both from its token, and trying is `403` `[CL API-02, DEF-04, DEF-05]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRequest {
    /// Name, unique within its VEN.
    pub resource_name: ResourceName,
    /// The VEN this resource belongs to. Business logic only.
    #[serde(rename = "venID", default, skip_serializing_if = "Option::is_none")]
    pub ven_id: Option<ObjectId>,
    /// The client that owns it. Business logic only, and only ever the VEN's own.
    #[serde(rename = "clientID", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientId>,
    /// Targets granted to this resource. Business logic only. No maximum `[CL API-14]`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_as_default"
    )]
    pub targets: Vec<Target>,
    /// Attributes describing the resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
}

impl ResourceRequest {
    /// A VEN's own request: a name and nothing it may not write.
    pub fn new(resource_name: ResourceName) -> Self {
        Self {
            resource_name,
            ven_id: None,
            client_id: None,
            targets: Vec::new(),
            attributes: None,
        }
    }

    /// Business logic's request for a VEN's resource, granting it targets.
    pub fn for_ven(ven_id: ObjectId, resource_name: ResourceName, targets: Vec<Target>) -> Self {
        Self {
            resource_name,
            ven_id: Some(ven_id),
            client_id: None,
            targets,
            attributes: None,
        }
    }

    /// Set the attributes.
    pub fn with_attributes(mut self, attributes: Vec<ValuesMap>) -> Self {
        self.attributes = Some(attributes);
        self
    }
}

/// Server-provided resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    /// VTN-assigned identifier.
    pub id: ObjectId,
    /// Creation time.
    pub created_date_time: Timestamp,
    /// Last modification time.
    pub modification_date_time: Timestamp,
    /// Discriminator; always [`ObjectType::Resource`] (see [`Ven::object_type`]).
    #[serde(default = "resource_type")]
    pub object_type: ObjectType,
    /// Name, unique within its VEN.
    pub resource_name: ResourceName,
    /// The VEN this resource belongs to.
    #[serde(rename = "venID")]
    pub ven_id: ObjectId,
    /// The client that owns it, written by the VTN `[CL DEF-04]`.
    #[serde(rename = "clientID")]
    pub client_id: ClientId,
    /// Targets granted to this resource.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_as_default"
    )]
    pub targets: Vec<Target>,
    /// Attributes describing the resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<ValuesMap>>,
}

fn resource_type() -> ObjectType {
    ObjectType::Resource
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::std_shim::vec;

    #[test]
    fn a_retired_programme_key_is_refused_with_its_replacement() {
        for key in RETIRED_PROGRAM_KEYS {
            let body = serde_json::json!({ "programName": "p", key: "anything" });
            let fields = serde_json::json!({
                "id": "p1", "createdDateTime": "2026-01-01T00:00:00Z",
                "modificationDateTime": "2026-01-01T00:00:00Z", "programName": "p", key: 1
            });
            for err in [
                serde_json::from_value::<ProgramRequest>(body.clone()).unwrap_err(),
                serde_json::from_str::<ProgramRequest>(&body.to_string()).unwrap_err(),
                serde_json::from_value::<Program>(fields).unwrap_err(),
            ] {
                let err = err.to_string();
                assert!(err.contains(key) && err.contains("use "), "{key}: {err}");
            }
        }
        let err = serde_json::from_value::<ProgramRequest>(serde_json::json!({
            "programName": "p",
            "eventPayloadDescriptors": [{ "payloadType": "PRICE" }],
            "payloadDescriptors": [{ "payloadType": "PRICE" }],
        }))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("eventPayloadDescriptors and reportPayloadDescriptors [CL API-01]"),
            "the old key beside the new one must not pass: {err}"
        );
    }

    #[test]
    fn an_unknown_programme_key_is_still_ignored_and_nothing_extra_is_written() {
        let p: ProgramRequest =
            serde_json::from_str(r#"{"programName":"p","x-vendor":{"a":1}}"#).unwrap();
        assert_eq!(p, ProgramRequest::new("p".parse().unwrap()));
        assert_eq!(serde_json::to_string(&p).unwrap(), r#"{"programName":"p"}"#);
    }

    #[test]
    fn a_fractional_event_builds_in_one_chain() {
        let kw = || {
            EventPayloadDescriptor::new("IMPORT_CAPACITY_LIMIT".parse().unwrap())
                .with_units(Unit::Kw)
        };
        let event = EventRequest::new("p1".parse().unwrap())
            .with_event_name("site cap")
            .with_duration(Duration::from_secs(3600).unwrap())
            .with_payload_descriptors(vec![kw()])
            .with_report_descriptors(vec![ReportDescriptor::new("USAGE".parse().unwrap())])
            .with_intervals(vec![Interval::new(
                0,
                vec![ValuesMap::single(
                    "IMPORT_CAPACITY_LIMIT".parse().unwrap(),
                    crate::model::Decimal::new(756, 2),
                )],
            )]);
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["eventName"], "site cap");
        assert_eq!(json["duration"], "PT1H");
        assert_eq!(json["payloadDescriptors"][0]["units"], "KW");
        assert_eq!(json["reportDescriptors"][0]["payloadType"], "USAGE");
        assert_eq!(json["intervals"][0]["payloads"][0]["values"][0], 7.56);

        let program = ProgramRequest::new("p".parse().unwrap())
            .with_interval_period(IntervalPeriod::new(StartTime::Now, Duration::Forever))
            .with_event_payload_descriptors(vec![kw()]);
        assert_eq!(
            program
                .event_payload_descriptor("IMPORT_CAPACITY_LIMIT")
                .unwrap()
                .units,
            Some(Unit::Kw)
        );
        assert!(program.interval_period.is_some());
    }

    #[test]
    fn every_object_type_announces_itself() {
        for t in ObjectType::ALL {
            assert!(t.announces().contains(&t), "{t} does not announce itself");
        }
    }

    #[test]
    fn a_cascade_is_announced_by_the_type_that_causes_it() {
        // Mirrors the storage layer's cascading foreign keys.
        assert!(ObjectType::Program.announces().contains(&ObjectType::Event));
        assert!(
            ObjectType::Program
                .announces()
                .contains(&ObjectType::Report)
        );
        assert!(
            ObjectType::Program
                .announces()
                .contains(&ObjectType::Subscription)
        );
        assert!(ObjectType::Event.announces().contains(&ObjectType::Report));
        assert!(ObjectType::Ven.announces().contains(&ObjectType::Resource));
    }

    #[test]
    fn priority_orders_most_important_first() {
        let mut ps = vec![Priority::UNSPECIFIED, Priority::new(10), Priority::new(0)];
        ps.sort();
        assert_eq!(
            ps,
            vec![Priority::new(0), Priority::new(10), Priority::UNSPECIFIED]
        );
    }

    #[test]
    fn one_ven_request_shape_serves_both_roles() {
        // One `venRequest`; the token decides who may set what `[CL API-02]`.
        let ven_written: VenRequest = serde_json::from_str(r#"{"venName":"ven-1"}"#).unwrap();
        assert_eq!(ven_written.ven_name.as_str(), "ven-1");
        assert!(ven_written.client_id.is_none());
        assert!(ven_written.targets.is_empty());

        let bl_written: VenRequest =
            serde_json::from_str(r#"{"clientID":"c1","venName":"ven-1","targets":["gold"]}"#)
                .unwrap();
        assert_eq!(bl_written.client_id.unwrap().as_str(), "c1");
        assert_eq!(bl_written.targets.len(), 1);
    }

    #[test]
    fn a_ven_request_needs_a_name() {
        assert!(serde_json::from_str::<VenRequest>(r#"{"clientID":"c1"}"#).is_err());
    }

    #[test]
    fn target_lists_are_bounded() {
        let many: alloc::vec::Vec<alloc::string::String> =
            (0..=128).map(|i| alloc::format!("t{i}")).collect();
        let too_many = serde_json::json!({ "programID": "p1", "targets": many });
        assert!(serde_json::from_value::<EventRequest>(too_many).is_err());

        // An empty nested list would match every VEN, so it is refused rather than stored.
        let empty_inner = r#"{"programID":"p1","nestedTargets":[[]]}"#;
        assert!(serde_json::from_str::<EventRequest>(empty_inner).is_err());

        let fine = r#"{"programID":"p1","nestedTargets":[["region-a","residential"]]}"#;
        let e: EventRequest = serde_json::from_str(fine).unwrap();
        assert_eq!(e.targeting().nested.len(), 1);
    }

    #[test]
    fn null_targets_deserialize_as_empty() {
        let e: EventRequest = serde_json::from_str(r#"{"programID":"p1","targets":null}"#).unwrap();
        assert!(e.targets.is_empty());
        // And are omitted on the way out rather than emitted as null.
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"programID":"p1"}"#);
    }

    #[test]
    fn report_descriptor_defaults_match_the_schema() {
        let rd: ReportDescriptor = serde_json::from_str(r#"{"payloadType":"USAGE"}"#).unwrap();
        assert_eq!(rd.start_interval, -1);
        assert_eq!(rd.num_intervals, -1);
        assert!(rd.historical);
        assert_eq!(rd.frequency, -1);
        assert_eq!(rd.repeat, 1);
        assert!(!rd.aggregate);
        assert_eq!(rd.report_intervals, ReportIntervals::Intervals);
    }

    #[test]
    fn event_round_trips_with_metadata_flattened() {
        let json = r#"{
            "id":"e1",
            "createdDateTime":"2026-02-10T16:00:00Z",
            "modificationDateTime":"2026-02-10T16:00:00Z",
            "objectType":"EVENT",
            "programID":"p1",
            "eventName":"test",
            "intervals":[{"id":0,"payloads":[{"type":"PRICE","values":[0.17]}]}]
        }"#;
        let e: Event = serde_json::from_str(json).unwrap();
        assert_eq!(e.object_type, ObjectType::Event);
        assert_eq!(e.content.program_id.as_str(), "p1");
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(e, back);
    }
}

#[cfg(test)]
mod converter_tests {
    use super::*;
    use crate::model::Value;
    use crate::std_shim::vec;
    use rust_decimal::Decimal;

    fn descriptor(json: &str) -> Result<ReportPayloadDescriptor, serde_json::Error> {
        serde_json::from_str(&format!(r#"{{"payloadType":"USAGE","accuracy":{json}}}"#))
    }

    /// `[UG §payloadLabel]`'s own example: two `USAGE` descriptors told apart by label, and payloads
    /// typed with the labels.
    #[test]
    fn a_label_finds_its_descriptor_and_a_bare_type_does_not_guess() {
        let report: ReportRequest = serde_json::from_str(
            r#"{"eventID": "0", "clientName": "myClient",
                "payloadDescriptors": [
                  {"payloadType": "USAGE", "readingType": "DIRECT_READ", "units": "KWH",
                   "payloadLabel": "USAGE_DIRECT_READ_KWH"},
                  {"payloadType": "USAGE", "readingType": "DIRECT_READ", "units": "VOLTS",
                   "payloadLabel": "USAGE_DIRECT_READ_V"}],
                "resources": [{"resourceName": "RESOURCE_1", "intervals": [{"id": 0, "payloads": [
                  {"type": "USAGE_DIRECT_READ_KWH", "values": [0.17]},
                  {"type": "USAGE_DIRECT_READ_V", "values": [230]}]}]}]}"#,
        )
        .unwrap();
        let volts = report.payload_descriptor("USAGE_DIRECT_READ_V").unwrap();
        assert_eq!(volts.units, Some(Unit::Volts));
        assert_eq!(
            report
                .payload_descriptor("USAGE_DIRECT_READ_KWH")
                .unwrap()
                .units,
            Some(Unit::Kwh)
        );
        assert!(
            report.payload_descriptor("USAGE").is_none(),
            "two labelled USAGE descriptors leave a bare USAGE payload nothing to choose between"
        );
        let descriptors = report.payload_descriptors.as_deref().unwrap();
        let payload = &report.resources[0].intervals[0].payloads[1];
        assert_eq!(
            resolve_payload_type(&payload.value_type, descriptors).as_str(),
            "USAGE"
        );
        let private: PayloadType = "X_PRIVATE".parse().unwrap();
        assert_eq!(
            resolve_payload_type(&private, descriptors),
            &private,
            "an unlabelled type is its own"
        );
    }

    fn conditioned(conditions: serde_json::Value, reading: bool) -> ReportDescriptor {
        let mut json =
            serde_json::json!({ "payloadType": "USAGE", "frequency": 0, "conditions": conditions });
        if reading {
            json["readingType"] = "DIRECT_READ".into();
        }
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn conditions_read_both_thresholds_and_keep_what_they_do_not_know() {
        let d = conditioned(
            serde_json::json!([
                { "type": "DELTA_ABSOLUTE", "values": [2000] },
                { "type": "DELTA_RELATIVE", "values": [0.2] },
                { "type": "DELTA_SOMETHING_LATER", "values": [1] }
            ]),
            true,
        );
        let c = d.conditions().unwrap().unwrap();
        assert_eq!(c.absolute, Some(rust_decimal::Decimal::from(2000)));
        assert_eq!(c.relative, Some(rust_decimal::Decimal::new(2, 1)));
        assert_eq!(c.unknown.len(), 1);
        assert_eq!(
            ReportDescriptor::new(PayloadType::new("USAGE").unwrap()).conditions(),
            Ok(None)
        );
    }

    #[test]
    fn conditions_that_cannot_be_acted_on_are_refused() {
        // As in the User Guide's "Ad hoc Report" example, which lacks a readingType.
        let rbe = serde_json::json!([{ "type": "DELTA_ABSOLUTE", "values": [2000] }]);
        assert_eq!(
            conditioned(rbe, false).conditions(),
            Err(ConditionError::NoReadingType)
        );
        for (bad, want) in [
            (
                serde_json::json!([{ "type": "DELTA_RELATIVE", "values": [0.1, 0.2] }]),
                ConditionError::Malformed {
                    kind: "DELTA_RELATIVE",
                },
            ),
            (
                serde_json::json!([{ "type": "DELTA_ABSOLUTE", "values": [-1] }]),
                ConditionError::Malformed {
                    kind: "DELTA_ABSOLUTE",
                },
            ),
            (
                serde_json::json!([{ "type": "DELTA_ABSOLUTE", "values": ["5"] }]),
                ConditionError::Malformed {
                    kind: "DELTA_ABSOLUTE",
                },
            ),
            (
                serde_json::json!([
                    { "type": "DELTA_ABSOLUTE", "values": [1] },
                    { "type": "DELTA_ABSOLUTE", "values": [2] }
                ]),
                ConditionError::Duplicate {
                    kind: "DELTA_ABSOLUTE",
                },
            ),
        ] {
            assert_eq!(conditioned(bad, true).conditions(), Err(want));
        }
    }

    #[test]
    fn a_label_wins_over_a_type_of_the_same_name() {
        let descriptors: Vec<EventPayloadDescriptor> = serde_json::from_str(
            r#"[{"payloadType": "PRICE", "units": "KWH"},
                {"payloadType": "CURVE", "payloadLabel": "PRICE",
                 "curveUnits": {"xUnits": "HZ", "yUnits": "W"}}]"#,
        )
        .unwrap();
        let found = find_descriptor(&descriptors, "PRICE").unwrap();
        assert_eq!(found.payload_type.as_str(), "CURVE");
        // `[CL API-20]`: the curve's axis units arrive with the descriptor the label finds.
        let units = found.curve_units.as_ref().unwrap();
        assert_eq!(
            (units.x_units.as_str(), units.y_units.as_str()),
            ("HZ", "W")
        );
    }

    #[test]
    fn accuracy_is_an_exact_decimal_on_the_wire_and_in_memory() {
        let d = descriptor("0.1").unwrap();
        assert_eq!(d.accuracy, Some(Decimal::new(1, 1)));
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains(r#""accuracy":0.1"#), "{json}");
        assert_eq!(descriptor("1").unwrap().accuracy, Some(Decimal::ONE));
        assert_eq!(
            descriptor(r#""0.25""#).unwrap().accuracy,
            Some(Decimal::new(25, 2))
        );
        assert_eq!(descriptor("null").unwrap().accuracy, None);
        let absent: ReportPayloadDescriptor =
            serde_json::from_str(r#"{"payloadType":"USAGE"}"#).unwrap();
        assert_eq!(absent.accuracy, None);
        assert!(!serde_json::to_string(&absent).unwrap().contains("accuracy"));
    }

    #[test]
    fn accuracy_out_of_range_or_not_a_number_is_refused() {
        assert!(descriptor("1e100").is_err());
        assert!(descriptor(r#""abc""#).is_err());
    }

    fn program_and_event(program_id: &str, event_descriptors: &str) -> (Program, Event) {
        let program: Program = serde_json::from_str(&format!(
            r#"{{"id": "{program_id}", "createdDateTime": "2026-03-13T12:00:00Z",
                "modificationDateTime": "2026-03-13T12:00:00Z", "programName": "caps",
                "reportPayloadDescriptors": [
                  {{"payloadType": "IMPORT_CAPACITY_LIMIT", "units": "KWH"}},
                  {{"payloadType": "USAGE", "units": "KWH"}}],
                "eventPayloadDescriptors": [
                  {{"payloadType": "IMPORT_CAPACITY_LIMIT", "units": "KW"}}]}}"#
        ))
        .unwrap();
        let event: Event = serde_json::from_str(&format!(
            r#"{{"id": "e1", "programID": "p1", "createdDateTime": "2026-03-13T12:00:00Z",
                "modificationDateTime": "2026-03-13T12:00:00Z"{event_descriptors}}}"#
        ))
        .unwrap();
        (program, event)
    }

    #[test]
    fn the_program_supplies_default_descriptors_ug_7_6() {
        let (program, event) = program_and_event("p1", "");
        let limit = event
            .payload_descriptor_in(&program, "IMPORT_CAPACITY_LIMIT")
            .unwrap();
        assert_eq!(
            limit.units,
            Some(Unit::Kw),
            "the event flavour, not the report one before it"
        );
        assert!(
            event.payload_descriptor_in(&program, "USAGE").is_none(),
            "a report default never answers an event"
        );
        assert_eq!(
            program
                .content
                .report_payload_descriptor("USAGE")
                .unwrap()
                .units,
            Some(Unit::Kwh)
        );
        assert!(program.content.event_payload_descriptor("PRICE").is_none());
    }

    #[test]
    fn the_program_supplies_report_defaults_through_the_event() {
        let (program, event) = program_and_event("p1", "");
        let report: Report = serde_json::from_value(serde_json::json!({
            "id": "r1", "createdDateTime": "2026-01-01T00:00:00Z",
            "modificationDateTime": "2026-01-01T00:00:00Z", "objectType": "REPORT",
            "eventID": event.id, "clientID": "ven-1", "clientName": "ven", "resources": []
        }))
        .unwrap();
        let usage = report
            .payload_descriptor_in(&event, &program, "USAGE")
            .unwrap();
        assert_eq!(usage.units, Some(Unit::Kwh));

        let (other, _) = program_and_event("p2", "");
        assert!(
            report
                .payload_descriptor_in(&event, &other, "USAGE")
                .is_none(),
            "a programme the event does not belong to contributes nothing"
        );
        let mut stranger = event.clone();
        stranger.id = ObjectId::new("e2").unwrap();
        assert!(
            report
                .payload_descriptor_in(&stranger, &program, "USAGE")
                .is_none(),
            "an event the report does not answer contributes nothing"
        );
    }

    #[test]
    fn a_program_the_event_does_not_belong_to_contributes_nothing() {
        let (other, event) = program_and_event("p2", "");
        assert!(
            event
                .payload_descriptor_in(&other, "IMPORT_CAPACITY_LIMIT")
                .is_none()
        );
    }

    #[test]
    fn the_events_own_descriptor_wins_whole() {
        let (program, event) = program_and_event(
            "p1",
            r#", "payloadDescriptors": [{"payloadType": "IMPORT_CAPACITY_LIMIT"}]"#,
        );
        let limit = event
            .payload_descriptor_in(&program, "IMPORT_CAPACITY_LIMIT")
            .unwrap();
        assert_eq!(
            limit.units, None,
            "fields are not merged from the programme"
        );
    }

    #[test]
    fn payloads_and_descriptors_are_found_by_type() {
        let limit = PayloadType::new("IMPORT_CAPACITY_LIMIT").unwrap();
        let interval = Interval::new(0, vec![ValuesMap::single(limit.clone(), 7)]);
        assert_eq!(
            interval.payload("IMPORT_CAPACITY_LIMIT").unwrap().values,
            [Value::Integer(7)]
        );
        assert_eq!(interval.payload(&limit), interval.payload(limit.as_str()));
        assert!(interval.payload("EXPORT_CAPACITY_LIMIT").is_none());

        let mut event = EventRequest::new(ObjectId::new("p").unwrap());
        assert!(event.payload_descriptor(&limit).is_none());
        event.payload_descriptors = Some(vec![
            EventPayloadDescriptor::new(limit.clone()).with_units(Unit::Kw),
        ]);
        assert_eq!(
            event.payload_descriptor(&limit).unwrap().units,
            Some(Unit::Kw)
        );
        assert!(event.payload_descriptor("PRICE").is_none());

        let mut report = ReportRequest::new(
            ObjectId::new("e").unwrap(),
            ClientName::new("c").unwrap(),
            vec![],
        );
        report.payload_descriptors = Some(vec![descriptor("0.5").unwrap()]);
        assert_eq!(
            report.payload_descriptor("USAGE").unwrap().accuracy,
            Some(Decimal::new(5, 1))
        );
        assert!(report.payload_descriptor("DEMAND").is_none());
    }
}
