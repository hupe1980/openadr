//! RFC 3339 timestamps and ISO 8601 durations for OpenADR schedules.
//!
//! The User Guide (§7.3) defines `0001-01-01` as [`StartTime::Now`] for an
//! interval start and `P9999Y` as [`Duration::Forever`] for a duration.

use crate::std_shim::{String, ToString, format};
use core::{fmt, str::FromStr};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Unexpected};

/// An instant on the wire: RFC 3339, whole seconds, `Z` or an offset `[Def §Datetime]`.
///
/// OpenADR 3 1.1.0 narrows RFC 3339 `[CL DEF-02, API-04]`: a capital `T`, a capital `Z` for UTC,
/// never the `-00:00` offset, and no fractional seconds — so a value is exactly 20 characters
/// (`2026-01-20T01:01:00Z`) or 25 (`2026-01-20T02:01:00+01:00`). Parsing enforces exactly that,
/// which is what makes a VTN answer `400` to `2026-01-20T01:01:00.000Z` from JavaScript's
/// `toISOString()`.
///
/// The type holds nanoseconds, because a local clock measuring a wait to the next transition needs
/// better than a second (D-122). The wire does not: **serializing an instant with a fraction of a
/// second fails**, naming the instant, rather than moving it. Floor it with
/// [`floor_second`](Self::floor_second) or build it from whole seconds. `Display` writes the
/// instant exactly, fraction included, so a log shows the value held. A VTN's clock ticks in whole
/// seconds, so nothing it stamps can trip this.
///
/// To exchange an instant with jiff, enable the `jiff` feature for `From` both ways; with any
/// other library, use [`as_second`](Self::as_second) and [`from_second`](Self::from_second).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub(crate) jiff::Timestamp);

impl Timestamp {
    /// The earliest representable instant.
    pub const MIN: Self = Self(jiff::Timestamp::MIN);
    /// The latest representable instant.
    pub const MAX: Self = Self(jiff::Timestamp::MAX);
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Self = Self(jiff::Timestamp::UNIX_EPOCH);

    /// Read the system clock.
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        Self(jiff::Timestamp::now())
    }

    /// The instant floored to the whole second: what the wire can carry `[CL API-04]`.
    #[must_use]
    pub fn floor_second(self) -> Self {
        let mut second = self.0.as_second();
        if self.0.subsec_nanosecond() < 0 {
            second -= 1;
        }
        jiff::Timestamp::from_second(second).map_or(self, Self)
    }

    /// Construct an instant from signed Unix seconds.
    pub fn from_second(seconds: i64) -> Result<Self, TimeError> {
        jiff::Timestamp::from_second(seconds)
            .map(Self)
            .map_err(out_of_range)
    }

    /// Construct an instant from signed Unix nanoseconds.
    pub fn from_nanosecond(nanoseconds: i128) -> Result<Self, TimeError> {
        jiff::Timestamp::from_nanosecond(nanoseconds)
            .map(Self)
            .map_err(out_of_range)
    }

    /// Whole seconds since the Unix epoch, truncated toward zero.
    pub fn as_second(self) -> i64 {
        self.0.as_second()
    }

    /// Nanoseconds since the Unix epoch.
    pub fn as_nanosecond(self) -> i128 {
        self.0.as_nanosecond()
    }

    /// Whether RFC 3339 can write the year: `0000` is its first.
    pub(crate) fn has_wire_year(self) -> bool {
        const YEAR_ZERO_NANOS: i128 = -62_167_219_200 * 1_000_000_000;
        self.as_nanosecond() >= YEAR_ZERO_NANOS
    }

    /// Add whole months in the UTC calendar, then an elapsed length. A day the month lacks becomes
    /// its last.
    pub(crate) fn checked_add_calendar(self, months: i64, nanos: i128) -> Result<Self, TimeError> {
        let month = if months == 0 {
            self
        } else {
            let span = jiff::Span::new().try_months(months).map_err(out_of_range)?;
            let zoned = self.0.to_zoned_datetime(jiff::tz::TimeZone::UTC);
            Self(zoned.checked_add(span).map_err(out_of_range)?.timestamp())
        };
        let total = month
            .as_nanosecond()
            .checked_add(nanos)
            .ok_or_else(|| TimeError::OutOfRange("the instant overflows".to_string()))?;
        Self::from_nanosecond(total)
    }

    /// Advance by an elapsed duration. For calendar units use [`Duration::checked_add_to`].
    pub fn checked_add(self, elapsed: core::time::Duration) -> Result<Self, TimeError> {
        self.0.checked_add(elapsed).map(Self).map_err(out_of_range)
    }

    /// Shift an instant by a signed number of whole seconds.
    pub fn checked_add_seconds(self, seconds: i64) -> Result<Self, TimeError> {
        self.0
            .checked_add(jiff::SignedDuration::from_secs(seconds))
            .map(Self)
            .map_err(out_of_range)
    }

    /// Go back by an elapsed duration.
    pub fn checked_sub(self, elapsed: core::time::Duration) -> Result<Self, TimeError> {
        self.0.checked_sub(elapsed).map(Self).map_err(out_of_range)
    }
}

/// Total: `Timestamp` spans exactly jiff's range.
#[cfg(feature = "jiff")]
impl From<jiff::Timestamp> for Timestamp {
    fn from(instant: jiff::Timestamp) -> Self {
        Self(instant)
    }
}

#[cfg(feature = "jiff")]
impl From<Timestamp> for jiff::Timestamp {
    fn from(instant: Timestamp) -> Self {
        instant.0
    }
}

fn out_of_range(error: jiff::Error) -> TimeError {
    TimeError::OutOfRange(error.to_string())
}

/// UTC with `Z`: the wire form for a whole second, and the fraction too when there is one.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for Timestamp {
    type Err = TimeError;

    /// The 1.1.0 form only `[Def §Datetime]` `[CL DEF-02, API-04]`. Whatever parses can be written.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || TimeError::Timestamp(text.to_string());
        if !is_rfc3339_seconds(text.as_bytes()) {
            return Err(bad());
        }
        let at = text
            .parse::<jiff::Timestamp>()
            .map(Self)
            .map_err(|_| bad())?;
        if at.has_wire_year() {
            Ok(at)
        } else {
            Err(bad())
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SS`, then `Z` or `±HH:MM` other than `-00:00`.
///
/// jiff reads more than this, such as a time without colons but with a fraction. It checks the
/// calendar; the clock is checked here, because it reads a leap second as the second before.
fn is_rfc3339_seconds(text: &[u8]) -> bool {
    let matches = |pattern: &[u8], text: &[u8]| {
        pattern.len() == text.len()
            && pattern.iter().zip(text).all(|(p, t)| match p {
                b'0' => t.is_ascii_digit(),
                _ => p == t,
            })
    };
    let at_most = |two: &[u8], max: &[u8; 2]| two <= max.as_slice();
    let Some((clock, zone)) = text.split_at_checked(19) else {
        return false;
    };
    let is_offset = (matches(b"+00:00", zone) || matches(b"-00:00", zone))
        && zone != b"-00:00"
        && at_most(&zone[1..3], b"23")
        && at_most(&zone[4..6], b"59");
    (zone == b"Z" || is_offset)
        && matches(b"0000-00-00T00:00:00", clock)
        && at_most(&clock[11..13], b"23")
        && at_most(&clock[14..16], b"59")
        && at_most(&clock[17..19], b"59")
}

/// Whole seconds from year 0 on `[CL API-04]`: any other instant is refused, never moved.
impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.subsec_nanosecond() != 0 {
            return Err(serde::ser::Error::custom(TimeError::SubSecond(
                self.to_string(),
            )));
        }
        if !self.has_wire_year() {
            return Err(serde::ser::Error::custom(TimeError::OutOfRange(format!(
                "{self} is before year 0, which RFC 3339 cannot write"
            ))));
        }
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Canonical rendering of the "now" sentinel when we serialize.
const NOW_CANONICAL: &str = "0001-01-01T00:00:00Z";

/// Canonical rendering of the "forever" sentinel when we serialize.
const FOREVER: &str = "P9999Y";

/// Recognize normalized forms of the forever sentinel, such as `P9999Y0M0DT0H0M0S`.
const FOREVER_YEARS: i64 = 9999;

/// Errors from parsing a spec time value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// Not a timestamp in the form OpenADR 3 1.1.0 requires.
    #[error(
        "invalid timestamp {0:?}: OpenADR wants RFC 3339 with a capital T, `Z` or an offset other \
         than -00:00, and whole seconds, such as 2026-01-20T01:01:00Z [CL DEF-02, API-04]"
    )]
    Timestamp(String),
    /// Not a valid ISO 8601 duration, or one the schema's pattern forbids.
    #[error("invalid ISO 8601 duration: {0}")]
    Duration(String),
    /// An instant with a fraction of a second, which the wire cannot carry.
    #[error(
        "{0} has a fraction of a second, and OpenADR carries whole seconds [CL API-04]: floor it \
         with Timestamp::floor_second, or build it from whole seconds"
    )]
    SubSecond(String),
    /// The caller requested a finite duration for the "forever" sentinel.
    #[error("expected a finite duration, received P9999Y")]
    ExpectedFinite,
    /// A time value or the result of arithmetic exceeds the representable range.
    #[error("time value out of range: {0}")]
    OutOfRange(String),
}

/// The start of an interval or of an event's set of intervals.
///
/// `Now` carries no timestamp on purpose: resolving it requires a clock, which the wire model does
/// not have. [`crate::core::IntervalExpander`] resolves it against an injected
/// [`Clock`](crate::core::Clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StartTime {
    /// The `0001-01-01` sentinel: start is "now" from the reader's point of view.
    Now,
    /// An absolute instant.
    At(Timestamp),
}

impl StartTime {
    /// The instant, if this is an absolute start.
    pub fn absolute(&self) -> Option<Timestamp> {
        match self {
            StartTime::Now => None,
            StartTime::At(t) => Some(*t),
        }
    }

    /// Resolve against a reference instant, mapping [`StartTime::Now`] to `now`.
    pub fn resolve(&self, now: Timestamp) -> Timestamp {
        match self {
            StartTime::Now => now,
            StartTime::At(t) => *t,
        }
    }

    /// Whether this is the "do it now" sentinel.
    pub fn is_now(&self) -> bool {
        matches!(self, StartTime::Now)
    }
}

impl From<Timestamp> for StartTime {
    fn from(t: Timestamp) -> Self {
        StartTime::At(t)
    }
}

impl FromStr for StartTime {
    type Err = TimeError;

    /// A 1.1.0 timestamp; the instant `0001-01-01T00:00:00Z`, however its offset is written, is
    /// the "now" sentinel.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let at: Timestamp = s.parse()?;
        if at.to_string() == NOW_CANONICAL {
            Ok(StartTime::Now)
        } else {
            Ok(StartTime::At(at))
        }
    }
}

impl fmt::Display for StartTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartTime::Now => f.write_str(NOW_CANONICAL),
            StartTime::At(t) => write!(f, "{t}"),
        }
    }
}

impl Serialize for StartTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            StartTime::Now => s.serialize_str(NOW_CANONICAL),
            StartTime::At(t) => t.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for StartTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        // The parse error names the 1.1.0 rule, which is what a developer sent a `400` needs.
        s.parse::<StartTime>().map_err(serde::de::Error::custom)
    }
}

/// An ISO 8601 duration, with the `P9999Y` "forever" sentinel lifted into the type.
///
/// Equality is *fieldwise*: `PT60M` and `PT1H` are different durations here, because they render
/// differently on the wire and a round trip must be lossless. Use [`Duration::as_secs`] to compare
/// lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Duration {
    /// `P9999Y` — unbounded.
    Forever,
    /// A bounded span.
    Finite(FiniteDuration),
}

/// A bounded OpenADR duration. Calendar units retain their meaning until
/// [`checked_add_to`](Self::checked_add_to) applies them at a UTC instant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "Duration", into = "Duration")]
pub struct FiniteDuration(jiff::Span);

impl From<FiniteDuration> for Duration {
    fn from(span: FiniteDuration) -> Self {
        Self::Finite(span)
    }
}

impl TryFrom<Duration> for FiniteDuration {
    type Error = TimeError;

    fn try_from(duration: Duration) -> Result<Self, Self::Error> {
        match duration {
            Duration::Finite(span) => Ok(span),
            Duration::Forever => Err(TimeError::ExpectedFinite),
        }
    }
}

impl FromStr for FiniteDuration {
    type Err = TimeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<Duration>()?.try_into()
    }
}

impl PartialEq for FiniteDuration {
    fn eq(&self, other: &Self) -> bool {
        self.0.fieldwise() == other.0.fieldwise()
    }
}

impl Eq for FiniteDuration {}

impl FiniteDuration {
    /// Apply the span in the UTC calendar.
    pub fn checked_add_to(&self, at: Timestamp) -> Result<Timestamp, TimeError> {
        let (months, nanos) = self.parts();
        at.checked_add_calendar(months, nanos)
    }

    /// Whole months, and the rest in nanoseconds: a UTC day is always 24 hours.
    pub(crate) fn parts(&self) -> (i64, i128) {
        let span = self.0;
        let months = i64::from(span.get_years()) * 12 + i64::from(span.get_months());
        let secs = i128::from(span.get_weeks()) * 7 * 86_400
            + i128::from(span.get_days()) * 86_400
            + i128::from(span.get_hours()) * 3_600
            + i128::from(span.get_minutes()) * 60
            + i128::from(span.get_seconds());
        let nanos = secs * 1_000_000_000
            + i128::from(span.get_milliseconds()) * 1_000_000
            + i128::from(span.get_microseconds()) * 1_000
            + i128::from(span.get_nanoseconds());
        (months, nanos)
    }

    /// Length in nanoseconds, if the span contains no years or months.
    pub fn as_nanos(&self) -> Option<i128> {
        match self.parts() {
            (0, nanos) => Some(nanos),
            _ => None,
        }
    }
}

impl Duration {
    /// A zero-length span, `PT0S`.
    ///
    /// Not a default: 1.1.0's `duration` defaults to `null`, and an absent duration means "not
    /// stated", which is not "zero" — an absent `event.duration` does not truncate the event
    /// `[CL API-06]`. So `Duration` has no `Default`.
    pub fn zero() -> Self {
        Duration::Finite(FiniteDuration(jiff::Span::new()))
    }

    /// A span of whole seconds, balanced as the User Guide writes durations: `3600` is `PT1H`.
    pub fn from_secs(secs: i64) -> Result<Self, TimeError> {
        Self::balanced(jiff::SignedDuration::from_secs(secs))
    }

    /// A span of nanoseconds, balanced into hours, minutes and seconds: `PT1H30M0.5S`.
    pub fn from_nanos(nanos: i128) -> Result<Self, TimeError> {
        let duration = jiff::SignedDuration::try_from_nanos_i128(nanos)
            .ok_or_else(|| TimeError::OutOfRange("duration overflows i64 seconds".to_string()))?;
        Self::balanced(duration)
    }

    /// Hours as the largest unit: no calendar unit, so no anchor is needed to read the length.
    fn balanced(duration: jiff::SignedDuration) -> Result<Self, TimeError> {
        jiff::Span::try_from(duration)
            .and_then(|span| span.round(jiff::SpanRound::new().largest(jiff::Unit::Hour)))
            .map(|span| Duration::Finite(FiniteDuration(span)))
            .map_err(out_of_range)
    }

    /// Whether this is the unbounded sentinel.
    pub fn is_forever(&self) -> bool {
        matches!(self, Duration::Forever)
    }

    /// Whether this duration runs backwards.
    ///
    /// The schema's pattern begins `^(-?)P`, so a negative duration is *well formed* and meaningless
    /// everywhere OpenADR puts one — the sign is an artefact of a generic ISO 8601 regex. The wire
    /// model therefore parses one, so a client can say what it received, and the VTN refuses it at
    /// the boundary, where a rule about meaning belongs (D-126).
    pub fn is_negative(&self) -> bool {
        match self {
            Duration::Forever => false,
            Duration::Finite(s) => s.0.is_negative(),
        }
    }

    /// Whether this is a zero-length span (used to cancel an event, User Guide §7.9).
    pub fn is_zero(&self) -> bool {
        match self {
            Duration::Forever => false,
            Duration::Finite(s) => s.0.is_zero(),
        }
    }

    /// The underlying span, if bounded.
    pub fn span(&self) -> Option<&FiniteDuration> {
        match self {
            Duration::Forever => None,
            Duration::Finite(s) => Some(s),
        }
    }

    /// Add this duration to an instant.
    ///
    /// Returns `Ok(None)` for [`Duration::Forever`] — the caller decides what an unbounded end
    /// means in its context. Calendar units (`Y`, `M`, `W`, `D`) are resolved against UTC, so a
    /// month added to 31 January lands on 28/29 February rather than overflowing.
    pub fn checked_add_to(&self, at: Timestamp) -> Result<Option<Timestamp>, TimeError> {
        self.span().map(|span| span.checked_add_to(at)).transpose()
    }

    /// Length in seconds, if bounded and free of years and months.
    ///
    /// Weeks and days use 24-hour UTC days. Use [`Duration::checked_add_to`] to
    /// resolve years and months at an anchor instant. Fractions truncate towards zero.
    pub fn as_secs(&self) -> Option<i64> {
        i64::try_from(self.as_nanos()? / 1_000_000_000).ok()
    }

    /// Length in nanoseconds, if bounded and free of years and months.
    pub fn as_nanos(&self) -> Option<i128> {
        self.span()?.as_nanos()
    }
}

/// Balanced like [`Duration::from_nanos`]; fails beyond the span range (about 20 000 years).
impl TryFrom<core::time::Duration> for Duration {
    type Error = TimeError;

    fn try_from(elapsed: core::time::Duration) -> Result<Self, Self::Error> {
        Self::balanced(jiff::SignedDuration::try_from(elapsed).map_err(out_of_range)?)
    }
}

/// Balanced like [`Duration::from_nanos`]; fails beyond the span range (about 20 000 years).
#[cfg(feature = "jiff")]
impl TryFrom<jiff::SignedDuration> for Duration {
    type Error = TimeError;

    fn try_from(duration: jiff::SignedDuration) -> Result<Self, Self::Error> {
        Self::balanced(duration)
    }
}

/// An ISO 8601 duration in the schema's pattern; anything else is refused, which the VTN answers
/// with `400` `[Def §Duration]`.
impl FromStr for Duration {
    type Err = TimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case(FOREVER) {
            return Ok(Duration::Forever);
        }
        if !is_schema_duration(trimmed) {
            return Err(TimeError::Duration(trimmed.to_string()));
        }
        let span = trimmed
            .parse::<jiff::Span>()
            .map_err(|_| TimeError::Duration(trimmed.to_string()))?;
        if i64::from(span.get_years()) >= FOREVER_YEARS {
            return Ok(Duration::Forever);
        }
        Ok(Duration::Finite(FiniteDuration(span)))
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Duration::Forever => f.write_str(FOREVER),
            Duration::Finite(span) => fmt::Display::fmt(span, f),
        }
    }
}

impl fmt::Display for FiniteDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_zero() {
            f.write_str("PT0S")
        } else {
            // Always use ISO 8601, even when the caller requests alternate formatting.
            write!(f, "{}", self.0)
        }
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(|_| {
            serde::de::Error::invalid_value(Unexpected::Str(&s), &"an ISO 8601 duration")
        })
    }
}

/// The `duration` pattern, verbatim from `components/schemas/duration` in `openadr3.yaml`.
///
/// OpenADR permits fractional seconds and mutually exclusive day and week components.
pub const SCHEMA_DURATION_PATTERN: &str = r"^(-?)P(?=\d|T\d)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)([DW]))?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$";

/// Does this string match the specification's `duration` pattern?
///
/// The pattern is [`SCHEMA_DURATION_PATTERN`]. This is that regex as a state machine, because the
/// crate is `no_std` and a regex engine is not.
pub(crate) fn is_schema_duration(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'P' {
        return false;
    }
    i += 1;
    // Lookahead: `(?=\d|T\d)` — a bare "P" or "PT" is not a duration.
    match bytes.get(i) {
        Some(c) if c.is_ascii_digit() => {}
        Some(b'T') if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) => {}
        _ => return false,
    }

    let mut date_units = ['Y', 'M', 'D'].iter().peekable();
    // Date part: Y, then M, then exactly one of D or W.
    let mut seen_day_or_week = false;
    while i < bytes.len() && bytes[i] != b'T' {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return false;
        }
        match bytes[i] {
            b'Y' | b'M' => {
                // Y must precede M; both must precede D/W.
                if seen_day_or_week {
                    return false;
                }
                let want = if bytes[i] == b'Y' { 'Y' } else { 'M' };
                // Advance the expected-order cursor; out-of-order or repeated units fail.
                loop {
                    match date_units.next() {
                        Some(u) if *u == want => break,
                        Some(_) => continue,
                        None => return false,
                    }
                }
            }
            b'D' | b'W' => {
                if seen_day_or_week {
                    return false;
                }
                seen_day_or_week = true;
            }
            _ => return false,
        }
        i += 1;
    }

    if i == bytes.len() {
        return true;
    }
    // Time part: T, then H, M, S in order; only S may be fractional.
    //
    // A trailing `T` with nothing after it is *accepted*, because the pattern accepts it: every
    // component of the time group is optional, and the lookahead — which already rejected a bare
    // `P` and a bare `PT` — is the only thing that constrains emptiness. Rejecting it here was the
    // function being stricter than the rule it exists to state, which a property test against the
    // pattern found within two thousand cases (D-101). `jiff` refuses `P1YT` on the next line
    // anyway, so nothing downstream changes; what changes is that this function answers the
    // question it is named for.
    debug_assert_eq!(bytes[i], b'T');
    i += 1;
    let mut time_units = ['H', 'M', 'S'].iter().peekable();
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        let mut fractional = false;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == frac_start {
                return false;
            }
            fractional = true;
        }
        if i >= bytes.len() {
            return false;
        }
        let unit = bytes[i] as char;
        if fractional && unit != 'S' {
            return false;
        }
        loop {
            match time_units.next() {
                Some(u) if *u == unit => break,
                Some(_) => continue,
                None => return false,
            }
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{StartTime, Timestamp};

    #[cfg(feature = "jiff")]
    #[test]
    fn every_jiff_instant_round_trips() {
        use super::Timestamp;
        let nanos = jiff::Timestamp::from_nanosecond(1_773_446_400_123_456_789).unwrap();
        for instant in [
            jiff::Timestamp::MIN,
            jiff::Timestamp::MAX,
            jiff::Timestamp::UNIX_EPOCH,
            nanos,
        ] {
            let ours = Timestamp::from(instant);
            assert_eq!(ours.as_nanosecond(), instant.as_nanosecond());
            assert_eq!(jiff::Timestamp::from(ours), instant);
        }
    }

    #[test]
    fn a_sub_second_instant_is_refused_on_the_wire_not_moved() {
        // 16:00:00.5 written as 16:00:00 starts a cap half a second early, and says nothing.
        let at: Timestamp = "2026-01-01T16:00:00Z".parse().unwrap();
        let at = at
            .checked_add(core::time::Duration::from_millis(500))
            .unwrap();
        assert_eq!(at.to_string(), "2026-01-01T16:00:00.5Z");
        let err = serde_json::to_string(&at).unwrap_err().to_string();
        assert!(
            err.contains("2026-01-01T16:00:00.5Z")
                && err.contains("floor_second")
                && err.contains("API-04"),
            "{err}"
        );
        // The same instant nested in a start time, the way an event carries it.
        assert!(serde_json::to_string(&StartTime::At(at)).is_err());
        // Floored, it is the wire form.
        assert_eq!(
            serde_json::to_string(&at.floor_second()).unwrap(),
            r#""2026-01-01T16:00:00Z""#
        );
        // Floored, not truncated: before the epoch the fraction rounds down too.
        let before = Timestamp::from_nanosecond(-1).unwrap();
        assert!(serde_json::to_string(&before).is_err());
        assert_eq!(before.floor_second().as_second(), -1);
        assert_eq!(before.floor_second().to_string(), "1969-12-31T23:59:59Z");
        assert_eq!(
            serde_json::to_string(&StartTime::Now).unwrap(),
            r#""0001-01-01T00:00:00Z""#
        );
    }

    proptest::proptest! {
        /// Whole seconds round-trip byte for byte; any fraction is refused.
        #[test]
        fn the_wire_carries_whole_seconds_or_nothing(
            second in -62_135_596_800_i64..253_402_300_799,
            nanos in 0_u32..1_000_000_000,
        ) {
            let whole = Timestamp::from_second(second).unwrap();
            let json = serde_json::to_string(&whole).unwrap();
            proptest::prop_assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), whole);
            proptest::prop_assert_eq!(json.len(), 22);
            let at = whole.checked_add(core::time::Duration::from_nanos(u64::from(nanos))).unwrap();
            proptest::prop_assert_eq!(serde_json::to_string(&at).is_ok(), nanos == 0);
            proptest::prop_assert_eq!(at.floor_second(), whole);
        }
    }

    #[test]
    fn built_durations_read_as_the_user_guide_writes_them() {
        use super::Duration;
        // Hours largest, as the User Guide writes them: never PT3600S.
        for (nanos, text) in [
            (3_600_000_000_000_i128, "PT1H"),
            (900_000_000_000, "PT15M"),
            (5_400_500_000_000, "PT1H30M0.5S"),
            (-90_000_000_000, "-PT1M30S"),
            (0, "PT0S"),
            (259_200_000_000_001, "PT72H0.000000001S"),
        ] {
            let d = Duration::from_nanos(nanos).unwrap();
            assert_eq!(d.to_string(), text);
            assert_eq!(d.as_nanos(), Some(nanos));
        }
        assert_eq!(Duration::from_secs(3600).unwrap().to_string(), "PT1H");
        let elapsed = core::time::Duration::from_millis(5_400_500);
        assert_eq!(
            Duration::try_from(elapsed).unwrap().to_string(),
            "PT1H30M0.5S"
        );
        assert!(matches!(
            Duration::from_secs(i64::MAX),
            Err(super::TimeError::OutOfRange(_))
        ));
        assert!(Duration::try_from(core::time::Duration::MAX).is_err());
    }

    #[cfg(feature = "jiff")]
    #[test]
    fn a_jiff_duration_converts_balanced() {
        use super::Duration;
        let d = Duration::try_from(jiff::SignedDuration::from_mins(-15)).unwrap();
        assert_eq!(d.to_string(), "-PT15M");
        assert!(Duration::try_from(jiff::SignedDuration::MAX).is_err());
    }

    #[test]
    fn a_normalised_forever_is_still_forever() {
        // `P9999Y` is a magic string, and a peer that normalises durations sends the same value
        // written out in full. Read as an ordinary span it is 9999 years, which leaves the
        // representable range when added to any instant after the epoch — so the event does not
        // last for ever, it fails to expand and vanishes from the timeline.
        //
        // Found by running this crate's own conformance suite against another implementation,
        // which returns exactly this string.
        for spelling in [
            "P9999Y",
            "p9999y",
            "P9999Y0M0DT0H0M0S",
            "P9999Y0M",
            "P10000Y",
        ] {
            assert!(
                spelling.parse::<Duration>().unwrap().is_forever(),
                "{spelling} was not recognised as the forever sentinel"
            );
        }

        // And a duration that is merely long is still a duration.
        assert!(!"P9998Y".parse::<Duration>().unwrap().is_forever());
        assert!(!"P100Y".parse::<Duration>().unwrap().is_forever());
    }

    #[test]
    fn forever_is_always_written_as_the_sentinel() {
        // Liberal in what we accept, conservative in what we send: whichever spelling arrived, the
        // value that leaves is the one the specification names, because a peer that only knows the
        // literal has to recognise it.
        assert_eq!(
            "P9999Y0M0DT0H0M0S".parse::<Duration>().unwrap().to_string(),
            "P9999Y"
        );
    }

    use super::*;

    #[test]
    fn finite_duration_uses_the_wire_grammar_and_excludes_forever() {
        let month: FiniteDuration = serde_json::from_str(r#""P1M""#).unwrap();
        assert_eq!(serde_json::to_string(&month).unwrap(), r#""P1M""#);
        assert_eq!(
            "P9999Y0M".parse::<FiniteDuration>(),
            Err(TimeError::ExpectedFinite)
        );
        assert!(serde_json::from_str::<FiniteDuration>(r#""P9999Y""#).is_err());
        assert!("1h".parse::<FiniteDuration>().is_err());
    }

    #[test]
    fn timestamps_take_the_1_1_0_form_only() {
        // `[Def §Datetime]` `[CL DEF-02, API-04]`.
        for good in [
            "2026-01-20T01:01:00Z",
            "2026-01-20T02:01:00+01:00",
            "2026-01-20T00:01:00-01:00",
            "2026-01-20T01:01:00+00:00",
        ] {
            assert!(good.parse::<Timestamp>().is_ok(), "{good}");
        }
        for bad in [
            "2026-01-20t01:01:00Z",
            "2026-01-20T01:01:00z",
            "2026-01-20 01:01:00Z",
            "2026-01-20T01:01:00-00:00",
            "2026-01-20T01:01:00.000Z",
            "2026-01-20T01:01:00.123456Z",
            "2026-01-20T01:01:00",
            "2026-01-20",
            "2026-01-20T01:01Z",
            "",
        ] {
            assert!(bad.parse::<Timestamp>().is_err(), "{bad}");
            assert!(
                serde_json::from_str::<Timestamp>(&alloc::format!("{bad:?}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn what_reads_as_an_instant_can_be_written() {
        for refused in [
            "2026-01-20T010100.5Z",
            "2026-01-20T01:00:60Z",
            "0000-01-01T00:00:00+01:00",
            "2026-01-20T01:00:00+24:00",
            "2026-01-20T01:00:00+01:60",
            "2026-01-20T24:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-01-20T01:00:00\u{e9}",
        ] {
            assert!(refused.parse::<Timestamp>().is_err(), "{refused}");
        }
        let first = ts("0000-01-01T00:00:00Z");
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            r#""0000-01-01T00:00:00Z""#
        );
        let before = first.checked_add_seconds(-1).unwrap();
        assert!(serde_json::to_string(&before).is_err());
    }

    #[test]
    fn an_offset_reads_as_its_utc_instant_and_writes_as_z() {
        let at: Timestamp = serde_json::from_str(r#""1970-01-01T00:59:59+01:00""#).unwrap();
        assert_eq!(at.as_second(), -1);
        assert_eq!(
            serde_json::to_string(&at).unwrap(),
            r#""1969-12-31T23:59:59Z""#
        );
        let second = core::time::Duration::from_secs(1);
        assert_eq!(at.checked_add(second).unwrap(), Timestamp::UNIX_EPOCH);
        assert_eq!(Timestamp::UNIX_EPOCH.checked_sub(second).unwrap(), at);
        assert!(Timestamp::MAX.checked_add(second).is_err());
        assert!(Timestamp::MIN.checked_sub(second).is_err());
    }

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn the_now_sentinel_is_the_instant_not_a_spelling() {
        for form in ["0001-01-01T00:00:00Z", "0001-01-01T01:00:00+01:00"] {
            assert_eq!(form.parse::<StartTime>().unwrap(), StartTime::Now, "{form}");
        }
        // The bare-date and fractional spellings 3.1.0 readers accepted break `[CL DEF-02]`.
        for form in [
            "0001-01-01",
            "0001-01-01T00:00:00",
            "0001-01-01T00:00:00.000Z",
        ] {
            assert!(form.parse::<StartTime>().is_err(), "{form}");
        }
    }

    #[test]
    fn ordinary_timestamps_are_not_sentinels() {
        let t = "2026-02-11T12:00:00Z".parse::<StartTime>().unwrap();
        assert_eq!(t, StartTime::At(ts("2026-02-11T12:00:00Z")));
        assert!(!t.is_now());
    }

    #[test]
    fn now_round_trips_through_json_as_the_canonical_form() {
        let json = serde_json::to_string(&StartTime::Now).unwrap();
        assert_eq!(json, "\"0001-01-01T00:00:00Z\"");
        assert_eq!(
            serde_json::from_str::<StartTime>(&json).unwrap(),
            StartTime::Now
        );
    }

    #[test]
    fn forever_is_lifted_out_of_the_span_type() {
        let d: Duration = "P9999Y".parse().unwrap();
        assert!(d.is_forever());
        assert_eq!(d.to_string(), "P9999Y");
        assert_eq!(d.checked_add_to(ts("2026-01-01T00:00:00Z")).unwrap(), None);
    }

    #[test]
    fn durations_are_calendar_aware() {
        // One month from 31 January is 28 February, not 3 March.
        let d: Duration = "P1M".parse().unwrap();
        let end = d
            .checked_add_to(ts("2026-01-31T00:00:00Z"))
            .unwrap()
            .unwrap();
        assert_eq!(end.to_string(), "2026-02-28T00:00:00Z");
    }

    /// The hand-written state machine against the regex it claims to implement.
    ///
    /// `is_schema_duration` is the most intricate hand-written code in the crate — a byte-level
    /// state machine over an ordering rule with two mutually exclusive units and one optional
    /// fraction — and it exists only because the model is `no_std` and a regex engine is not. The
    /// examples below cover the cases somebody thought of. This covers the ones nobody did.
    ///
    /// The regex is [`SCHEMA_DURATION_PATTERN`], which `cargo xtask check-model` holds equal to the
    /// document's own `duration.pattern`, so a change upstream reaches this test rather than
    /// slipping past it. Rust's `regex` has no lookahead, so `(?=\d|T\d)` — "a bare `P` or `PT` is
    /// not a duration" — is applied separately and stated once here.
    fn reference(pattern: &regex::Regex, s: &str) -> bool {
        let lookahead = match s.strip_prefix('-').unwrap_or(s).strip_prefix('P') {
            Some(rest) => {
                let mut chars = rest.chars();
                match chars.next() {
                    Some(c) if c.is_ascii_digit() => true,
                    Some('T') => chars.next().is_some_and(|c| c.is_ascii_digit()),
                    _ => false,
                }
            }
            None => false,
        };
        lookahead && pattern.is_match(s)
    }

    fn schema_regex() -> regex::Regex {
        // The lookahead is applied by `reference`; everything else is the pattern verbatim.
        regex::Regex::new(&SCHEMA_DURATION_PATTERN.replace(r"(?=\d|T\d)", "")).expect("valid")
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

        /// Duration-shaped strings: the interesting half, because a generator of arbitrary bytes
        /// almost never produces one.
        #[test]
        fn the_state_machine_agrees_with_the_pattern_on_duration_shaped_input(
            s in r"-?P?[0-9]{0,3}[YMWDTHS.]?[0-9]{0,3}[YMWDTHS.]?[0-9]{0,4}[YMWDTHS.]?[0-9]{0,2}[YMWDTHS]?"
        ) {
            let pattern = schema_regex();
            proptest::prop_assert_eq!(
                is_schema_duration(&s),
                reference(&pattern, &s),
                "the state machine and the schema's own pattern disagree about {:?}",
                s
            );
        }

        /// And arbitrary text, because "what does it do with nonsense" is the other half.
        #[test]
        fn the_state_machine_agrees_with_the_pattern_on_anything(s in ".{0,24}") {
            let pattern = schema_regex();
            proptest::prop_assert_eq!(
                is_schema_duration(&s),
                reference(&pattern, &s),
                "the state machine and the schema's own pattern disagree about {:?}",
                s
            );
        }
    }

    #[test]
    fn a_trailing_t_matches_the_pattern_and_still_does_not_parse() {
        // The pattern accepts `P1YT` — every component of the time group is optional — so
        // `is_schema_duration` does too. `jiff` is what refuses it, which is the right division:
        // the pre-filter states the schema's rule and the parser states ISO 8601's.
        assert!(is_schema_duration("P1YT"));
        assert!(is_schema_duration("P0WT"));
        assert!("P1YT".parse::<Duration>().is_err());
        // And the lookahead still refuses the two the pattern refuses.
        assert!(!is_schema_duration("P"));
        assert!(!is_schema_duration("PT"));
    }

    #[test]
    fn schema_pattern_rejects_what_iso_8601_would_allow() {
        assert!("PT1H".parse::<Duration>().is_ok());
        assert!("PT15M".parse::<Duration>().is_ok());
        assert!("P1DT2H3M4.5S".parse::<Duration>().is_ok());
        assert!("P2W".parse::<Duration>().is_ok());
        // The pattern begins `^(-?)P`, so this is well formed and parses. What it is not is
        // *meaningful*, which is a question for whoever is being asked to act on it: the VTN
        // refuses an event carrying one (D-126).
        let backwards: Duration = "-PT1H".parse().unwrap();
        assert!(backwards.is_negative());
        assert!(!"PT1H".parse::<Duration>().unwrap().is_negative());
        assert!(!"PT0S".parse::<Duration>().unwrap().is_negative());
        assert!(!"P9999Y".parse::<Duration>().unwrap().is_negative());

        // Fractional hours/minutes are outside the schema pattern.
        assert!("PT1.5H".parse::<Duration>().is_err());
        // Bare designators.
        assert!("P".parse::<Duration>().is_err());
        assert!("PT".parse::<Duration>().is_err());
        // Out-of-order units.
        assert!("PT1M1H".parse::<Duration>().is_err());
        // Days and weeks together.
        assert!("P1W1D".parse::<Duration>().is_err());
        // Not a duration at all.
        assert!("1h".parse::<Duration>().is_err());
    }

    #[test]
    fn every_duration_renders_as_iso_8601_not_a_friendly_string() {
        // Regression: jiff's alternate format produces "3600s", which no peer would accept.
        for text in [
            "PT1H",
            "PT15M",
            "P1D",
            "P1DT2H3M4S",
            "P2W",
            "PT0S",
            "P9999Y",
        ] {
            let d: Duration = text.parse().unwrap();
            let rendered = d.to_string();
            assert!(
                rendered.starts_with('P') || rendered.starts_with("-P"),
                "{text} rendered as {rendered}, which is not an ISO 8601 duration"
            );
            assert_eq!(
                rendered.parse::<Duration>().unwrap(),
                d,
                "round trip of {text}"
            );
        }
    }

    #[test]
    fn sub_second_components_count_towards_the_length() {
        let d: Duration = "PT1.5S".parse().unwrap();
        assert_eq!(d.as_nanos(), Some(1_500_000_000));
        assert_eq!(d.as_secs(), Some(1));
    }

    #[test]
    fn zero_renders_as_pt0s() {
        assert_eq!(Duration::zero().to_string(), "PT0S");
        assert!(Duration::zero().is_zero());
    }
}
