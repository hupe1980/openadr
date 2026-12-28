//! Payload values: `valuesMap`, `point`, units, and the numeric policy.
//!
//! ## Why `Decimal` and not `f64`
//!
//! Payload values are prices, fees, capacities and percentages. Adding them up in binary floating
//! point produces the classic `0.1 + 0.2 != 0.3` artefacts, which in this domain means a settlement
//! discrepancy. [`Value::Number`] therefore holds a [`Decimal`] so payload calculations
//! use base-10 arithmetic.
//!
//! On the wire a value stays a JSON number (never a string — that would break every other
//! implementation). Fractional numbers cross as binary64, exactly or not at all; [`Value::Number`]
//! states the rule.

use crate::std_shim::{String, ToString, Vec, format};
use core::{fmt, str::FromStr};
use rust_decimal::{Decimal, prelude::ToPrimitive};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
};

use super::ids::{IdentifierError, PrivateString};

/// A `point`: a pair of coordinates, used for volt-var and volt-watt curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Point {
    /// Value on the x axis.
    #[serde(with = "decimal_as_number")]
    pub x: Decimal,
    /// Value on the y axis.
    #[serde(with = "decimal_as_number")]
    pub y: Decimal,
}

impl Point {
    /// Build a point.
    pub fn new(x: Decimal, y: Decimal) -> Self {
        Self { x, y }
    }
}

/// The longest string value, in characters `[CL API-04]`.
const MAX_STRING_VALUE: usize = 8000;

/// One entry of a `valuesMap.values` array.
///
/// The specification types this as `anyOf: [number, integer, string, boolean, point]`. Which
/// variant is legal depends on the payload `type`; see [`crate::schema`].
///
/// # Equality
///
/// Equality is **semantic, not representational**: `Integer(60)` equals `Number(60)`. JSON has a
/// single number type, so `60` and `60.0` are the same value, and which variant a parse produces
/// depends only on how the peer happened to write it. Comparing representations instead would make
/// a round trip through JSON fail to equal itself.
#[derive(Debug, Clone)]
pub enum Value {
    /// A JSON integer.
    Integer(i64),
    /// A JSON number, held as an exact decimal.
    ///
    /// Fractional values travel as binary64, as every JSON parser without arbitrary precision
    /// reads them. So the codec is exact or it refuses:
    ///
    /// - **Writing** fails, naming the value, unless binary64 carries it exactly. Every decimal of
    ///   up to 15 significant digits does; `9007199254740.993` does not.
    /// - **Reading** yields the shortest decimal that rounds to the peer's binary64 (`0.1`, not
    ///   `0.1000000000000000055…`), so anything read writes back as the same number.
    ///
    /// Digits beyond binary64 in a peer's token are lost in its parse, not detectable here.
    /// The rule holds unchanged when another dependency enables `serde_json/arbitrary_precision`.
    Number(Decimal),
    /// A JSON boolean.
    Boolean(bool),
    /// A JSON string — an enumerated tag such as `"BAD"`, or a private extension value.
    String(String),
    /// A curve point.
    Point(Point),
}

impl Value {
    /// Interpret as a decimal, widening integers.
    pub fn as_decimal(&self) -> Option<Decimal> {
        match self {
            Value::Integer(i) => Some(Decimal::from(*i)),
            Value::Number(d) => Some(*d),
            _ => None,
        }
    }

    /// Interpret as an integer, accepting decimals with no fractional part.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Value::Integer(i) => Some(*i),
            Value::Number(d) if d.fract().is_zero() => d.to_i64(),
            _ => None,
        }
    }

    /// Borrow as a string, if this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// A short name for the JSON type, for error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "integer",
            Value::Number(_) => "number",
            Value::Boolean(_) => "boolean",
            Value::String(_) => "string",
            Value::Point(_) => "point",
        }
    }
}

/// The value as a person reads it: `0.1785`, `true`, `BAD`, `(1, 2)`.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Integer(n) => write!(f, "{n}"),
            Value::Number(d) => write!(f, "{}", d.normalize()),
            Value::Boolean(b) => write!(f, "{b}"),
            Value::String(s) => f.write_str(s),
            Value::Point(p) => write!(f, "({}, {})", p.x.normalize(), p.y.normalize()),
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            // Numeric variants compare by value, across the integer/number split.
            (Value::Integer(_) | Value::Number(_), Value::Integer(_) | Value::Number(_)) => {
                self.as_decimal() == other.as_decimal()
            }
            (Value::Boolean(a), Value::Boolean(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Point(a), Value::Point(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Integer(v)
    }
}
impl From<Decimal> for Value {
    fn from(v: Decimal) -> Self {
        Value::Number(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Boolean(v)
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.to_string())
    }
}
impl From<Point> for Value {
    fn from(v: Point) -> Self {
        Value::Point(v)
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Integer(i) => s.serialize_i64(*i),
            Value::Number(d) => decimal_as_number::serialize(d, s),
            Value::Boolean(b) => s.serialize_bool(*b),
            Value::String(v) => s.serialize_str(v),
            Value::Point(p) => p.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;

        impl<'de> Visitor<'de> for V {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a number, integer, string, boolean or point")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Boolean(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
                Ok(Value::Integer(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
                i64::try_from(v).map(Value::Integer).map_err(|_| {
                    E::custom(format!(
                        "integer {v} does not fit in a signed 64-bit integer"
                    ))
                })
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                decimal_from_f64::<E>(v).map(Value::Number)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
                self.visit_string(v.to_string())
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
                let len = v.chars().count();
                if len > MAX_STRING_VALUE {
                    return Err(E::invalid_length(
                        len,
                        &"at most 8000 characters [CL API-04]",
                    ));
                }
                Ok(Value::String(v))
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Value, M::Error> {
                // Arbitrary-precision JSON numbers also arrive through visit_map, including
                // inside flattened events. Let serde_json recognize its own representation.
                #[derive(Deserialize)]
                #[serde(
                    untagged,
                    expecting = "a JSON number or a point with numeric `x` and `y` coordinates"
                )]
                enum NumberOrPoint {
                    Number(serde_json::Number),
                    Point(Point),
                }

                match NumberOrPoint::deserialize(MapAccessDeserializer::new(map))? {
                    NumberOrPoint::Point(p) => Ok(Value::Point(p)),
                    NumberOrPoint::Number(n) => match n.as_i64() {
                        Some(i) => Ok(Value::Integer(i)),
                        None => decimal_from_json_fraction(&n).map(Value::Number),
                    },
                }
            }
        }

        d.deserialize_any(V)
    }
}

fn decimal_from_json_fraction<E: de::Error>(n: &serde_json::Number) -> Result<Decimal, E> {
    // as_f64 alone also rounds oversized integer tokens into the decimal range.
    if !n.is_f64() {
        return Err(E::custom("number is outside the supported numeric range"));
    }
    let f = n
        .as_f64()
        .ok_or_else(|| E::custom("number is outside the decimal range"))?;
    decimal_from_f64(f)
}

/// The decimal a binary64 means: the shortest one that rounds to it.
///
/// `Decimal::try_from(f64)` keeps fewer digits (`9007199254740.992` becomes `…99`), so a value read
/// that way would not write back as the same number.
fn decimal_from_f64<E: de::Error>(v: f64) -> Result<Decimal, E> {
    shortest_decimal(v).ok_or_else(|| E::custom(format!("{v} is not representable as a decimal")))
}

fn shortest_decimal(v: f64) -> Option<Decimal> {
    // `Display` for f64 prints the shortest round-trip digits, without an exponent.
    Decimal::from_str_exact(&format!("{v}")).ok()
}

/// Whether a decimal travels as a JSON number unchanged: an `i64`, or a value equal to the
/// shortest form of its nearest binary64.
fn is_wire_exact(d: &Decimal) -> bool {
    if d.fract().is_zero() && d.to_i64().is_some() {
        return true;
    }
    // `Decimal::to_f64` is not correctly rounded in rust_decimal 1.43; parsing the text is.
    format!("{d}")
        .parse::<f64>()
        .ok()
        .and_then(shortest_decimal)
        == Some(*d)
}

fn not_wire_exact(d: &Decimal) -> String {
    format!(
        "{d} has more significant digits than a JSON number carries exactly (binary64, about 15)"
    )
}

/// Serialize a [`Decimal`] as a JSON number.
///
/// `rust_decimal` serializes as a *string* by default, which no other OpenADR implementation would
/// accept, so every decimal field routes through here.
///
/// A value with no fractional part is emitted as an integer, because that is what the worked
/// examples show; anything else goes through `f64` and is refused unless it survives the trip
/// unchanged — the rule [`Value::Number`] states.
pub(crate) mod decimal_as_number {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(d: &Decimal, s: S) -> Result<S::Ok, S::Error> {
        if d.fract().is_zero()
            && let Some(i) = d.to_i64()
        {
            return s.serialize_i64(i);
        }
        if !is_wire_exact(d) {
            return Err(serde::ser::Error::custom(not_wire_exact(d)));
        }
        let f = d
            .to_string()
            .parse::<f64>()
            .map_err(serde::ser::Error::custom)?;
        s.serialize_f64(f)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Decimal, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Decimal;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON number")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Decimal, E> {
                Ok(Decimal::from(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Decimal, E> {
                // The same bound as a payload integer: a stored value must write back unchanged.
                i64::try_from(v).map(Decimal::from).map_err(|_| {
                    E::custom(format!(
                        "integer {v} does not fit in a signed 64-bit integer"
                    ))
                })
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Decimal, E> {
                decimal_from_f64(v)
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Decimal, M::Error> {
                let n = serde_json::Number::deserialize(MapAccessDeserializer::new(&mut map))?;
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("expected a single JSON number"));
                }
                if let Some(i) = n.as_i64() {
                    return self.visit_i64(i);
                }
                if let Some(u) = n.as_u64() {
                    return self.visit_u64(u);
                }
                decimal_from_json_fraction(&n)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Decimal, E> {
                // Tolerated on input for interoperability with implementations that quote numbers.
                let d = Decimal::from_str_exact(v)
                    .map_err(|_| E::custom(format!("{v:?} is not a decimal number")))?;
                if is_wire_exact(&d) {
                    Ok(d)
                } else {
                    Err(E::custom(not_wire_exact(&d)))
                }
            }
        }
        d.deserialize_any(V)
    }

    /// The same encoding for an optional field; `null` and absent are `None`.
    pub(crate) mod option {
        use super::*;

        #[derive(Deserialize)]
        struct Wrapped(#[serde(with = "super")] Decimal);

        #[allow(clippy::ref_option, reason = "the signature serde's `with` calls")]
        pub(crate) fn serialize<S: Serializer>(
            d: &Option<Decimal>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match d {
                Some(d) => super::serialize(d, s),
                None => s.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Decimal>, D::Error> {
            Ok(Option::<Wrapped>::deserialize(d)?.map(|Wrapped(d)| d))
        }
    }
}

/// The `type` of a `valuesMap` entry, or the `payloadType` of a descriptor.
///
/// Kept as a validated string rather than a closed enum: the specification explicitly allows
/// privately agreed values here (Definitions §Private Strings). [`crate::schema`] maps the known
/// names to their value constraints.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PayloadType(String);

impl PayloadType {
    /// Validate and wrap.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        let len = value.chars().count();
        if !(1..=128).contains(&len) {
            return Err(IdentifierError::Length {
                kind: "PayloadType",
                len,
                min: 1,
                max: 128,
            });
        }
        Ok(Self(value))
    }

    /// Borrow as `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lookups such as [`Interval::payload`](crate::model::Interval::payload) take a `&str` or a
/// `&PayloadType` alike.
impl AsRef<str> for PayloadType {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for PayloadType {
    type Err = IdentifierError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for PayloadType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PayloadType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PayloadType({:?})", self.0)
    }
}

impl<'de> Deserialize<'de> for PayloadType {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::new(s).map_err(serde::de::Error::custom)
    }
}

/// Unit of measure for a payload descriptor (`eventPayloadDescriptor.units`).
///
/// The enumeration is closed in `units.schema.yaml` but the Definitions permit private strings, so
/// an unrecognised value of 1 to 128 characters becomes [`Unit::Private`] rather than an error.
///
/// The variants are spelled out here for the ergonomics of `Unit::Kwh`, and a test asserts that
/// they are exactly [`schema::units`](crate::schema::units) — which `cargo xtask codegen` generates
/// from the Alliance's own file. A unit added upstream therefore fails CI here instead of silently
/// degrading to `Private`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Unit {
    /// Kilowatt-hours.
    Kwh,
    /// Therms (100k BTU).
    Therms,
    /// Greenhouse gas emissions, g/kWh.
    Ghg,
    Volts,
    Amps,
    Celsius,
    Fahrenheit,
    /// A fraction in -1.0..=1.0 representing -100%..=+100%.
    Percent,
    /// Kilowatts.
    Kw,
    Kvah,
    Kvarh,
    Kva,
    Kvar,
    /// A privately agreed unit.
    Private(PrivateString),
}

impl Unit {
    /// The wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            Unit::Kwh => "KWH",
            Unit::Therms => "THERMS",
            Unit::Ghg => "GHG",
            Unit::Volts => "VOLTS",
            Unit::Amps => "AMPS",
            Unit::Celsius => "CELSIUS",
            Unit::Fahrenheit => "FAHRENHEIT",
            Unit::Percent => "PERCENT",
            Unit::Kw => "KW",
            Unit::Kvah => "KVAH",
            Unit::Kvarh => "KVARH",
            Unit::Kva => "KVA",
            Unit::Kvar => "KVAR",
            Unit::Private(s) => s.as_str(),
        }
    }

    /// Whether this unit is one the specification enumerates.
    pub fn is_standard(&self) -> bool {
        !matches!(self, Unit::Private(_))
    }

    /// Every unit the specification enumerates.
    pub fn standard() -> impl Iterator<Item = Unit> {
        crate::schema::units().iter().filter_map(|s| s.parse().ok())
    }
}

impl fmt::Display for Unit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Unit {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl FromStr for Unit {
    type Err = IdentifierError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "KWH" => Unit::Kwh,
            "THERMS" => Unit::Therms,
            "GHG" => Unit::Ghg,
            "VOLTS" => Unit::Volts,
            "AMPS" => Unit::Amps,
            "CELSIUS" => Unit::Celsius,
            "FAHRENHEIT" => Unit::Fahrenheit,
            "PERCENT" => Unit::Percent,
            "KW" => Unit::Kw,
            "KVAH" => Unit::Kvah,
            "KVARH" => Unit::Kvarh,
            "KVA" => Unit::Kva,
            "KVAR" => Unit::Kvar,
            other => Unit::Private(PrivateString::new(other)?),
        })
    }
}

impl<'de> Deserialize<'de> for Unit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(de::Error::custom)
    }
}

/// How a reported value was obtained (`reportPayloadDescriptor.readingType`).
///
/// Open in the same way [`Unit`] is, and for the same reason: `reading-types.schema.yaml` closes
/// the list, the Definitions permit private strings, and a value outside the list is preserved
/// rather than refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum ReadingType {
    /// Measured directly from the resource.
    DirectRead,
    /// Estimated where no direct read was available.
    Estimated,
    /// The sum of several sources.
    Summed,
    Mean,
    Peak,
    /// A forecast rather than a measurement.
    Forecast,
    Average,
    /// Operating normally, following no demand-response directive.
    Normal,
    /// The resource reported an error or is unreachable.
    Error,
    /// A privately agreed reading type.
    Private(PrivateString),
}

impl ReadingType {
    /// The wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            ReadingType::DirectRead => "DIRECT_READ",
            ReadingType::Estimated => "ESTIMATED",
            ReadingType::Summed => "SUMMED",
            ReadingType::Mean => "MEAN",
            ReadingType::Peak => "PEAK",
            ReadingType::Forecast => "FORECAST",
            ReadingType::Average => "AVERAGE",
            ReadingType::Normal => "NORMAL",
            ReadingType::Error => "ERROR",
            ReadingType::Private(s) => s.as_str(),
        }
    }

    /// Whether this is one the specification enumerates.
    pub fn is_standard(&self) -> bool {
        !matches!(self, ReadingType::Private(_))
    }

    /// Every reading type the specification enumerates.
    pub fn standard() -> impl Iterator<Item = ReadingType> {
        crate::schema::reading_types()
            .iter()
            .filter_map(|s| s.parse().ok())
    }
}

impl FromStr for ReadingType {
    type Err = IdentifierError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "DIRECT_READ" => ReadingType::DirectRead,
            "ESTIMATED" => ReadingType::Estimated,
            "SUMMED" => ReadingType::Summed,
            "MEAN" => ReadingType::Mean,
            "PEAK" => ReadingType::Peak,
            "FORECAST" => ReadingType::Forecast,
            "AVERAGE" => ReadingType::Average,
            "NORMAL" => ReadingType::Normal,
            "ERROR" => ReadingType::Error,
            other => ReadingType::Private(PrivateString::new(other)?),
        })
    }
}

impl fmt::Display for ReadingType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ReadingType {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReadingType {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(de::Error::custom)
    }
}

/// One or more values associated with a type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValuesMap {
    /// The nature of the values — an enumerated or private payload type.
    #[serde(rename = "type")]
    pub value_type: PayloadType,
    /// The data points. Most often a single value such as a price.
    pub values: Vec<Value>,
}

/// `PRICE 0.1785`, or `PRICE 0.17, 0.18` for several values.
impl fmt::Display for ValuesMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.value_type.as_str())?;
        for (n, value) in self.values.iter().enumerate() {
            f.write_str(if n == 0 { " " } else { ", " })?;
            write!(f, "{value}")?;
        }
        Ok(())
    }
}

impl ValuesMap {
    /// Build a values map.
    pub fn new(value_type: PayloadType, values: Vec<Value>) -> Self {
        Self { value_type, values }
    }

    /// Build a values map holding a single value.
    pub fn single(value_type: PayloadType, value: impl Into<Value>) -> Self {
        Self {
            value_type,
            values: crate::std_shim::vec![value.into()],
        }
    }
}

#[cfg(test)]
mod display_tests {
    use super::*;

    #[test]
    fn values_read_as_a_person_writes_them() {
        let price = ValuesMap::new(
            PayloadType::new("PRICE").unwrap(),
            vec![Value::Number(Decimal::new(17850, 5)), Value::Integer(2)],
        );
        assert_eq!(price.to_string(), "PRICE 0.1785, 2");
        assert_eq!(Value::Boolean(true).to_string(), "true");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_round_trip_exactly() {
        for literal in ["0.17", "1234.56789", "0", "-3.5", "99999.999999"] {
            let v: Value = serde_json::from_str(literal).unwrap();
            assert_eq!(
                serde_json::to_string(&v).unwrap(),
                literal,
                "round trip of {literal}"
            );
        }
    }

    #[test]
    fn a_value_binary64_cannot_carry_is_refused_not_rounded() {
        // Binary64 holds 9007199254740.992 here; sending that instead would be a silent change.
        let v = Value::Number(Decimal::new(9_007_199_254_740_993, 3));
        let err = serde_json::to_string(&v).unwrap_err().to_string();
        assert!(err.contains("9007199254740.993"), "{err}");
        let p = Point::new(Decimal::new(9_007_199_254_740_993, 3), Decimal::ONE);
        assert!(serde_json::to_string(&p).is_err());
        // Beyond i64 an integral decimal follows the same rule.
        let big = Value::Number(Decimal::from(i128::from(i64::MAX) + 2));
        assert!(serde_json::to_string(&big).is_err());
        let exact = Value::Number(Decimal::from(100_000_000_000_000_000_000_u128));
        assert_eq!(serde_json::to_string(&exact).unwrap(), "1e+20");
    }

    #[test]
    fn what_is_written_reads_back_equal() {
        for (mantissa, scale) in [
            (9_007_199_254_740_992_i64, 3),
            (30_000_000_000_000_004, 17),
            (1, 1),
            (1_230_000_000_000_123, 3),
            (-225, 2),
            (1, 7),
        ] {
            let d = Decimal::new(mantissa, scale);
            let json = serde_json::to_string(&Value::Number(d)).unwrap();
            let back: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(back.as_decimal(), Some(d), "{d} via {json}");
        }
    }

    #[test]
    fn a_peers_binary64_reads_as_its_shortest_decimal() {
        let v: Value = serde_json::from_str("0.30000000000000004").unwrap();
        assert_eq!(
            v.as_decimal(),
            Some(Decimal::new(30_000_000_000_000_004, 17))
        );
        assert_eq!(serde_json::to_string(&v).unwrap(), "0.30000000000000004");
        // serde_json's default parser reads this as `…951.4`; the codec needs the correct binary64.
        let v: Value = serde_json::from_str("122412415864951.39").unwrap();
        assert_eq!(
            v.as_decimal(),
            Some(Decimal::new(12_241_241_586_495_139, 2))
        );
        // Too small or too large for Decimal: refused, not rounded to zero.
        assert!(serde_json::from_str::<Value>("5e-324").is_err());
        assert!(serde_json::from_str::<Value>("1.5e300").is_err());
    }

    #[test]
    fn nothing_is_read_that_cannot_be_written_back() {
        // A stored value the encoder refuses would fail every listing that includes it.
        for json in [
            r#"{"x":"9007199254740.993","y":1}"#,
            r#"{"x":18446744073709551615,"y":1}"#,
        ] {
            assert!(serde_json::from_str::<Point>(json).is_err(), "{json}");
        }
        let quoted: Point = serde_json::from_str(r#"{"x":"1.5","y":"-2.25"}"#).unwrap();
        assert!(serde_json::to_string(&quoted).is_ok());
    }

    #[test]
    fn decimal_arithmetic_is_exact_where_floats_are_not() {
        let a = serde_json::from_str::<Value>("0.1")
            .unwrap()
            .as_decimal()
            .unwrap();
        let b = serde_json::from_str::<Value>("0.2")
            .unwrap()
            .as_decimal()
            .unwrap();
        let c = serde_json::from_str::<Value>("0.3")
            .unwrap()
            .as_decimal()
            .unwrap();
        assert_eq!(a + b, c);
        // The same sum in binary floating point does not hold:
        assert_ne!(0.1f64 + 0.2f64, 0.3f64);
    }

    #[test]
    fn a_number_and_an_integer_of_the_same_value_are_equal() {
        // JSON has one number type; `0` and `0.0` are the same value, and a round trip through the
        // wire may return either variant.
        assert_eq!(Value::Integer(60), Value::Number(Decimal::from(60)));
        assert_eq!(
            serde_json::from_str::<Value>("0").unwrap(),
            Value::Number(Decimal::ZERO)
        );
        assert_ne!(Value::Integer(60), Value::Number(Decimal::new(601, 1)));
        assert_ne!(Value::Integer(1), Value::Boolean(true));
    }

    #[test]
    fn integers_stay_integers() {
        let v: Value = serde_json::from_str("3").unwrap();
        assert_eq!(v, Value::Integer(3));
        assert_eq!(serde_json::to_string(&v).unwrap(), "3");
    }

    #[test]
    fn points_round_trip() {
        let json = r#"{"x":1.5,"y":-2.25}"#;
        let v: Value = serde_json::from_str(json).unwrap();
        assert!(matches!(v, Value::Point(_)));
        assert_eq!(serde_json::to_string(&v).unwrap(), json);
    }

    #[test]
    fn a_string_value_is_bounded_in_characters() {
        let quoted = |n: usize| crate::std_shim::format!("\"{}\"", "\u{e9}".repeat(n));
        assert!(serde_json::from_str::<Value>(&quoted(8000)).is_ok());
        assert!(serde_json::from_str::<Value>(&quoted(8001)).is_err());
    }

    #[test]
    fn strings_and_booleans_are_distinguished() {
        assert_eq!(
            serde_json::from_str::<Value>("\"BAD\"").unwrap(),
            Value::String("BAD".into())
        );
        assert_eq!(
            serde_json::from_str::<Value>("true").unwrap(),
            Value::Boolean(true)
        );
    }

    #[test]
    fn unknown_units_are_preserved_not_rejected() {
        let u: Unit = serde_json::from_str("\"FURLONGS_PER_FORTNIGHT\"").unwrap();
        assert!(!u.is_standard());
        assert_eq!(
            serde_json::to_string(&u).unwrap(),
            "\"FURLONGS_PER_FORTNIGHT\""
        );
    }

    #[test]
    fn the_unit_enum_is_exactly_the_generated_list() {
        // A hand-written enum beside a generated table is a second copy of a rule, and the only
        // thing that keeps the two from drifting is this. A unit the Alliance adds arrives in
        // `schema::units()` through `cargo xtask codegen` and fails here until it has a variant —
        // rather than silently becoming `Private` in every deployment.
        let generated: Vec<&str> = crate::schema::units().to_vec();
        let modelled: Vec<String> = Unit::standard().map(|u| u.as_str().to_string()).collect();
        assert_eq!(
            modelled, generated,
            "Unit and units.schema.yaml disagree; add or remove a variant in model::values"
        );
        assert!(
            Unit::standard().all(|u| u.is_standard()),
            "a generated unit did not map to a named variant"
        );
    }

    #[test]
    fn the_reading_type_enum_is_exactly_the_generated_list() {
        let generated: Vec<&str> = crate::schema::reading_types().to_vec();
        let modelled: Vec<String> = ReadingType::standard()
            .map(|r| r.as_str().to_string())
            .collect();
        assert_eq!(
            modelled, generated,
            "ReadingType and reading-types.schema.yaml disagree"
        );
        assert!(ReadingType::standard().all(|r| r.is_standard()));
    }

    #[test]
    fn unknown_reading_types_are_preserved_not_rejected() {
        let r: ReadingType = serde_json::from_str("\"CHICKEN_ENTRAILS\"").unwrap();
        assert!(!r.is_standard());
        assert_eq!(serde_json::to_string(&r).unwrap(), "\"CHICKEN_ENTRAILS\"");
    }

    #[test]
    fn values_map_round_trips() {
        let json = r#"{"type":"PRICE","values":[0.17]}"#;
        let vm: ValuesMap = serde_json::from_str(json).unwrap();
        assert_eq!(vm.value_type.as_str(), "PRICE");
        assert_eq!(serde_json::to_string(&vm).unwrap(), json);
    }
}
