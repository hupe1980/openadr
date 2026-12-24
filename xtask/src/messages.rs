//! `check-messages` and `fuzz-seeds` — messages generated from the OpenAPI document.
//!
//! `check-model` compares keys. This compares *verdicts*: for every object schema it derives
//! messages the document allows (each enum value, union member, `null` and length limit) and
//! messages it does not (a missing property, a wrong type, a broken limit), and holds two things to
//! them. The wire types must accept the first kind and refuse the second, except where [`LENIENT`]
//! says why not. The real router must answer all of them without a `5xx`, and still serve its
//! collections afterwards.
//!
//! The same messages seed the fuzz targets in `fuzz/`, whose table of types is generated here too.

use std::{collections::BTreeSet, fmt::Write as _, fs, path::Path};

use anyhow::{Context, Result, bail};
use axum::{
    body::Body,
    http::{Request, header},
};
use serde_json::{Map, Value as Json, json};
use tower::ServiceExt;

#[path = "../../fuzz/src/lib.rs"]
mod fuzz;

pub const TABLE_PATH: &str = "fuzz/src/messages.rs";

/// Schemas whose wire type is not the schema's name in upper camel case.
const RENAMED: &[(&str, &str)] = &[
    ("authError", "OAuthError"),
    ("mqttNotifierBindingObject", "MqttNotifierBinding"),
    ("mqttNotifierAuthenticationAnonymous", "MqttAuthentication"),
    (
        "mqttNotifierAuthenticationOauth2BearerToken",
        "MqttAuthentication",
    ),
    (
        "mqttNotifierAuthenticationCertificate",
        "MqttAuthentication",
    ),
    ("notifierOperationsTopics", "NotifierTopics"),
    ("notifierTopicsResponse", "TopicsResponse"),
];

/// Where the model accepts what the document does not, by `(property, change)`; `*` is any property.
/// An entry nothing needs fails the check.
const LENIENT: &[(&str, &str, &str)] = &[
    (
        "*",
        "null for absent",
        "many serializers write an unset optional property as null; both mean absent",
    ),
    (
        "objectType",
        "missing",
        "the type of an object read from a VTN is known from the endpoint, and peers omit it",
    ),
    (
        "callbackUrl",
        "wrong format",
        "the VTN parses it where it checks scheme and host, with an error naming the rule",
    ),
    (
        "URL",
        "wrong format",
        "a link shown to people; the VTN never follows it",
    ),
];

/// Where the model refuses what the document allows, by `(schema, property, change)`.
const STRICTER: &[(&str, &str, &str, &str)] = &[
    (
        "resource",
        "clientID",
        "missing",
        "the document forgot to require it; the changelog says a VTN returns it [CL API-02]",
    ),
    (
        "resource",
        "",
        "required only",
        "the same: `required` lacks clientID",
    ),
];

/// Schemas nothing here stores: what a client reads, and the token request, which the VTN refuses
/// with RFC 6749's own errors. Their limits are the sender's to keep: refusing a token or an error
/// report for its length would leave the caller with less, not with better data.
const ANSWERS: &[&str] = &[
    "authError",
    "authServerInfo",
    "clientCredentialRequest",
    "clientCredentialResponse",
    "mqttNotifierAuthenticationAnonymous",
    "mqttNotifierAuthenticationCertificate",
    "mqttNotifierAuthenticationOauth2BearerToken",
    "mqttNotifierBindingObject",
    "notifierOperationsTopics",
    "notifierTopicsResponse",
    "notifiersResponse",
    "problem",
];

/// The changes [`ANSWERS`] excuses.
const LIMITS: &[&str] = &[
    "too short",
    "too long",
    "wrong format",
    "unknown enum value",
    "below minimum",
    "above maximum",
];

/// A message derived from a schema.
#[derive(Debug, Clone)]
struct Case {
    /// The property changed, the innermost one; empty for the message itself.
    property: String,
    /// What was done to it.
    change: &'static str,
    /// Whether the document allows the result.
    valid: bool,
    body: Json,
}

struct Document<'a>(&'a Map<String, Json>);

impl Document<'_> {
    fn schema(&self, name: &str) -> Result<&Json> {
        self.0
            .get(name)
            .with_context(|| format!("the document has no schema `{name}`"))
    }

    fn resolve<'s>(&'s self, mut schema: &'s Json) -> &'s Json {
        while let Some(name) = schema["$ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("#/components/schemas/"))
        {
            schema = &self.0[name];
        }
        // `allOf` with one member is how the document puts a description on a reference.
        match schema["allOf"].as_array().map(Vec::as_slice) {
            Some([only]) if schema.get("properties").is_none() => self.resolve(only),
            _ => schema,
        }
    }

    /// Properties and required names, `allOf` members merged.
    fn object(&self, schema: &Json) -> (Map<String, Json>, BTreeSet<String>) {
        let schema = self.resolve(schema);
        let mut properties = Map::new();
        let mut required = BTreeSet::new();
        for member in schema["allOf"].as_array().into_iter().flatten() {
            let (p, r) = self.object(member);
            properties.extend(p);
            required.extend(r);
        }
        properties.extend(
            schema["properties"]
                .as_object()
                .cloned()
                .unwrap_or_default(),
        );
        required.extend(
            schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_string)),
        );
        (properties, required)
    }

    fn members<'s>(&'s self, schema: &'s Json) -> Option<&'s Vec<Json>> {
        ["oneOf", "anyOf"]
            .iter()
            .find_map(|key| schema[*key].as_array())
    }

    /// A message the document allows, with every property or only the required ones.
    fn example(&self, schema: &Json, full: bool) -> Json {
        let schema = self.resolve(schema);
        if let Some(members) = self.members(schema) {
            return self.example(&members[0], full);
        }
        if schema.get("properties").is_some() || schema.get("allOf").is_some() {
            let (properties, required) = self.object(schema);
            return Json::Object(
                properties
                    .iter()
                    .filter(|(name, _)| full || required.contains(*name))
                    .map(|(name, property)| (name.clone(), self.example(property, full)))
                    .collect(),
            );
        }
        if let Some(first) = schema["enum"].get(0) {
            return first.clone();
        }
        match schema["type"].as_str() {
            Some("array") => json!([self.example(&schema["items"], full)]),
            Some("integer") => json!(schema["minimum"].as_i64().unwrap_or(0) + 1),
            Some("number") => json!(0.5),
            Some("boolean") => json!(true),
            Some("string") => match (schema.get("example"), schema["format"].as_str()) {
                (Some(example), _) if example.is_string() => example.clone(),
                (_, Some("uri")) => json!("https://example.com/path"),
                _ => json!("a".repeat(length(schema, "minLength").unwrap_or(1).max(1))),
            },
            _ => json!({}),
        }
    }

    /// Every single change to `value`, an example of `schema`, that has a known verdict.
    fn changes(&self, schema: &Json, property: &str, value: &Json, out: &mut Vec<Case>) {
        let schema = self.resolve(schema);
        let mut push = |change, valid, body| {
            out.push(Case {
                property: property.to_string(),
                change,
                valid,
                body,
            });
        };
        push(
            "null",
            schema["nullable"].as_bool().unwrap_or(false),
            Json::Null,
        );
        if let Some(members) = self.members(schema) {
            let examples: Vec<Json> = members.iter().map(|m| self.example(m, true)).collect();
            for example in &examples {
                push("another member", true, example.clone());
            }
            for (member, example) in members.iter().zip(&examples) {
                self.changes_below(member, example, out);
            }
            return;
        }
        for (kind, other) in [
            ("string", json!("text")),
            ("number", json!(1.5)),
            ("boolean", json!(true)),
            ("object", json!({})),
            ("array", json!([])),
        ] {
            let kinds = match schema["type"].as_str() {
                Some("integer") => "number",
                Some(kind) => kind,
                None => "object",
            };
            if kind != kinds {
                push("wrong type", false, other);
            }
        }
        for value in schema["enum"].as_array().into_iter().flatten() {
            push("enum value", true, value.clone());
        }
        match schema["type"].as_str() {
            Some("string") => {
                if schema.get("enum").is_some() {
                    push("unknown enum value", false, json!("NO_SUCH_VALUE"));
                    return;
                }
                let plain = schema.get("format").is_none();
                let any = plain && schema.get("pattern").is_none();
                if let Some(min) = length(schema, "minLength") {
                    if plain {
                        push("shortest", true, json!("a".repeat(min)));
                    }
                    if min > 0 {
                        push("too short", false, json!("a".repeat(min - 1)));
                    }
                }
                if let Some(max) = length(schema, "maxLength") {
                    if plain {
                        push("longest", true, json!("a".repeat(max)));
                    }
                    if any {
                        push("longest, multi-byte", true, json!("ü".repeat(max)));
                    }
                    push("too long", false, json!("a".repeat(max + 1)));
                }
                if !any {
                    push("wrong format", false, json!("not one!"));
                }
            }
            Some("integer") => {
                push("fraction", false, json!(1.5));
                if schema["format"] == "int32" {
                    push("beyond int32", false, json!(i64::from(i32::MAX) + 1));
                }
                if let Some(min) = schema["minimum"].as_i64() {
                    push("minimum", true, json!(min));
                    push("below minimum", false, json!(min - 1));
                }
                if let Some(max) = schema["maximum"].as_i64() {
                    push("maximum", true, json!(max));
                    push("above maximum", false, json!(max + 1));
                }
            }
            Some("array") => push(
                "empty array",
                length(schema, "minItems").is_none(),
                json!([]),
            ),
            _ => {}
        }
        self.changes_below(schema, value, out);
    }

    /// The changes to each member of an object or array, in place.
    fn changes_below(&self, schema: &Json, value: &Json, out: &mut Vec<Case>) {
        let schema = self.resolve(schema);
        match value {
            Json::Object(fields) => {
                let (properties, required) = self.object(schema);
                for (name, property) in &properties {
                    let Some(field) = fields.get(name) else {
                        continue;
                    };
                    let mut without = fields.clone();
                    without.remove(name);
                    out.push(Case {
                        property: name.clone(),
                        change: "missing",
                        valid: !required.contains(name),
                        body: Json::Object(without),
                    });
                    let mut inner = Vec::new();
                    self.changes(property, name, field, &mut inner);
                    if !required.contains(name) {
                        for case in &mut inner {
                            if case.property == *name && case.change == "null" && !case.valid {
                                case.change = "null for absent";
                            }
                        }
                    }
                    out.extend(inner.into_iter().map(|case| {
                        let mut fields = fields.clone();
                        fields.insert(name.clone(), case.body);
                        Case {
                            body: Json::Object(fields),
                            ..case
                        }
                    }));
                }
            }
            Json::Array(items) if !items.is_empty() => {
                let mut inner = Vec::new();
                self.changes(&schema["items"], "", &items[0], &mut inner);
                out.extend(inner.into_iter().map(|case| Case {
                    body: json!([case.body]),
                    ..case
                }));
            }
            _ => {}
        }
    }

    fn cases(&self, name: &str) -> Result<Vec<Case>> {
        if name == "notification" {
            return self.notifications();
        }
        let schema = self.schema(name)?;
        let full = self.example(schema, true);
        let mut out: Vec<Case> = [("every property", full.clone())]
            .into_iter()
            .chain([("required only", self.example(schema, false))])
            .map(|(change, body)| Case {
                property: String::new(),
                change,
                valid: true,
                body,
            })
            .collect();
        self.changes_below(schema, &full, &mut out);
        Ok(out)
    }

    /// `objectType` names the member `object` holds, which the document says only in prose. So each
    /// member's own cases are wrapped with the type they belong to.
    fn notifications(&self) -> Result<Vec<Case>> {
        let schema = self.schema("notification")?;
        let wrap = |object_type: &Json, object: Json| json!({ "objectType": object_type, "operation": "CREATE", "object": object });
        let mut out = Vec::new();
        for object_type in self.schema("objectTypes")?["enum"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let member = object_type.as_str().unwrap_or_default().to_lowercase();
            for case in self.cases(&member)? {
                if case.property != "objectType" {
                    out.push(Case {
                        body: wrap(object_type, case.body),
                        ..case
                    });
                }
            }
        }
        let whole = wrap(
            &json!("PROGRAM"),
            self.example(self.schema("program")?, true),
        );
        let mut outer = Vec::new();
        self.changes_below(schema, &whole, &mut outer);
        out.extend(
            outer.into_iter().filter(|case| {
                case.body["object"] == whole["object"] && case.property == "operation"
            }),
        );
        Ok(out)
    }
}

fn length(schema: &Json, key: &str) -> Option<usize> {
    schema[key].as_u64().and_then(|n| usize::try_from(n).ok())
}

fn schemas(spec: &Json) -> Result<Document<'_>> {
    spec["components"]["schemas"]
        .as_object()
        .map(Document)
        .context("the document has no components.schemas")
}

/// The object schemas, in name order: every one is a message or part of one.
fn objects<'a>(document: &Document<'a>) -> Vec<&'a str> {
    let mut names: Vec<&str> = document
        .0
        .iter()
        .filter(|(_, schema)| schema["type"] == "object")
        .map(|(name, _)| name.as_str())
        .collect();
    names.sort_unstable();
    names
}

fn type_name(schema: &str) -> String {
    if let Some((_, name)) = RENAMED.iter().find(|(from, _)| *from == schema) {
        return (*name).to_string();
    }
    schema[..1].to_uppercase() + &schema[1..]
}

/// `fuzz/src/messages.rs`: a schema without a wire type does not compile.
pub fn table(spec: &Json) -> Result<String> {
    let mut out = String::from(
        "//! Every object schema of the OpenAPI document and the type that reads it.\n\
         //!\n\
         //! **Generated file — do not edit.** Regenerate with `cargo xtask codegen`.\n\n\
         use openadr::model as m;\n\n\
         use super::{Check, check};\n\n\
         /// Schema name, and [`check`] for its type.\n\
         pub const MESSAGES: &[(&str, Check)] = &[\n",
    );
    for name in objects(&schemas(spec)?) {
        writeln!(out, "    ({name:?}, check::<m::{}>),", type_name(name))?;
    }
    out.push_str("];\n");
    Ok(out)
}

pub fn check(spec: &Json) -> Result<()> {
    let document = schemas(spec)?;
    let mut problems = BTreeSet::new();
    let mut lenient = vec![false; LENIENT.len()];
    let mut stricter = vec![false; STRICTER.len()];
    let mut count = 0usize;
    for (name, read) in fuzz::MESSAGES {
        for case in document.cases(name)? {
            count += 1;
            let accepted = read(case.body.to_string().as_bytes());
            if accepted == case.valid {
                continue;
            }
            if accepted && ANSWERS.contains(name) && LIMITS.contains(&case.change) {
                continue;
            }
            if accepted
                && let Some(at) = LENIENT
                    .iter()
                    .position(|(p, c, _)| (*p == "*" || *p == case.property) && *c == case.change)
            {
                lenient[at] = true;
                continue;
            }
            if !accepted {
                // A notification carries the resource it is about.
                let schema = if *name == "notification" && case.body["objectType"] == "RESOURCE" {
                    "resource"
                } else {
                    name
                };
                if let Some(at) = STRICTER.iter().position(|(s, p, c, _)| {
                    *s == schema && *p == case.property && *c == case.change
                }) {
                    stricter[at] = true;
                    continue;
                }
            }
            problems.insert(format!(
                "{name}: `{}` {}: the document {} it, the model {} it",
                case.property,
                case.change,
                if case.valid { "allows" } else { "forbids" },
                if accepted { "accepts" } else { "refuses" },
            ));
        }
    }
    for ((property, change, _), used) in LENIENT.iter().zip(lenient) {
        if !used {
            problems.insert(format!(
                "LENIENT names `{property}` {change}; nothing needs it"
            ));
        }
    }
    for ((schema, property, change, _), used) in STRICTER.iter().zip(stricter) {
        if !used {
            problems.insert(format!(
                "STRICTER names {schema} `{property}` {change}; nothing needs it"
            ));
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let posted = runtime.block_on(post_all(&document, &mut problems))?;

    if !problems.is_empty() {
        let list: Vec<String> = problems.iter().map(|p| format!("  - {p}")).collect();
        bail!(
            "{} difference(s) between the document and what this crate does with a message:\n{}\n\n\
             Fix the type, or add the departure to LENIENT or STRICTER in xtask/src/messages.rs with the reason.",
            problems.len(),
            list.join("\n")
        );
    }
    println!(
        "{count} generated messages across {} schemas read as the document says ({} accepted \
         departure(s)); the VTN answered {posted} without a 5xx",
        fuzz::MESSAGES.len(),
        LENIENT.len() + STRICTER.len()
    );
    Ok(())
}

const BL_TOKEN: &str = "check-messages-bl";
const VEN_TOKEN: &str = "check-messages-ven";

/// Takes every delivery and any callback URL, so subscriptions can be created.
struct Accepts;

#[async_trait::async_trait]
impl openadr::vtn::notify::Notifier for Accepts {
    fn handles(&self, _: openadr::vtn::notify::Channel) -> bool {
        true
    }
    async fn deliver(
        &self,
        _: &openadr::vtn::notify::Delivery,
        _: u32,
    ) -> Result<(), openadr::vtn::notify::DeliveryFailure> {
        Ok(())
    }
    fn name(&self) -> &'static str {
        "accepts"
    }
}

/// Posts every generated request body, then reads each collection back.
async fn post_all(document: &Document<'_>, problems: &mut BTreeSet<String>) -> Result<usize> {
    use openadr::vtn::{Vtn, auth::StaticTokenAuth, store::MemoryStorage};

    // The VEN is the client the document's examples name, so what they grant is granted to it.
    let client = document.schema("clientID")?["example"]
        .as_str()
        .context("clientID has no example")?;
    let vtn = Vtn::builder()
        .storage(MemoryStorage::shared())
        .notifier(std::sync::Arc::new(Accepts))
        .authenticator(std::sync::Arc::new(
            StaticTokenAuth::new("http://check-messages/auth/token")
                .with_business_logic(BL_TOKEN, "check-messages-bl-client".parse()?)
                .with_ven(VEN_TOKEN, client.parse()?),
        ))
        .build();
    let router = vtn.router();
    let send = async |method: &str, path: &str, token: &str, body: String| -> Result<_> {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", openadr::DEFAULT_BASE_PATH))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))?;
        let response = router.clone().oneshot(request).await?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
        Ok((
            status,
            serde_json::from_slice::<Json>(&bytes).unwrap_or_default(),
        ))
    };

    // The document's example id, replaced by the object the body has to refer to.
    let example_id = document.schema("objectID")?["example"]
        .as_str()
        .context("objectID has no example")?
        .to_string();
    let mut parent = example_id.clone();
    let mut posted = 0usize;
    for (schema, path, token) in [
        ("venRequest", "/vens", BL_TOKEN),
        ("programRequest", "/programs", BL_TOKEN),
        ("eventRequest", "/events", BL_TOKEN),
        ("reportRequest", "/reports", VEN_TOKEN),
        ("subscriptionRequest", "/subscriptions", VEN_TOKEN),
        ("resourceRequest", "/resources", VEN_TOKEN),
    ] {
        let mut created = None;
        for case in document.cases(schema)? {
            posted += 1;
            let body = case.body.to_string().replace(&example_id, &parent);
            let (status, answer) = send("POST", path, token, body).await?;
            if status.is_server_error() {
                problems.insert(format!(
                    "POST {path}: `{}` {} is answered {status}",
                    case.property, case.change
                ));
            }
            if created.is_none() && status.is_success() {
                created = answer["id"].as_str().map(str::to_string);
            }
        }
        let Some(created) = created else {
            problems.insert(format!("POST {path}: no generated {schema} was accepted"));
            continue;
        };
        let (status, _) = send("GET", path, BL_TOKEN, String::new()).await?;
        if !status.is_success() {
            problems.insert(format!("GET {path} is answered {status} after the writes"));
        }
        // Programme, then event: what the next schema refers to.
        if matches!(schema, "programRequest" | "eventRequest") {
            parent = created;
        }
    }
    Ok(posted)
}

/// `cargo xtask fuzz-seeds`: a corpus per target and the dictionary libFuzzer splices from.
pub fn seeds(spec: &Json, root: &Path) -> Result<()> {
    let document = schemas(spec)?;
    let corpus = root.join("fuzz/corpus");
    let write = |target: &str, name: &str, bytes: &[u8]| -> Result<()> {
        let dir = corpus.join(target);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(name), bytes)?;
        Ok(())
    };

    let mut words = BTreeSet::new();
    let mut count = 0usize;
    for (index, (name, _)) in fuzz::MESSAGES.iter().enumerate() {
        for (n, case) in document.cases(name)?.into_iter().enumerate() {
            let body = case.body.to_string();
            let mut seed = vec![u8::try_from(index)?];
            seed.extend_from_slice(body.as_bytes());
            write("message", &format!("{name}-{n:03}"), &seed)?;
            if *name == "eventRequest" {
                write("event", &format!("{n:03}"), body.as_bytes())?;
            }
            collect_words(&case.body, &mut words);
            count += 1;
        }
    }
    for (name, bytes) in [
        ("connack", &b"\x20\x02\x00\x00"[..]),
        ("publish-qos0", b"\x30\x05\x00\x01tab"),
        ("publish-qos1", b"\x32\x07\x00\x01t\x00\x01ab"),
        ("puback", b"\x40\x02\x00\x01"),
        ("suback", b"\x90\x03\x00\x01\x80"),
        ("pingresp", b"\xd0\x00"),
    ] {
        write("mqtt", name, bytes)?;
    }
    write(
        "webhook",
        "signature",
        format!("v1={}", "0a".repeat(32)).as_bytes(),
    )?;
    write("webhook", "timestamp", b"1767225600")?;
    write("webhook", "challenge", b"a=b&echo=x%2By+z")?;

    for spec in openadr::schema::all() {
        words.insert(spec.name.to_string());
    }
    for sentinel in ["P9999Y", "0001-01-01T00:00:00Z", "PT0S"] {
        words.insert(sentinel.to_string());
    }
    let mut dictionary = String::new();
    for word in &words {
        writeln!(dictionary, "\"\\\"{word}\\\"\"")?;
    }
    fs::write(root.join("fuzz/message.dict"), dictionary)?;
    println!(
        "wrote {count} messages to fuzz/corpus and {} words to fuzz/message.dict",
        words.len()
    );
    Ok(())
}

/// Property names and short plain strings.
fn collect_words(value: &Json, words: &mut BTreeSet<String>) {
    let plain = |s: &str| {
        (3..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b))
    };
    match value {
        Json::Object(fields) => {
            for (name, field) in fields {
                if plain(name) {
                    words.insert(name.clone());
                }
                collect_words(field, words);
            }
        }
        Json::Array(items) => items.iter().for_each(|item| collect_words(item, words)),
        Json::String(s) if plain(s) && !s.starts_with("aaa") => {
            words.insert(s.clone());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_schema_yields_messages_of_both_verdicts() {
        let schemas = json!({ "thing": {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": { "type": "string", "maxLength": 2 },
                "count": { "type": "integer", "minimum": 0, "nullable": true },
            },
        }});
        let cases = Document(schemas.as_object().unwrap())
            .cases("thing")
            .unwrap();
        for (body, valid) in [
            (json!({"name": "a"}), true),
            (json!({"count": 1}), false),
            (json!({"count": 1, "name": "üü"}), true),
            (json!({"count": 1, "name": "aaa"}), false),
            (json!({"count": null, "name": "a"}), true),
            (json!({"count": -1, "name": "a"}), false),
        ] {
            assert!(
                cases.iter().any(|c| c.body == body && c.valid == valid),
                "{body} {valid}: {cases:?}"
            );
        }
    }

    /// What `cargo xtask check-messages` runs, so that `cargo test` holds it too.
    #[test]
    fn the_types_and_the_vtn_agree_with_the_document() {
        let spec = crate::to_json(&crate::read_spec().unwrap()).unwrap();
        check(&spec).unwrap();
    }

    /// The oracle has to be able to fail.
    #[test]
    #[should_panic(expected = "a message changed")]
    fn a_type_that_loses_data_is_caught() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Lossy {
            #[serde(default, skip_serializing)]
            kept: u8,
        }
        fuzz::check::<Lossy>(br#"{"kept":1}"#);
    }
}
