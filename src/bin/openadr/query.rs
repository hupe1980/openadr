//! `openadr get`, `post`, `put`, `delete` and `watch`: the protocol at a command line.
//!
//! A collection, an optional id and the specification's own filters go in; the VTN's JSON comes
//! out as it was sent, so it pipes into `jq` and two VTNs compare with `diff`. Everything that is
//! not the answer goes to standard error.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use clap::{Args, ValueEnum};
use openadr::client::{BusinessLogic, Client, ClientError, Query, RawResponse};
use openadr::model::{ObjectId, Problem, Target};
use serde_json::Value;

use super::args::{Connection, Result, block_on, some_duration, usage};

/// An OpenADR collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Collection {
    Programs,
    Events,
    Reports,
    Subscriptions,
    Vens,
    Resources,
}

impl Collection {
    fn path(self) -> &'static str {
        match self {
            Collection::Programs => "programs",
            Collection::Events => "events",
            Collection::Reports => "reports",
            Collection::Subscriptions => "subscriptions",
            Collection::Vens => "vens",
            Collection::Resources => "resources",
        }
    }

    /// The member that names an object for people.
    fn name_of(self, object: &Value) -> Option<&str> {
        let field = match self {
            Collection::Programs => "programName",
            Collection::Events => "eventName",
            Collection::Reports => "reportName",
            Collection::Subscriptions => "clientName",
            Collection::Vens => "venName",
            Collection::Resources => "resourceName",
        };
        object[field].as_str()
    }

    /// The query parameters its `GET` takes, by option `[API paths]`.
    fn filters(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Collection::Programs => &[("--targets", "targets"), ("--name", "programName")],
            Collection::Events => &[
                ("--targets", "targets"),
                ("--program", "programID"),
                ("--active", "active"),
            ],
            Collection::Reports => &[
                ("--program", "programID"),
                ("--event", "eventID"),
                ("--client-name", "clientName"),
            ],
            Collection::Subscriptions => &[
                ("--program", "programID"),
                ("--client-name", "clientName"),
                ("--objects", "objects"),
            ],
            Collection::Vens => &[("--targets", "targets"), ("--name", "venName")],
            Collection::Resources => &[
                ("--targets", "targets"),
                ("--ven", "venID"),
                ("--name", "resourceName"),
            ],
        }
    }
}

/// What `get` reads: a collection, or one of the two endpoints that are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Source {
    Programs,
    Events,
    Reports,
    Subscriptions,
    Vens,
    Resources,
    /// The push transports the VTN offers
    Notifiers,
    /// Where to get a token
    #[value(name = "auth/server")]
    AuthServer,
}

impl Source {
    fn collection(self) -> std::result::Result<Collection, &'static str> {
        Ok(match self {
            Source::Programs => Collection::Programs,
            Source::Events => Collection::Events,
            Source::Reports => Collection::Reports,
            Source::Subscriptions => Collection::Subscriptions,
            Source::Vens => Collection::Vens,
            Source::Resources => Collection::Resources,
            Source::Notifiers => return Err("notifiers"),
            Source::AuthServer => return Err("auth/server"),
        })
    }
}

/// The specification's query parameters. Every one given must match.
#[derive(Debug, Default, Args)]
#[command(next_help_heading = "Filters")]
#[group(id = "filters", multiple = true)]
pub struct Filters {
    /// Objects with one of these targets; repeat it or separate with commas
    #[arg(long, value_name = "A,B", value_delimiter = ',')]
    targets: Vec<Target>,

    /// Objects of this programme (events, reports, subscriptions)
    #[arg(long, value_name = "ID")]
    program: Option<ObjectId>,

    /// Reports on this event
    #[arg(long, value_name = "ID")]
    event: Option<ObjectId>,

    /// Resources of this ven object
    #[arg(long, value_name = "ID")]
    ven: Option<ObjectId>,

    /// The object with this programName, venName or resourceName
    #[arg(long)]
    name: Option<String>,

    /// Objects with this clientName (reports, subscriptions)
    #[arg(long, value_name = "NAME")]
    client_name: Option<String>,

    /// Events whose intervals have not all elapsed
    #[arg(long)]
    active: bool,

    /// Subscriptions to these object types; repeat it or separate with commas
    #[arg(
        long,
        value_name = "TYPE",
        value_delimiter = ',',
        ignore_case = true,
        value_parser = ["PROGRAM", "EVENT", "REPORT", "SUBSCRIPTION", "VEN", "RESOURCE"]
    )]
    objects: Vec<String>,
}

impl Filters {
    /// The query for a collection, or an error naming the first filter it does not take. A VTN may
    /// ignore a parameter it does not know, and an unfiltered answer looks like a filtered one.
    fn query(&self, collection: Collection) -> Result<Query> {
        let id = |id: &Option<ObjectId>| id.iter().map(ToString::to_string).collect();
        let given: [(&str, Vec<String>); 8] = [
            (
                "--targets",
                self.targets.iter().map(ToString::to_string).collect(),
            ),
            ("--program", id(&self.program)),
            ("--event", id(&self.event)),
            ("--ven", id(&self.ven)),
            ("--name", self.name.iter().cloned().collect()),
            ("--client-name", self.client_name.iter().cloned().collect()),
            (
                "--active",
                self.active
                    .then(|| "true".to_string())
                    .into_iter()
                    .collect(),
            ),
            (
                "--objects",
                self.objects.iter().map(|o| o.to_uppercase()).collect(),
            ),
        ];
        let mut query = Query::new();
        for (flag, values) in given {
            if values.is_empty() {
                continue;
            }
            let known = collection.filters();
            let Some((_, parameter)) = known.iter().find(|(f, _)| *f == flag) else {
                let known: Vec<&str> = known.iter().map(|(f, _)| *f).collect();
                return Err(usage(format!(
                    "{flag} does not apply to {}, which takes {}",
                    collection.path(),
                    known.join(", ")
                )));
            };
            for value in values {
                query = query.param(*parameter, value);
            }
        }
        Ok(query)
    }
}

/// Read a collection, or one object by id.
///
/// Prints the VTN's JSON. A collection comes in pages: without --all this is one, and a note on
/// standard error says so when there are more.
#[derive(Debug, Args)]
pub struct Get {
    /// What to read
    #[arg(value_name = "COLLECTION")]
    source: Source,

    /// The id of one object
    #[arg(conflicts_with_all = ["filters", "skip", "limit", "all"])]
    id: Option<ObjectId>,

    /// Follow the VTN's links to the last page
    #[arg(long, conflicts_with_all = ["skip", "limit"], help_heading = "Pages")]
    all: bool,

    /// Leave out the first N objects
    #[arg(long, value_name = "N", help_heading = "Pages")]
    skip: Option<usize>,

    /// Ask for at most N objects; the VTN may return fewer
    #[arg(long, value_name = "N", help_heading = "Pages")]
    limit: Option<usize>,

    #[command(flatten)]
    filters: Filters,

    #[command(flatten)]
    connection: Connection,
}

/// Create an object, and print it as the VTN stored it.
#[derive(Debug, Args)]
pub struct Post {
    /// Where to create it
    collection: Collection,

    #[command(flatten)]
    body: Body,

    #[command(flatten)]
    connection: Connection,
}

/// Replace an object, and print it as the VTN stored it.
#[derive(Debug, Args)]
pub struct Put {
    /// Where it is
    collection: Collection,

    /// Its id
    id: ObjectId,

    #[command(flatten)]
    body: Body,

    #[command(flatten)]
    connection: Connection,
}

/// Delete an object and everything below it, and print what was deleted.
#[derive(Debug, Args)]
pub struct Delete {
    /// Where it is
    collection: Collection,

    /// Its id
    id: ObjectId,

    #[command(flatten)]
    connection: Connection,
}

/// Poll a collection and print what was added, changed or removed.
///
/// The first poll prints what is there. After that each line is one object that changed between
/// two polls. It carries on through a VTN that restarts, and stops with an error when the VTN
/// refuses the request itself.
#[derive(Debug, Args)]
pub struct Watch {
    /// What to watch
    collection: Collection,

    /// How long to wait between polls
    #[arg(long, value_name = "FOR", default_value = "30s", value_parser = some_duration)]
    interval: Duration,

    /// Print one JSON object per line, with the whole object
    #[arg(long)]
    json: bool,

    #[command(flatten)]
    filters: Filters,

    #[command(flatten)]
    connection: Connection,
}

/// A request body.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct Body {
    /// The request body
    #[arg(long, value_name = "JSON")]
    data: Option<String>,

    /// A file with the request body, or `-` for standard input
    #[arg(long, value_name = "PATH")]
    file: Option<String>,
}

impl Body {
    fn read(&self) -> Result<Value> {
        let (from, text) = match (&self.data, self.file.as_deref()) {
            (Some(data), _) => ("--data".to_string(), data.clone()),
            (None, Some("-")) => (
                "standard input".to_string(),
                std::io::read_to_string(std::io::stdin())?,
            ),
            (None, path) => {
                let path = path.expect("the parser requires one of the two");
                let text = std::fs::read_to_string(path)
                    .map_err(|e| usage(format!("--file {path}: {e}")))?;
                (format!("--file {path}"), text)
            }
        };
        serde_json::from_str(&text).map_err(|e| usage(format!("{from} is not JSON: {e}")))
    }
}

pub fn get(args: Get) -> Result {
    let (path, query) = match args.source.collection() {
        Ok(collection) => {
            let mut query = args.filters.query(collection)?;
            if let Some(skip) = args.skip {
                query = query.skip(skip);
            }
            if let Some(limit) = args.limit {
                query = query.limit(limit);
            }
            let path = match &args.id {
                Some(id) => format!("{}/{id}", collection.path()),
                None => collection.path().to_string(),
            };
            (path, query)
        }
        Err(path) => {
            let plain = args.id.is_none()
                && !args.all
                && args.skip.is_none()
                && args.limit.is_none()
                && args.filters.is_empty();
            if !plain {
                return Err(usage(format!(
                    "{path} is one object: it takes no id and no filters"
                )));
            }
            (path.to_string(), Query::new())
        }
    };
    let client = args.connection.client()?;
    block_on(async {
        if args.all {
            let all: Vec<Value> = client
                .get_all_json(&path, &query)
                .await
                .map_err(Failure::from)?;
            return print(&Value::Array(all));
        }
        let response = exchange(&client, "GET", &path, &query, None).await?;
        let more = response.next_link().map_err(Failure::from)?.is_some();
        print(&json(&response)?)?;
        if more {
            eprintln!("note: this is one page and there are more; pass --all to read them");
        }
        Ok(())
    })
}

impl Filters {
    fn is_empty(&self) -> bool {
        self.targets.is_empty()
            && self.program.is_none()
            && self.event.is_none()
            && self.ven.is_none()
            && self.name.is_none()
            && self.client_name.is_none()
            && !self.active
            && self.objects.is_empty()
    }
}

pub fn post(args: Post) -> Result {
    let body = args.body.read()?;
    write(
        &args.connection,
        "POST",
        args.collection.path(),
        Some(&body),
    )
}

pub fn put(args: Put) -> Result {
    let body = args.body.read()?;
    let path = format!("{}/{}", args.collection.path(), args.id);
    write(&args.connection, "PUT", &path, Some(&body))
}

pub fn delete(args: Delete) -> Result {
    let path = format!("{}/{}", args.collection.path(), args.id);
    write(&args.connection, "DELETE", &path, None)
}

fn write(connection: &Connection, method: &str, path: &str, body: Option<&Value>) -> Result {
    let client = connection.client()?;
    block_on(async {
        let response = exchange(&client, method, path, &Query::new(), body).await?;
        if response.body.is_empty() {
            return Ok(());
        }
        print(&json(&response)?)
    })
}

// ---------------------------------------------------------------------------
// watch
// ---------------------------------------------------------------------------

/// The VTN's page size when a request names no limit `[Def §Pagination]`. A first page shorter
/// than this is the whole collection.
const PAGE: usize = 50;

/// What a watch knows about the collection.
#[derive(Default)]
struct Seen {
    objects: BTreeMap<String, Value>,
    /// Of a collection that fits in one page. Of a longer one, the first page can stay the same
    /// while a later one changes.
    etag: Option<String>,
}

pub fn watch(args: Watch) -> Result {
    let query = args.filters.query(args.collection)?;
    let client: Client<BusinessLogic> = args.connection.client()?;
    let path = args.collection.path();
    block_on(async {
        eprintln!(
            "watching {path} every {}s; Ctrl-C to stop",
            args.interval.as_secs()
        );
        let mut seen: Option<Seen> = None;
        loop {
            match poll_with_a_good_token(&client, path, &query, seen.as_ref()).await {
                Ok(None) => {}
                Ok(Some(now)) => {
                    let empty = BTreeMap::new();
                    let before = seen.as_ref().map(|s| &s.objects);
                    for change in changes(before.unwrap_or(&empty), &now.objects, before.is_none())
                    {
                        change.print(args.collection, args.json);
                    }
                    seen = Some(now);
                }
                Err(e) if e.is_permanent() => return Err(e.into()),
                Err(e) => eprintln!("error: {e}; trying again"),
            }
            tokio::time::sleep(args.interval).await;
        }
    })
}

/// [`poll`], and once more with a new token if the VTN refused the one in hand: a VTN that restarted
/// may no longer know its old ones.
async fn poll_with_a_good_token(
    client: &Client<BusinessLogic>,
    path: &str,
    query: &Query,
    seen: Option<&Seen>,
) -> std::result::Result<Option<Seen>, Failure> {
    let refused = client.access_token().await?;
    match (poll(client, path, query, seen).await, refused) {
        (Err(Failure::Refused(401, _)), Some(token)) => {
            client.discard_token(&token).await;
            poll(client, path, query, seen).await
        }
        (result, _) => result,
    }
}

/// The collection as it is now, or `None` if the VTN says it has not changed.
async fn poll(
    client: &Client<BusinessLogic>,
    path: &str,
    query: &Query,
    seen: Option<&Seen>,
) -> std::result::Result<Option<Seen>, Failure> {
    let etag = seen.and_then(|s| s.etag.clone());
    let headers: Vec<_> = etag
        .into_iter()
        .map(|etag| ("if-none-match".to_string(), etag))
        .collect();
    let first = client.exchange("GET", path, query, None, &headers).await?;
    if first.status.as_u16() == 304 {
        return Ok(None);
    }
    let first = accepted(first)?;
    let Some(Value::Array(page)) = first.json() else {
        return Err(ClientError::Decode(format!("GET /{path} is no JSON array")).into());
    };
    let more = first.next_link()?.is_some();
    let etag = first.header("etag").map(str::to_string);
    let etag = etag.filter(|_| !more && page.len() < PAGE);
    let mut all = if more {
        client.get_all_json(path, query).await?
    } else {
        page
    };

    // Pages are read one after the other. An object can slip between two of them, so one that
    // seems gone is asked for by id.
    if let Some(seen) = seen.filter(|_| more && query.pairs().is_empty()) {
        let listed: BTreeSet<String> = all.iter().map(id_of).collect();
        for id in seen.objects.keys().filter(|id| !listed.contains(*id)) {
            let path = format!("{path}/{id}");
            let one = client
                .exchange("GET", &path, &Query::new(), None, &[])
                .await?;
            if one.status.as_u16() != 404 {
                all.extend(accepted(one)?.json());
            }
        }
    }
    let objects = all.into_iter().map(|o| (id_of(&o), o)).collect();
    Ok(Some(Seen { objects, etag }))
}

fn id_of(object: &Value) -> String {
    object["id"].as_str().unwrap_or_default().to_string()
}

/// One object that differs between two polls.
#[derive(Debug, PartialEq)]
struct Change<'a> {
    what: &'static str,
    id: &'a str,
    object: &'a Value,
    /// The members that differ.
    keys: Vec<&'a str>,
}

fn changes<'a>(
    before: &'a BTreeMap<String, Value>,
    after: &'a BTreeMap<String, Value>,
    first: bool,
) -> Vec<Change<'a>> {
    let mut out = Vec::new();
    let mut push = |what, id: &'a String, object, keys| {
        out.push(Change {
            what,
            id,
            object,
            keys,
        });
    };
    for (id, object) in after {
        match before.get(id) {
            None => push(if first { "present" } else { "added" }, id, object, vec![]),
            Some(old) if old != object => {
                push("changed", id, object, changed_members(old, object));
            }
            Some(_) => {}
        }
    }
    for (id, object) in before {
        if !after.contains_key(id) {
            push("removed", id, object, vec![]);
        }
    }
    out
}

/// The top-level members that differ. `modificationDateTime` always does, so it is named only when
/// nothing else is.
fn changed_members<'a>(old: &'a Value, new: &'a Value) -> Vec<&'a str> {
    let members = |v: &'a Value| v.as_object().into_iter().flatten().map(|(k, _)| k.as_str());
    let mut keys: Vec<&str> = members(old)
        .chain(members(new))
        .filter(|key| old.get(key) != new.get(key))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if keys.len() > 1 {
        keys.retain(|key| *key != "modificationDateTime");
    }
    keys
}

impl Change<'_> {
    fn print(&self, collection: Collection, json: bool) {
        let at = openadr::model::Timestamp::now().floor_second();
        if json {
            let line = serde_json::json!({
                "at": at.to_string(),
                "change": self.what,
                "id": self.id,
                "members": self.keys,
                "object": self.object,
            });
            println!("{line}");
            return;
        }
        let name = match collection.name_of(self.object) {
            Some(name) => format!("  {name:?}"),
            None => String::new(),
        };
        let keys = match self.keys.is_empty() {
            true => String::new(),
            false => format!("  ({})", self.keys.join(", ")),
        };
        println!("{at}  {:<7}  {}{name}{keys}", self.what, self.id);
    }
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

/// Why a request brought no answer worth printing.
#[derive(Debug)]
pub enum Failure {
    /// The VTN refused, with this status.
    Refused(u16, String),
    Client(ClientError),
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Api {
                status, problem, ..
            } => Failure::Refused(status.as_u16(), describe(status.as_u16(), Some(&problem))),
            other => Failure::Client(other),
        }
    }
}

impl Failure {
    /// Whether asking again would get the same answer.
    fn is_permanent(&self) -> bool {
        let status = match self {
            Failure::Refused(status, _) => Some(*status),
            Failure::Client(ClientError::Url(_)) => return true,
            Failure::Client(error) => error.status(),
        };
        status.is_some_and(|s| (400..500).contains(&s) && !matches!(s, 408 | 425 | 429))
    }
}

impl std::error::Error for Failure {}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let error = match self {
            Failure::Refused(_, text) => return f.write_str(text),
            Failure::Client(error) => error,
        };
        // The outermost message of a failed connection does not say why it failed.
        let mut text = error.to_string();
        let mut source = std::error::Error::source(error);
        while let Some(cause) = source {
            let cause_text = cause.to_string();
            if !text.contains(&cause_text) {
                text.push_str(": ");
                text.push_str(&cause_text);
            }
            source = cause.source();
        }
        f.write_str(&text)
    }
}

/// One request. An answer that is not a success is an error.
async fn exchange(
    client: &Client<BusinessLogic>,
    method: &str,
    path: &str,
    query: &Query,
    body: Option<&Value>,
) -> std::result::Result<RawResponse, Failure> {
    accepted(client.exchange(method, path, query, body, &[]).await?)
}

fn accepted(response: RawResponse) -> std::result::Result<RawResponse, Failure> {
    if response.status.is_success() {
        return Ok(response);
    }
    let status = response.status.as_u16();
    let text = describe(status, response.problem().as_ref());
    Err(Failure::Refused(status, text))
}

fn json(response: &RawResponse) -> Result<Value> {
    response
        .json()
        .ok_or_else(|| "the VTN's answer is not JSON".into())
}

fn print(value: &Value) -> Result {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// What the VTN said, with a pointer for this project's own problem types.
fn describe(status: u16, problem: Option<&Problem>) -> String {
    let mut text = format!("the VTN answered {status}");
    let Some(problem) = problem else { return text };
    if let Some(detail) = problem.detail.as_deref().or(problem.title.as_deref()) {
        text.push_str(&format!(": {detail}"));
    }
    if let Some(instance) = &problem.instance {
        text.push_str(&format!(" (request {instance})"));
    }
    let known = problem.r#type.as_deref();
    if let Some(known) = known.and_then(openadr::model::problem::slug_of) {
        text.push_str(&format!("\n  see: openadr explain {}", known.slug));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn objects(list: &[Value]) -> BTreeMap<String, Value> {
        list.iter().map(|o| (id_of(o), o.clone())).collect()
    }

    #[test]
    fn a_filter_the_collection_does_not_take_is_refused() {
        let filters = Filters {
            event: Some("evt-1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            filters.query(Collection::Reports).unwrap().pairs(),
            [("eventID".to_string(), "evt-1".to_string())]
        );
        let error = filters.query(Collection::Programs).unwrap_err().to_string();
        assert!(
            error.contains("--event does not apply to programs"),
            "{error}"
        );
        assert!(error.contains("--name"), "{error}");
    }

    #[test]
    fn a_name_is_the_parameter_the_collection_uses() {
        let filters = Filters {
            name: Some("tou".into()),
            ..Default::default()
        };
        for (collection, parameter) in [
            (Collection::Programs, "programName"),
            (Collection::Vens, "venName"),
            (Collection::Resources, "resourceName"),
        ] {
            let query = filters.query(collection).unwrap();
            assert_eq!(query.pairs(), [(parameter.to_string(), "tou".to_string())]);
        }
    }

    #[test]
    fn a_poll_is_compared_object_by_object() {
        let before = objects(&[
            json!({ "id": "a", "n": 1, "modificationDateTime": "x" }),
            json!({ "id": "b" }),
            json!({ "id": "c" }),
        ]);
        let after = objects(&[
            json!({ "id": "a", "n": 2, "modificationDateTime": "y" }),
            json!({ "id": "c" }),
            json!({ "id": "d" }),
        ]);
        let found = changes(&before, &after, false);
        let found: Vec<_> = found.iter().map(|c| (c.what, c.id, &c.keys[..])).collect();
        assert_eq!(
            found,
            [
                ("changed", "a", &["n"][..]),
                ("added", "d", &[]),
                ("removed", "b", &[])
            ]
        );
        let first = changes(&BTreeMap::new(), &after, true)
            .iter()
            .all(|c| c.what == "present");
        assert!(first);
    }
}
