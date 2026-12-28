//! `openadr trigger`: make something happen on a VTN `openadr dev` seeded.
//!
//! Three named scenarios and nothing else: a demo command with a fixture language is how a demo
//! command becomes a product. Anything else is `openadr post … --data`.

use clap::{Args, ValueEnum};
use openadr::client::{BusinessLogic, Client, Credentials, Query, Role, VirtualEndNode};
use serde_json::{Value, json};

use super::args::{Result, base_url, block_on, env, usage};
use super::query::Failure;

/// The programme `openadr trigger event` writes to.
pub const CAPACITY_PROGRAM: &str = "capacity-limit";

/// An RFC 3339 instant from seconds since the epoch.
pub fn rfc3339(seconds: i64) -> String {
    openadr::model::Timestamp::from_second(seconds)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

/// An `IMPORT_CAPACITY_LIMIT` event on `program_id`.
pub fn capacity_event(program_id: &str, name: &str, start: i64, seconds: i64, kw: f64) -> Value {
    json!({
        "programID": program_id,
        "eventName": name,
        "intervalPeriod": { "start": rfc3339(start), "duration": format!("PT{}M", seconds / 60) },
        "intervals": [{ "id": 0, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [kw] }] }],
    })
}

/// The event `openadr dev` seeds with a price curve.
pub const PRICE_CURVE: &str = "day-ahead-price";

/// Make something happen on a VTN that `openadr dev` seeded.
///
/// It reads the connection from the environment, which `source .openadr-dev.env` sets.
#[derive(Debug, Args)]
pub struct Trigger {
    /// What should happen
    scenario: Scenario,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Scenario {
    /// A capacity limit of 5 kW starts within a minute, for 30 minutes
    Event,
    /// The latest event that `trigger event` made is deleted
    Cancel,
    /// The VEN files a usage report on the price curve
    Report,
}

pub fn run(args: Trigger) -> Result {
    block_on(async {
        match args.scenario {
            Scenario::Event => event(&client("OPENADR_CLIENT")?).await,
            Scenario::Cancel => cancel(&client("OPENADR_CLIENT")?).await,
            Scenario::Report => report(&client("OPENADR_VEN_CLIENT")?).await,
        }
    })
}

/// A client from `OPENADR_URL` and the `_ID` and `_SECRET` variables.
fn client<R: Role>(prefix: &str) -> Result<Client<R>> {
    let read = |name: &str| {
        env(name).ok_or_else(|| {
            usage(format!(
                "{name} is not set: run `openadr dev`, then `source .openadr-dev.env`"
            ))
        })
    };
    read("OPENADR_URL")?;
    let id = read(&format!("{prefix}_ID"))?;
    let secret = read(&format!("{prefix}_SECRET"))?;
    Ok(Client::<R>::builder(&base_url(None)?)?
        .credentials(Credentials::new(id, secret))
        .build()?)
}

async fn program_id(client: &Client<BusinessLogic>, name: &str) -> Result<String> {
    let query = Query::new().param("programName", name);
    let found: Vec<Value> = client
        .get_json("programs", &query)
        .await
        .map_err(Failure::from)?;
    let id = found.first().and_then(|p| p["id"].as_str());
    id.map(str::to_string)
        .ok_or_else(|| format!("no programme {name:?}: is this a VTN `openadr dev` seeded?").into())
}

async fn event(client: &Client<BusinessLogic>) -> Result {
    let program = program_id(client, CAPACITY_PROGRAM).await?;
    let now = openadr::model::Timestamp::now().as_second();
    let start = now + 60 - now.rem_euclid(60);
    let name = format!("triggered-{now}");
    let created: Value = client
        .send_json(
            "POST",
            "events",
            Some(&capacity_event(&program, &name, start, 1800, 5.0)),
        )
        .await
        .map_err(Failure::from)?;
    println!(
        "created event {} ({name}): 5 kW from {} for 30 minutes",
        created["id"].as_str().unwrap_or("?"),
        created["intervalPeriod"]["start"].as_str().unwrap_or("?")
    );
    Ok(())
}

async fn cancel(client: &Client<BusinessLogic>) -> Result {
    let program = program_id(client, CAPACITY_PROGRAM).await?;
    let query = Query::new().param("programID", program.as_str());
    let events: Vec<Value> = client
        .get_all_json("events", &query)
        .await
        .map_err(Failure::from)?;
    let latest = events
        .iter()
        .filter(|e| {
            e["eventName"]
                .as_str()
                .is_some_and(|n| n.starts_with("triggered-"))
        })
        .max_by_key(|e| {
            e["createdDateTime"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .and_then(|e| e["id"].as_str().map(str::to_string))
        .ok_or("there is no triggered event; `openadr trigger event` makes one")?;
    let _: Value = client
        .send_json("DELETE", &format!("events/{latest}"), None)
        .await
        .map_err(Failure::from)?;
    println!("deleted event {latest}");
    Ok(())
}

async fn report(ven: &Client<VirtualEndNode>) -> Result {
    let events: Vec<Value> = ven
        .get_all_json("events", &Query::new())
        .await
        .map_err(Failure::from)?;
    let curve = events
        .iter()
        .find(|e| e["eventName"] == PRICE_CURVE)
        .ok_or("the VEN sees no price curve: is this a VTN `openadr dev` seeded?")?;
    let event_id = curve["id"].as_str().unwrap_or_default();
    let filed: Value = ven
        .send_json(
            "POST",
            "reports",
            Some(&json!({
                "eventID": event_id,
                "clientName": "ven-1",
                "reportName": format!("usage-{}", openadr::model::Timestamp::now().as_second()),
                "payloadDescriptors": [{
                    "payloadType": "USAGE",
                    "readingType": "DIRECT_READ",
                    "units": "KWH",
                }],
                "resources": [{
                    "resourceName": "water-heater",
                    "intervalPeriod": curve["intervalPeriod"],
                    "intervals": [{ "id": 0, "payloads": [{ "type": "USAGE", "values": [0.42] }] }],
                }],
            })),
        )
        .await
        .map_err(Failure::from)?;
    println!(
        "filed report {} for event {event_id}: 0.42 kWh in its first interval",
        filed["id"].as_str().unwrap_or("?")
    );
    Ok(())
}
