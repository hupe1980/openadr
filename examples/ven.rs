//! A VEN: registers, acts on what is in force, and files its reports.
//!
//! Start a VTN first, with `openadr dev` (then `source .openadr-dev.env`) or
//! `cargo run --features vtn --example vtn`. Then:
//!
//! ```console
//! cargo run --features ven --example ven
//! ```
//!
//! [`VenRuntime::run`] is the whole loop. What is left to write is what only this deployment knows:
//! what the load does, and what the meter reads.

use async_trait::async_trait;
use openadr::{
    client::{Client, Credentials, VirtualEndNode},
    model::{ReportResource, Value},
    ven::{DueReport, Meter, StateFile, VenConfig, VenError, VenRuntime},
};

struct HouseMeter;

#[async_trait]
impl Meter for HouseMeter {
    async fn read(&self, due: &DueReport) -> Result<Vec<ReportResource>, VenError> {
        println!("reporting {} from {}", due.payload_type, due.covers_from);
        let resource = "water-heater".parse().expect("a valid name");
        // A real meter reads its register for each interval here.
        Ok(vec![
            due.resource(resource, |_id| vec![Value::Integer(1_200)]),
        ])
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |name| std::env::var(name).ok();
    let url = var("OPENADR_URL").unwrap_or("http://localhost:3000/openadr3/1.1.0".into());
    let client = Client::<VirtualEndNode>::builder(&url)?;
    let client = match (
        var("OPENADR_VEN_CLIENT_ID"),
        var("OPENADR_VEN_CLIENT_SECRET"),
    ) {
        (Some(id), Some(secret)) => client.credentials(Credentials::new(id, secret)),
        // The static token of `examples/vtn`.
        _ => client.bearer_token("ven-token"),
    };

    let config =
        VenConfig::new("water-heater-7".parse()?).with_resources(["water-heater".parse()?]);
    let ven = VenRuntime::with_meter(client.build()?, config, HouseMeter)
        // The schedule and the reports already filed survive a restart.
        .with_state(StateFile::new("ven-state.json"))?;

    ven.run(|in_force| {
        if in_force.is_empty() {
            println!("nothing in force");
        }
        for segment in in_force {
            println!("in force since {}:", segment.start);
            for payload in &segment.payloads {
                println!("  {payload}");
            }
        }
    })
    .await?;
    Ok(())
}
