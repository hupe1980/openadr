//! `openadr discover`: the VEN's half of `[Def §Discovery and Configuration of Local VTNs]`.

use std::time::Duration;

use clap::Args;

/// Browse the local network for VTNs that advertise `_openadr3._tcp`, and print what answered.
///
/// It prints every answer and picks none: which one to enrol with is a decision about the site.
/// Finding nothing is not an error.
#[derive(Debug, Args)]
pub struct Discover {
    /// How long to listen
    #[arg(long, value_name = "FOR", default_value = "3s", value_parser = super::args::some_duration)]
    timeout: Duration,

    /// Print JSON
    #[arg(long)]
    json: bool,
}

pub fn run(args: Discover) -> super::args::Result {
    let timeout = args.timeout;
    let found =
        super::args::block_on(async move { Ok(openadr::discovery::discover(timeout).await?) })?;
    if args.json {
        let records: Vec<serde_json::Value> = found
            .iter()
            .map(|s| {
                serde_json::json!({
                    "instance": s.instance,
                    "hostname": s.hostname,
                    "port": s.port,
                    "url": s.local_url(),
                    "version": s.version,
                    "programNames": s.program_names,
                    "requiresAuth": s.requires_auth,
                    "openapiUrl": s.openapi_url,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    if found.is_empty() {
        let seconds = args.timeout.as_secs();
        eprintln!("no VTN answered on this network within {seconds}s");
    }
    for service in &found {
        println!("{}", service.local_url());
        println!("  instance      {}", service.instance);
        println!("  version       {}", service.version);
        let auth = if service.requires_auth { "yes" } else { "no" };
        println!("  requires auth {auth}");
        if !service.program_names.is_empty() {
            println!("  programmes    {}", service.program_names.join(", "));
        }
        if let Some(url) = &service.openapi_url {
            println!("  openapi       {url}");
        }
    }
    Ok(())
}
