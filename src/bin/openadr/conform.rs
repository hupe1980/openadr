//! `openadr conformance`: measure a VTN against the specification.

use clap::Args;
use openadr::conformance::{Credential, Report, RunMeta, Runner, Severity, Target};

use super::args::{Result, base_url, block_on, env, usage};

/// Measure a VTN against OpenADR 3 (1.1.0).
///
/// Half of the specification is about writes, so the run creates objects, named
/// `oadr-conformance-…`, and deletes them at the end, also after a failure or Ctrl-C. It changes
/// no object it did not create. Webhooks and MQTT messages about its own objects do go out to
/// whoever subscribes to them, so prefer a VTN that is not in production.
#[derive(Debug, Args)]
#[command(after_help = "\
Exit status:
  0    no required check failed
  1    a required check failed, or with --strict any check
  2    the run could not start, its output could not be written, or nothing was measured
  130  interrupted; what the run had created was deleted")]
pub struct Conformance {
    /// Base URL of the VTN, with its base path [env: OPENADR_URL]
    #[arg(long, value_name = "URL", help_heading = "Connection")]
    url: Option<String>,

    /// A business-logic bearer token [env: OPENADR_TOKEN]
    #[arg(
        long,
        value_name = "TOKEN",
        help_heading = "Connection",
        conflicts_with = "bl_client"
    )]
    bl_token: Option<String>,

    /// Business-logic client credentials [env: OPENADR_CLIENT_ID, OPENADR_CLIENT_SECRET]
    #[arg(long, value_name = "ID:SECRET", help_heading = "Connection")]
    bl_client: Option<String>,

    /// A VEN bearer token
    #[arg(
        long,
        value_name = "TOKEN",
        help_heading = "Connection",
        conflicts_with = "ven_client",
        requires = "ven_client_id"
    )]
    ven_token: Option<String>,

    /// VEN client credentials [env: OPENADR_VEN_CLIENT_ID, OPENADR_VEN_CLIENT_SECRET]
    ///
    /// Without a VEN, the checks on object privacy are skipped.
    #[arg(long, value_name = "ID:SECRET", help_heading = "Connection")]
    ven_client: Option<String>,

    /// The clientID the VEN credential stands for, if it is not the ID in --ven-client
    #[arg(long, value_name = "ID", help_heading = "Connection")]
    ven_client_id: Option<String>,

    /// A bearer token of a second VEN, with another clientID
    #[arg(
        long,
        value_name = "TOKEN",
        help_heading = "Connection",
        conflicts_with = "ven2_client"
    )]
    ven2_token: Option<String>,

    /// Client credentials of a second VEN
    /// [env: OPENADR_VEN2_CLIENT_ID, OPENADR_VEN2_CLIENT_SECRET]
    ///
    /// Only a VEN can file a report, so without it the checks on reading and changing another
    /// VEN's reports are skipped.
    #[arg(long, value_name = "ID:SECRET", help_heading = "Connection")]
    ven2_client: Option<String>,

    /// Print JSON
    #[arg(long, help_heading = "Output")]
    json: bool,

    /// Exit 1 if any check failed, not only a required one
    #[arg(long, help_heading = "Output")]
    strict: bool,

    /// Also write an HTML report to this file
    #[arg(long, value_name = "FILE", help_heading = "Output")]
    report: Option<String>,

    /// Also write a shields.io endpoint badge (JSON) to this file
    #[arg(long, value_name = "FILE", help_heading = "Output")]
    badge: Option<String>,
}

pub fn run(args: Conformance) -> Result {
    let mut target = Target::new(base_url(args.url.as_deref())?);
    let bl_from_env = || {
        let token = env("OPENADR_TOKEN").map(Credential::Token);
        token.or_else(|| from_env("OPENADR_CLIENT_ID", "OPENADR_CLIENT_SECRET"))
    };
    if let Some(bl) = by_flag(args.bl_token, args.bl_client, "--bl-client")?.or_else(bl_from_env) {
        target = target.with_business_logic(bl);
    }
    let ven = by_flag(args.ven_token, args.ven_client, "--ven-client")?
        .or_else(|| from_env("OPENADR_VEN_CLIENT_ID", "OPENADR_VEN_CLIENT_SECRET"));
    match (ven, args.ven_client_id) {
        (Some(ven), Some(id)) => target = target.with_ven(ven, id),
        (Some(Credential::ClientCredentials { id, secret }), None) => {
            let client = id.clone();
            target = target.with_ven(Credential::ClientCredentials { id, secret }, client);
        }
        // The parser asks for --ven-client-id with --ven-token.
        (Some(Credential::Token(_)), None) | (None, None) => {}
        (None, Some(_)) => {
            return Err(usage(
                "--ven-client-id describes a credential: pass --ven-token or --ven-client too",
            ));
        }
    }
    let other = by_flag(args.ven2_token, args.ven2_client, "--ven2-client")?
        .or_else(|| from_env("OPENADR_VEN2_CLIENT_ID", "OPENADR_VEN2_CLIENT_SECRET"));
    if let Some(other) = other {
        target = target.with_other_ven(other);
    }

    let runner = Runner::new(target)?;
    let (report, interrupted) = block_on(measure(&runner))?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report.to_json())?);
    } else {
        print!("{report}");
    }
    let meta = RunMeta {
        generated: openadr::model::Timestamp::now().floor_second().to_string(),
        suite_version: env!("CARGO_PKG_VERSION").into(),
        spec_version: openadr::SPEC_VERSION.into(),
    };
    if let Some(path) = &args.report {
        write(path, "--report", &report.to_html(&meta))?;
        eprintln!("report written to {path}");
    }
    if let Some(path) = &args.badge {
        write(path, "--badge", &report.badge(&meta).to_string())?;
    }

    let status = if interrupted {
        130
    } else {
        exit_status(&report, args.strict)
    };
    if status != 0 {
        std::process::exit(status);
    }
    Ok(())
}

/// Nothing required was attempted: an unreachable VTN, or no credentials. That is not a pass.
fn exit_status(report: &Report, strict: bool) -> i32 {
    let (passed, failed, _) = report.tally(Severity::Required);
    if passed + failed == 0 {
        2
    } else if failed > 0 || (strict && report.failures().next().is_some()) {
        1
    } else {
        0
    }
}

/// Run the suite. The first Ctrl-C or SIGTERM ends it early and lets it clean up; the second ends
/// the process and says what is left.
async fn measure(runner: &Runner) -> Result<(Report, bool)> {
    let mut run = std::pin::pin!(runner.run());
    tokio::select! {
        report = &mut run => return Ok((report, false)),
        _ = interrupted() => {}
    }
    runner.stop();
    eprintln!("interrupted: deleting what this run created; interrupt again to leave it");
    tokio::select! {
        report = &mut run => Ok((report, true)),
        _ = interrupted() => {
            for path in runner.created() {
                eprintln!("left behind: {path}");
            }
            std::process::exit(130);
        }
    }
}

async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminated) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminated.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn write(path: &str, flag: &str, text: &str) -> Result {
    std::fs::write(path, text).map_err(|e| format!("{flag} {path}: {e}").into())
}

/// The parser refuses both at once.
fn by_flag(token: Option<String>, pair: Option<String>, flag: &str) -> Result<Option<Credential>> {
    if let Some(token) = token {
        return Ok(Some(Credential::Token(token)));
    }
    let Some(pair) = pair else { return Ok(None) };
    // The first colon: a secret may contain one, an id may not.
    match pair.split_once(':') {
        Some((id, secret)) if !id.is_empty() && !secret.is_empty() => {
            Ok(Some(Credential::ClientCredentials {
                id: id.to_string(),
                secret: secret.to_string(),
            }))
        }
        // The value is not repeated: it is, or contains, a secret.
        _ => Err(usage(format!("{flag} takes <ID:SECRET>"))),
    }
}

fn from_env(id: &str, secret: &str) -> Option<Credential> {
    Some(Credential::ClientCredentials {
        id: env(id)?,
        secret: env(secret)?,
    })
}
