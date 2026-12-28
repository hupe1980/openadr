//! `openadr`: one binary for both sides of the protocol.
//!
//! `openadr vtn` and `openadr dev` run a Virtual Top Node; the other commands talk to one, this one
//! or anybody's.
//!
//! Exit status: 0 for success, 1 for a command that failed, 2 for one that was used wrongly.
//! `openadr conformance` documents its own.

mod args;
mod conform;
mod dev;
mod discover;
mod explain;
mod query;
mod serve;
mod trigger;

use clap::{CommandFactory as _, Parser, Subcommand};

/// OpenADR 3 tools: run a VTN, talk to one, measure one.
#[derive(Debug, Parser)]
#[command(
    name = "openadr",
    version = version(),
    propagate_version = false,
    max_term_width = 100,
    after_help = "\
Getting started:
  $ openadr dev                # in one terminal
  $ source .openadr-dev.env    # in another
  $ openadr get events
  $ openadr trigger event

Environment (a flag wins, and an empty variable counts as unset):
  OPENADR_URL
  OPENADR_TOKEN, or OPENADR_CLIENT_ID and OPENADR_CLIENT_SECRET
  OPENADR_VEN_CLIENT_ID, OPENADR_VEN_CLIENT_SECRET      for `trigger` and `conformance`
  OPENADR_VEN2_CLIENT_ID, OPENADR_VEN2_CLIENT_SECRET    for `conformance`
  RUST_LOG                                              for `vtn` and `dev`"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a VTN with clients and moving data, for development
    Dev(Box<dev::DevArgs>),
    /// Run a Virtual Top Node
    Vtn(Box<serve::VtnArgs>),
    /// Read a collection, or one object
    Get(query::Get),
    /// Create an object
    Post(query::Post),
    /// Replace an object
    Put(query::Put),
    /// Delete an object
    Delete(query::Delete),
    /// Poll a collection and print what was added, changed or removed
    Watch(query::Watch),
    /// Make something happen on a VTN that `openadr dev` seeded
    Trigger(trigger::Trigger),
    /// Measure a VTN against the specification
    Conformance(conform::Conformance),
    /// Find VTNs on this network over mDNS
    Discover(discover::Discover),
    /// Say what a problem type or a conformance check means
    Explain(explain::Explain),
    /// Hash a client secret for `openadr vtn --client-hashed`
    HashSecret(HashSecret),
    /// Print a shell completion script
    Completions {
        /// The shell to write it for
        shell: clap_complete::Shell,
    },
    /// Print the version, and what a TLS handshake offers
    Version,
}

/// Print an Argon2id hash of a client secret, for `openadr vtn --client-hashed <ID:HASH:ROLE>`.
///
/// The hash identifies the secret and cannot be used as one, so it may stand in a configuration
/// file. `--client` takes the secret itself, which then shows in the process table.
#[derive(Debug, clap::Args)]
struct HashSecret {
    /// The secret, or `-` to read it from standard input
    secret: String,
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Dev(args) => dev::run(*args),
        Command::Vtn(args) => serve::run(*args),
        Command::Get(args) => query::get(args),
        Command::Post(args) => query::post(args),
        Command::Put(args) => query::put(args),
        Command::Delete(args) => query::delete(args),
        Command::Watch(args) => query::watch(args),
        Command::Trigger(args) => trigger::run(args),
        // It reserves 1 for a VTN that failed, so its own errors are 2.
        Command::Conformance(args) => conform::run(args).map_err(|e| args::usage(e.to_string())),
        Command::Discover(args) => discover::run(args),
        Command::Explain(args) => explain::run(args),
        Command::HashSecret(args) => hash_secret(&args.secret),
        Command::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "openadr",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Command::Version => {
            println!("openadr {}", version());
            Ok(())
        }
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(if error.is::<args::Usage>() { 2 } else { 1 });
    }
}

fn hash_secret(secret: &str) -> args::Result {
    let secret = match secret {
        "-" => std::io::read_to_string(std::io::stdin())?
            .trim_end_matches(['\n', '\r'])
            .to_string(),
        secret => secret.to_string(),
    };
    if secret.is_empty() {
        return Err(args::usage("the secret is empty"));
    }
    println!(
        "{}",
        openadr::vtn::auth::InternalAuth::hash_secret(&secret)?
    );
    Ok(())
}

/// The version line, and what a handshake offers, read from the live provider.
fn version() -> String {
    let line = format!(
        "{} (OpenADR {})",
        env!("CARGO_PKG_VERSION"),
        openadr::SPEC_VERSION
    );
    let Ok(provider) = openadr::install_crypto_provider() else {
        return format!("{line}\ntls      no provider installed");
    };
    let groups: Vec<String> = provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();
    let mut versions: Vec<String> = Vec::new();
    for suite in &provider.cipher_suites {
        let v = format!("{:?}", suite.version().version).replace("TLSv1_", "TLS 1.");
        if !versions.contains(&v) {
            versions.push(v);
        }
    }
    format!(
        "{line}\ntls      aws-lc-rs · {} · {} · FIPS {}",
        groups.join(", "),
        versions.join(", "),
        if provider.fips() { "yes" } else { "no" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        // clap's own check: no clashing flags, no group that names a missing argument.
        Cli::command().debug_assert();
    }

    #[test]
    fn every_command_and_option_has_help() {
        fn check(command: &clap::Command) {
            for arg in command.get_arguments() {
                assert!(
                    arg.get_help().is_some(),
                    "{} {} has no help",
                    command.get_name(),
                    arg.get_id()
                );
            }
            for sub in command.get_subcommands() {
                assert!(sub.get_about().is_some(), "{} has no help", sub.get_name());
                check(sub);
            }
        }
        let mut command = Cli::command();
        command.build();
        check(&command);
    }
}
