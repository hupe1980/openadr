//! `openadr explain`: what a problem type or a conformance check means, at the terminal.
//!
//! The text is compiled in: the problem table is the one the published registry page is held to by
//! `cargo xtask check-problems`, and the checks are the suite's own list. Nothing is fetched, so it
//! works on the machine where the error happened.

use openadr::conformance::{Needs, checks};
use openadr::model::problem::{PROBLEM_TYPE_BASE, PROBLEMS, problem_type};

use super::args::{Result, usage};

/// Say what a problem type or a conformance check means.
///
/// Without a name it lists everything that has an explanation.
#[derive(Debug, clap::Args)]
pub struct Explain {
    /// A problem type, as a name or as the URI in a problem's `type`, or the id of a check
    name: Option<String>,
}

pub fn run(args: Explain) -> Result {
    let Some(name) = args.name.as_deref() else {
        list();
        return Ok(());
    };
    // A `type` URI pasted from a problem body works as well as its last part.
    let name = name.strip_prefix(PROBLEM_TYPE_BASE).unwrap_or(name);
    if let Some(problem) = problem_type(name) {
        let status = problem
            .status
            .map_or_else(|| "varies".to_string(), |s| s.to_string());
        println!(
            "{}  ·  HTTP {status}\n\n{}\n",
            problem.slug,
            plain(problem.meaning)
        );
        println!("{PROBLEM_TYPE_BASE}{}", problem.slug);
        return Ok(());
    }
    if let Some(text) = check(name) {
        println!("{text}");
        return Ok(());
    }
    let hint = nearest(name).map_or_else(String::new, |n| format!("; did you mean `{n}`?"));
    Err(usage(format!(
        "nothing is called `{name}`{hint}\nRun `openadr explain` for the list."
    )))
}

fn list() {
    println!("Problem types:");
    for p in PROBLEMS {
        let status = p
            .status
            .map_or_else(|| "   ".to_string(), |s| s.to_string());
        println!("  {status}  {}", p.slug);
    }
    println!("\nConformance checks:");
    for c in checks() {
        println!("  {:<11}  {}", c.severity.to_string(), c.id);
    }
}

fn check(id: &str) -> Option<String> {
    let c = checks().iter().find(|c| c.id == id)?;
    let needs = match c.needs {
        Needs::Nothing => "no credentials",
        Needs::BusinessLogic => "a business-logic credential",
        Needs::BothRoles => "a business-logic credential and a VEN credential",
        Needs::TwoVens => "a business-logic credential and the credentials of two VENs",
    };
    Some(format!(
        "{}  ·  {}\n\n{}.\n\nTests  {}\nNeeds  {needs}\n\nhttps://hupe1980.github.io/openadr/docs/conformance/",
        c.id, c.severity, c.title, c.clause
    ))
}

/// Every name `explain` answers to.
fn names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = PROBLEMS.iter().map(|p| p.slug).collect();
    names.extend(checks().iter().map(|c| c.id));
    names
}

/// The closest known name, if any is close enough to be a typo rather than a different word.
fn nearest(name: &str) -> Option<&'static str> {
    names()
        .into_iter()
        .map(|n| (distance(name, n), n))
        .filter(|(d, n)| *d <= 3.max(n.len() / 4))
        .min()
        .map(|(_, n)| n)
}

/// Levenshtein distance over bytes; names here are ASCII.
fn distance(a: &str, b: &str) -> usize {
    let b = b.as_bytes();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.bytes().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let next = (prev + usize::from(ca != cb))
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            prev = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

/// The registry's Markdown, readable at a terminal: inline code marks dropped.
fn plain(markdown: &str) -> String {
    markdown.replace('`', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typo_suggests_the_name_it_was_meant_to_be() {
        assert_eq!(nearest("not-fund"), Some("not-found"));
        assert_eq!(nearest("unauthorised"), Some("unauthorized"));
        assert_eq!(nearest("something-else-entirely"), None);
    }

    #[test]
    fn every_problem_type_is_explainable() {
        for p in PROBLEMS {
            assert!(!p.meaning.is_empty(), "{} has no meaning", p.slug);
        }
    }

    #[test]
    fn every_check_is_explainable() {
        for c in checks() {
            let text = check(c.id).unwrap();
            assert!(text.contains(c.clause), "{}", c.id);
        }
    }
}
