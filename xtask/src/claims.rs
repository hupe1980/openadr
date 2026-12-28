//! `check-claims`: what the documentation, the action and the packages state, held to the source.
//!
//! A version, a count and a list of features are written by hand in many files, and every one of
//! them was stale at least once.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use openadr::{DEFAULT_BASE_PATH, conformance::checks};

const SITE: &str = "https://hupe1980.github.io/openadr/docs";

pub fn run(root: &Path) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let (minor, _) = version.rsplit_once('.').context("a version has a patch")?;
    let total = checks().len();
    let mut wrong = Vec::new();

    for path in files(root)? {
        let text = fs::read_to_string(&path)?;
        let name = path.strip_prefix(root)?.display();
        for (n, line) in text.lines().enumerate() {
            let mut stale = |what: &str, found: &str, is: &str| {
                wrong.push(format!("{name}:{}: {what} {found}, but it is {is}", n + 1));
            };
            for found in after(line, "hupe1980/openadr@v") {
                if found != version {
                    stale("names release", &found, version);
                }
            }
            for found in after(line, "version: v").chain(after(line, "such as v")) {
                if found != version {
                    stale("names release", &found, version);
                }
            }
            for found in after(line, "openadr = { version = \"") {
                if found != minor {
                    stale("depends on", &found, minor);
                }
            }
            for found in after(line, "/openadr3/") {
                let path = format!("/openadr3/{found}");
                if found.contains('.') && path != DEFAULT_BASE_PATH {
                    stale("uses the base path", &path, DEFAULT_BASE_PATH);
                }
            }
            for found in counted(line, "checks") {
                if found != total {
                    stale("counts", &format!("{found} checks"), &total.to_string());
                }
            }
        }
    }

    // Every feature is described where a reader chooses one.
    let manifest = fs::read_to_string(root.join("Cargo.toml"))?;
    let embedding = fs::read_to_string(root.join("site/content/docs/embedding.md"))?;
    let readme = fs::read_to_string(root.join("README.md"))?;
    let features = features(&manifest);
    ensure!(!features.is_empty(), "Cargo.toml has no features");
    for feature in &features {
        for (page, text) in [("README.md", &readme), ("embedding.md", &embedding)] {
            if !text.contains(&format!("`{feature}`")) {
                wrong.push(format!("{page} does not name the feature `{feature}`"));
            }
        }
    }

    // A check that was renamed is not cited under its old name.
    let coverage = fs::read_to_string(root.join("site/content/docs/spec-coverage.md"))?;
    for cited in coverage.split('`').skip(1).step_by(2) {
        let is_id = cited.matches('-').count() >= 2
            && cited.chars().all(|c| c.is_ascii_lowercase() || c == '-');
        if is_id && !checks().iter().any(|c| c.id == cited) {
            wrong.push(format!(
                "spec-coverage.md cites `{cited}`, which is no check"
            ));
        }
    }

    // The index a language model is given says what the pages say about themselves.
    let index = fs::read_to_string(root.join("site/static/llms.txt"))?;
    for (name, page) in crate::docs::pages(root)? {
        let stem = Path::new(&name).file_stem().unwrap().to_string_lossy();
        let (Some(title), Some(description)) = (front(&page, "title"), front(&page, "description"))
        else {
            continue;
        };
        let line = format!("- [{title}]({SITE}/{stem}/): {description}");
        if stem != "_index" && !index.lines().any(|l| l == line) {
            wrong.push(format!("site/static/llms.txt lacks the line\n  {line}"));
        }
    }

    ensure!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    println!(
        "release {version}, {DEFAULT_BASE_PATH}, {total} checks and {} features are what the documentation says",
        features.len()
    );
    Ok(())
}

/// What a reader or a user of the action sees. The changelog speaks of the past.
fn files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = [
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "action.yml",
        "site/config.toml",
        "site/static/llms.txt",
    ]
    .iter()
    .map(|f| root.join(f))
    .collect();
    let mut folders: Vec<PathBuf> = ["deploy", "packaging", "site/content", "site/templates"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).with_context(|| folder.display().to_string())? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

/// The version-like text after each `marker` in a line.
fn after<'a>(line: &'a str, marker: &'a str) -> impl Iterator<Item = String> + 'a {
    line.match_indices(marker).filter_map(move |(at, _)| {
        let found: String = line[at + marker.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let found = found.trim_end_matches('.').to_string();
        (!found.is_empty()).then_some(found)
    })
}

/// The numbers a line puts before `noun`, with at most one word between them.
fn counted(line: &str, noun: &str) -> Vec<usize> {
    let words: Vec<&str> = line
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .collect();
    words
        .iter()
        .enumerate()
        .filter(|(_, w)| **w == noun)
        .filter_map(|(n, _)| {
            words[n.saturating_sub(2)..n]
                .iter()
                .rev()
                .find_map(|w| w.parse().ok())
        })
        .collect()
}

fn features(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .skip_while(|l| *l != "[features]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter_map(|l| l.split_once(" = ").map(|(name, _)| name))
        .filter(|name| *name != "default" && !name.starts_with(['#', ' ']))
        .collect()
}

fn front<'a>(page: &'a str, key: &str) -> Option<&'a str> {
    page.strip_prefix("+++")?
        .split_once("+++")?
        .0
        .lines()
        .find_map(|l| {
            l.strip_prefix(key)?
                .trim()
                .strip_prefix('=')?
                .trim()
                .strip_prefix('"')
        })
        .map(|v| v.trim_end_matches('"'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_is_found_next_to_its_noun() {
        assert_eq!(counted("runs 62 black-box checks, then", "checks"), [62]);
        assert_eq!(counted("# 62 checks, as a page", "checks"), [62]);
        assert!(counted("4 of them skip; no checks", "checks").is_empty());
        assert!(counted("the two unauthenticated checks run", "checks").is_empty());
    }

    #[test]
    fn a_version_ends_where_it_ends() {
        let found: Vec<_> = after("uses: hupe1980/openadr@v0.15.0.", "openadr@v").collect();
        assert_eq!(found, ["0.15.0"]);
        assert_eq!(after("/openadr3/<v>", "/openadr3/").count(), 0);
    }
}
