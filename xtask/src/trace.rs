//! `trace` — the Definition's requirements against the citations in the source.
//!
//! The third of the three. [`check-model`](crate::model) guards the objects and
//! [`check-paths`](crate::paths) the endpoint surface, both against the OpenAPI document; this asks
//! the same question of the *prose*, where the requirements that are not a schema live.
//!
//! A **normative statement** is a line carrying an RFC 2119 keyword in capitals — `MUST`,
//! `MUST NOT`, `SHALL`, `SHALL NOT` — and belongs to the deepest heading above it. `SHOULD` and
//! `MAY` are excluded: they are recommendations and permissions, and folding them in would turn a
//! coverage number into an opinion.
//!
//! A **citation** is `[Def §Section Name]` in a doc comment or a conformance check's `clause`. That
//! convention was already in use in fifty places, so this reads what was being written rather than
//! asking for a second annotation to keep in step with the first.
//!
//! # Two modes, one gate
//!
//! The Definition is the one input that may not be redistributed, so it is neither in the
//! repository nor on a CI runner. What the gate needs from it is small — each heading, and how many
//! requirements sit under it — and that is checked in as `spec/definition-v<version>.sections`, the
//! **index**: heading text and a count per line, no prose.
//!
//! * **With the release package** (`$OPENADR_REFERENCE/OpenADR-3-specification-v<version>/`), the
//!   Definition is verified against the digest `spec.lock` pins, its sections are extracted, and
//!   the index is compared with what they produce. A stale index fails, so CI can never trace
//!   against headings the Definition no longer has. `trace --update` rewrites it.
//! * **Without it**, the index is read, after checking it was taken from the Definition `spec.lock`
//!   pins. The report then names sections but cannot quote them.
//!
//! # What the gate says
//!
//! * **Cited.** Every section carrying a requirement is *named* by something in the tree. A
//!   requirement nothing anywhere names fails the build. What it removes is a requirement with no
//!   code near it and nobody noticing — the shape of D-092 and R-016.
//! * **Resolved.** Every citation names a heading the Definition has. A heading renamed between
//!   releases otherwise turns its citations into decoration while the section they meant goes
//!   uncited — and the report says nothing about where the coverage went.
//! * **Checked.** The section is named by a **test or a conformance check** rather than only by a
//!   doc comment. A citation is a claim by whoever wrote it, and the only evidence for a claim is
//!   something that runs. This is a ratchet rather than a gate: [`MIN_CHECKED`] may not fall.
//!
//! Where a citation counts as evidence is decided by where it is written:
//!
//! * a `clause` in `src/conformance/suite.rs` — a black-box check run against a live VTN;
//! * anything under `tests/` — an integration test;
//! * anything in `src/` after that file's first `#[cfg(test)]` — a unit test. A heuristic, and an
//!   exact one for this crate, where the test module is the last thing in every file;
//! * anything else — a mention.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::pin::read_verified;

/// The citation prefix of the Definition.
const PREFIX: &str = "Def";

/// Documents that were cited once and are no more, each with where its content went.
///
/// A citation of one of these resolves to nothing, so it is refused outright rather than ignored:
/// the code it sits on still claims to meet a requirement, and the claim now points nowhere.
const RETIRED: &[(&str, &str)] = &[(
    "Notifiers",
    "\"OpenADR 3 Object Operation Notifications via Additional Protocols\" was a separate document \
     beside 3.1.0; release 1.1.0 folded it into the Definition (sections Notifications, MQTT, MQTT \
     Upstream, WebSocket, Targeted Objects, Notifier Constants, and Security's MQTT and WebSocket)",
)];

/// Sections whose requirements are not this crate's to meet, each with the reason.
///
/// Against 3.1.0 it was empty, and that was the finding: every normative statement was met by
/// something in `src/` and cited from it. Release 1.1.0 adds requirements this crate does not meet
/// yet — the optional WebSocket binding, MQTT upstream, pagination among them — and whether each is
/// out of scope or merely not done is a decision for whoever moves the code to 1.1.0, so nothing is
/// exempted on its behalf here. An exemption is a decision on the record: it appears in the report,
/// so the next person reads the reason rather than rediscovering the gap.
///
/// `(key, why)`. An entry that is not needed is refused, in both directions — a section that carries
/// no requirement, and a section that is exempted *and* cited. An unused exemption is a claim nobody
/// checks, which is the shape D-119 found in the problem-type registry.
const NOT_OURS: &[(&str, &str)] = &[];

/// The floor for requirements whose section a test or a conformance check names.
///
/// A ratchet, not a target: raise it when the number rises, and never lower it to make a build pass.
/// Against 3.1.0 it sat at the total, 34. The 1.1.0 Definition states 87: re-pointing the 3.1.0
/// citations reached 47, and 1.1.0's own rules (targeting, timestamps, durations, pagination,
/// invalid tokens, object deletion) took it to 70. 038's WebSocket binding and MQTT upload took it
/// to the total, 87, where it sits again.
const MIN_CHECKED: usize = 87;

/// How strong the evidence behind a citation is.
///
/// Ordered: a check outranks a test, and a test outranks a mention. A section is reported at its
/// strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    /// A doc comment naming the section. A claim, and no more than that.
    Mention,
    /// A unit or integration test.
    Test,
    /// A conformance check, which runs black-box against a live VTN.
    Check,
}

impl Evidence {
    fn mark(self) -> &'static str {
        match self {
            Evidence::Mention => "cited",
            Evidence::Test => "tested",
            Evidence::Check => "checked",
        }
    }

    /// Whether this is evidence rather than a claim.
    fn runs(self) -> bool {
        self >= Evidence::Test
    }
}

/// One place a section is cited from.
#[derive(Debug, Clone)]
struct Citation {
    file: String,
    evidence: Evidence,
}

/// One heading of the Definition.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    /// What a citation must say to name this heading: its text, or `Parent > Text` when the text
    /// alone names more than one heading.
    key: String,
    /// How many normative statements sit directly under it.
    count: usize,
    /// The first of them — line and text — when read from the Definition itself; the index does
    /// not carry prose.
    first: Option<(usize, String)>,
}

/// Where the inputs are, as `main` resolves them.
pub struct Inputs<'a> {
    /// The release, for the index header.
    pub version: &'a str,
    /// The release package's Definition, which may not exist on this machine.
    pub definition: PathBuf,
    /// Its digest, from `spec.lock`.
    pub definition_sha256: &'a str,
    /// The checked-in index.
    pub index: PathBuf,
}

/// The checked-in index of a release, relative to the repository root.
pub fn index_path(version: &str) -> String {
    format!("spec/definition-v{version}.sections")
}

/// The sections to trace, from the Definition when it is here and from the index otherwise.
fn load(inputs: &Inputs, update: bool) -> Result<(Vec<Section>, PathBuf)> {
    if !inputs.definition.exists() {
        if update {
            bail!(
                "`trace --update` rewrites the index from the Definition, and there is none at {}. \
                 Unpack the OpenADR Alliance's release package into $OPENADR_REFERENCE (or \
                 concepts/reference/).",
                inputs.definition.display()
            );
        }
        let text = std::fs::read_to_string(&inputs.index).with_context(|| {
            format!(
                "reading {}; with the release package at {}, `cargo xtask trace --update` writes it",
                inputs.index.display(),
                inputs.definition.display()
            )
        })?;
        let (digest, sections) = parse_index(&text)?;
        if digest != inputs.definition_sha256 {
            bail!(
                "{} was taken from the Definition with sha256 {digest}, but spec.lock pins {}. \
                 Run `cargo xtask trace --update` on a machine with the release package.",
                inputs.index.display(),
                inputs.definition_sha256
            );
        }
        return Ok((sections, inputs.index.clone()));
    }

    let bytes = read_verified(
        &inputs.definition,
        inputs.definition_sha256,
        "definition-sha256",
    )?;
    let source = String::from_utf8(bytes)
        .with_context(|| format!("{} is not UTF-8", inputs.definition.display()))?;
    let sections = sections(&source)?;
    let rendered = render_index(inputs.version, inputs.definition_sha256, &sections);
    if update {
        std::fs::write(&inputs.index, &rendered)?;
        println!("wrote {}", inputs.index.display());
    } else if std::fs::read_to_string(&inputs.index).ok().as_deref() != Some(rendered.as_str()) {
        bail!(
            "{} does not match {} — CI traces from the index, so it would be tracing headings the \
             Definition does not have. Run `cargo xtask trace --update` and commit the result.",
            inputs.index.display(),
            inputs.definition.display()
        );
    }
    Ok((sections, inputs.definition.clone()))
}

/// Emit the traceability report, failing if a requirement's section is uncited, a citation names
/// nothing, or the checked floor falls.
pub fn run(repo_root: &Path, inputs: &Inputs, update: bool) -> Result<()> {
    let (sections, source) = load(inputs, update)?;
    let prefixes: Vec<&str> = std::iter::once(PREFIX)
        .chain(RETIRED.iter().map(|(p, _)| *p))
        .collect();
    let citations = collect_citations(repo_root, &prefixes)?;

    let mut report = String::new();
    let mut uncited: Vec<String> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();
    let mut stale: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut covered = 0usize;
    let mut checked = 0usize;

    let _ = writeln!(report, "\n{PREFIX} ({})", source.display());
    let normative: Vec<&Section> = sections.iter().filter(|s| s.count > 0).collect();
    if normative.is_empty() {
        bail!(
            "no normative statements found in {}; the extractor and the document have diverged",
            source.display()
        );
    }

    for section in &normative {
        total += section.count;
        let cited = citations
            .get(&(PREFIX, section.key.clone()))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let strongest = cited.iter().map(|c| c.evidence).max();
        let sites: Vec<String> = cited
            .iter()
            .map(|c| format!("{} ({})", c.file, c.evidence.mark()))
            .collect();
        let exempt = NOT_OURS.iter().find(|(k, _)| *k == section.key);

        if strongest.is_some_and(Evidence::runs) {
            checked += section.count;
        } else if !cited.is_empty() && exempt.is_none() {
            unchecked.push(format!(
                "  - [{PREFIX} §{}] — {} requirement(s), named only by {}",
                section.key,
                section.count,
                sites.join(", ")
            ));
        }

        let mark = match (cited.is_empty(), exempt) {
            (false, Some(_)) => {
                // Exempted and cited: the exemption is stale, and a stale exemption is a reason
                // nobody will re-examine when the section next changes.
                stale.push(format!(
                    "  - [{PREFIX} §{}] is exempted in NOT_OURS and cited by {}; drop the exemption",
                    section.key,
                    sites.join(", ")
                ));
                covered += section.count;
                "STALE"
            }
            (false, None) => {
                covered += section.count;
                strongest.map_or("cited", Evidence::mark)
            }
            (true, Some(_)) => "n/a",
            (true, None) => {
                // The text as well as the line where there is one, because the next step is
                // deciding *where* the requirement is met, and that is a question about what it says.
                let quote = section
                    .first
                    .as_ref()
                    .map_or_else(String::new, |(line, text)| {
                        format!(
                            "\n      {}:{line}  {}",
                            inputs.definition.display(),
                            excerpt(text)
                        )
                    });
                uncited.push(format!(
                    "  - [{PREFIX} §{}] has {} requirement(s) and nothing in {} names it.{quote}",
                    section.key,
                    section.count,
                    repo_root.display(),
                ));
                "UNCITED"
            }
        };

        let _ = writeln!(
            report,
            "  {:>7}  {:>2} req  §{}",
            mark, section.count, section.key
        );
        if let Some((_, why)) = exempt {
            let _ = writeln!(report, "           ↳ not ours: {why}");
        }
        for by in &sites {
            let _ = writeln!(report, "           ↳ {by}");
        }
    }

    print!("{report}");
    println!(
        "\n{covered}/{total} normative statements sit in a section this implementation cites."
    );
    println!(
        "{checked}/{total} sit in a section a test or a conformance check names \
         (floor {MIN_CHECKED})."
    );
    if !unchecked.is_empty() {
        println!(
            "\nNamed, but only by a doc comment — a claim rather than evidence (ROADMAP B-03):\n{}",
            unchecked.join("\n")
        );
    }

    // An exemption for a section that carries no requirement at all is the other kind of stale: it
    // describes a gap the document does not have.
    for (key, _) in NOT_OURS {
        if !normative.iter().any(|s| s.key == *key) {
            stale.push(format!(
                "  - [{PREFIX} §{key}] is exempted in NOT_OURS but carries no requirement"
            ));
        }
    }

    // Citations that name no heading, and citations of a document that is gone.
    let keys: BTreeSet<&str> = sections.iter().map(|s| s.key.as_str()).collect();
    let mut dangling: Vec<String> = Vec::new();
    let mut retired_cited: BTreeSet<&str> = BTreeSet::new();
    for ((prefix, key), sites) in &citations {
        let files: Vec<&str> = sites.iter().map(|c| c.file.as_str()).collect();
        if RETIRED.iter().any(|(p, _)| p == prefix) {
            retired_cited.insert(prefix);
            dangling.push(format!(
                "  - [{prefix} §{key}] in {} cites a retired document",
                files.join(", ")
            ));
        } else if !keys.contains(key.as_str()) {
            let hint = sections
                .iter()
                .filter(|s| {
                    s.key.eq_ignore_ascii_case(key)
                        || s.key.rsplit(" > ").next() == Some(key.as_str())
                })
                .map(|s| format!("`{}`", s.key))
                .collect::<Vec<_>>();
            let hint = if hint.is_empty() {
                String::new()
            } else {
                format!(" (did you mean {}?)", hint.join(" or "))
            };
            dangling.push(format!(
                "  - [{prefix} §{key}] in {} names no heading{hint}",
                files.join(", ")
            ));
        }
    }
    let dangling_count = dangling.len();
    for (prefix, why) in RETIRED {
        if retired_cited.contains(prefix) {
            dangling.push(format!("  ([{prefix} §…]: {why})"));
        }
    }

    if !stale.is_empty() {
        bail!(
            "the traceability exemptions are out of date:\n{}",
            stale.join("\n")
        );
    }
    let mut failures: Vec<String> = Vec::new();
    if !dangling.is_empty() {
        failures.push(format!(
            "{} citation(s) name no section of the Definition — re-point each at the heading that \
             now holds its requirement:\n{}",
            dangling_count,
            dangling.join("\n")
        ));
    }
    if !uncited.is_empty() {
        failures.push(format!(
            "{} section(s) carry a requirement nothing cites:\n{}\n\nCite the section from the \
             code that meets it — `[Def §Name]` in a doc comment or a conformance check's `clause` \
             — or add it to `NOT_OURS` in xtask/src/trace.rs with the reason it is out of scope.",
            uncited.len(),
            uncited.join("\n")
        ));
    }
    if checked < MIN_CHECKED {
        failures.push(format!(
            "{checked} requirement(s) are named by a test or a conformance check, and the floor is \
             {MIN_CHECKED}. Something that used to be covered by a test is not any more. Restore \
             the coverage rather than lowering `MIN_CHECKED` in xtask/src/trace.rs — the floor is a \
             ratchet, and lowering it is how a coverage number becomes a decoration."
        ));
    }
    if !failures.is_empty() {
        bail!(failures.join("\n\n"));
    }
    Ok(())
}

/// One line of the requirement, short enough to read in an error message.
fn excerpt(text: &str) -> String {
    const LIMIT: usize = 140;
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.char_indices().nth(LIMIT) {
        Some((at, _)) => format!("{}…", &flat[..at]),
        None => flat,
    }
}

/// Every heading of an AsciiDoc document, in document order, with the normative statements under
/// each.
///
/// Verbatim blocks (`----` listing, `....` literal, `++++` passthrough, ```` ``` ```` fenced) and
/// comments (`//` lines, `////` blocks) are skipped: a `MUST` in an example payload or an editor's
/// note is not a requirement, and a line starting with `=` inside one is not a heading.
///
/// A heading text that occurs more than once — 1.1.0 has `MQTT`, `WebSocket` and `Webhooks` both
/// under Notifications and under Security — is keyed `Parent > Text` for every occurrence, so a
/// citation says which one it means. Fails if that still leaves two headings with one key.
fn sections(source: &str) -> Result<Vec<Section>> {
    struct Raw {
        title: String,
        parent: Option<String>,
        count: usize,
        first: Option<(usize, String)>,
    }

    let mut raw: Vec<Raw> = Vec::new();
    // The open heading at each level, so a heading's parent is the nearest shallower one.
    let mut open: Vec<(usize, String)> = Vec::new();
    let mut verbatim: Option<&str> = None;

    for (number, line) in source.lines().enumerate() {
        let number = number + 1;
        let trimmed = line.trim_end();
        if let Some(delimiter) = verbatim {
            if trimmed == delimiter {
                verbatim = None;
            }
            continue;
        }
        if is_verbatim_delimiter(trimmed) {
            verbatim = Some(trimmed);
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((level, title)) = heading(trimmed) {
            open.retain(|(l, _)| *l < level);
            raw.push(Raw {
                title: title.to_string(),
                parent: open.last().map(|(_, t)| t.clone()),
                count: 0,
                first: None,
            });
            open.push((level, title.to_string()));
            continue;
        }
        if is_normative(trimmed)
            && let Some(section) = raw.last_mut()
        {
            section.count += 1;
            section
                .first
                .get_or_insert_with(|| (number, trimmed.trim().to_string()));
        }
    }

    let mut uses: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &raw {
        *uses.entry(r.title.as_str()).or_default() += 1;
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in &raw {
        let key = match (&r.parent, uses[r.title.as_str()] > 1) {
            (Some(parent), true) => format!("{parent} > {}", r.title),
            _ => r.title.clone(),
        };
        if !seen.insert(key.clone()) {
            bail!("two headings are both cited as `{key}`; the citation key needs another level");
        }
        out.push(Section {
            key,
            count: r.count,
            first: r.first.clone(),
        });
    }
    Ok(out)
}

/// Whether a line opens or closes a block whose content is not prose.
fn is_verbatim_delimiter(line: &str) -> bool {
    if line.starts_with("```") {
        return true;
    }
    let Some(first) = line.chars().next() else {
        return false;
    };
    matches!(first, '-' | '.' | '+' | '/') && line.len() >= 4 && line.chars().all(|c| c == first)
}

/// The level and text of an AsciiDoc section title (`== Title`), if this line is one.
///
/// One to six `=` and then a space: `====` alone is an example block's delimiter, not a heading.
fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.len() - line.trim_start_matches('=').len();
    if !(1..=6).contains(&level) || !line[level..].starts_with(' ') {
        return None;
    }
    let title = line[level..].trim();
    (!title.is_empty()).then_some((level, title))
}

/// Whether a line states a requirement.
///
/// The keyword has to be a standalone capitalised word: `MUST` in prose is a requirement, `must` is
/// not, and neither is `MUSTARD`. Emphasis around it (`*MUST*`) is ordinary punctuation as far as
/// word boundaries go; quotation marks are not. A keyword in quotes is *mentioned*, not used — the
/// RFC 2119 boilerplate (`The key words "MUST", "MUST NOT", … are to be interpreted …`) states no
/// requirement, and counting it put one under Informative References. "In quotes" is an opening `"`
/// immediately before the word, which holds where the boilerplate wraps (`"SHALL` / `NOT"`) and is
/// not fooled by the 1.1.0 Datetime section's unbalanced `'T" MUST BE used`.
fn is_normative(line: &str) -> bool {
    const KEYWORDS: [&str; 2] = ["MUST", "SHALL"];
    let mut before = ' ';
    let mut word = String::new();
    for c in line.chars().chain([' ']) {
        if c.is_ascii_alphabetic() {
            word.push(c);
            continue;
        }
        if KEYWORDS.contains(&word.as_str()) && before != '"' {
            return true;
        }
        word.clear();
        before = c;
    }
    false
}

/// The index file: a header naming the Definition it was taken from, then `count<TAB>key` per
/// heading, in document order.
fn render_index(version: &str, digest: &str, sections: &[Section]) -> String {
    let mut out = format!(
        "# The section headings of the OpenADR 3 Definition, release {version}, each with the number\n\
         # of normative statements (lines carrying MUST or SHALL) directly under it. No prose: the\n\
         # Definition is not redistributable (spec/NOTICE). Written by `cargo xtask trace --update`\n\
         # from Definition-v{version}.adoc; `cargo xtask trace` traces from it when that is absent.\n\
         definition-sha256 = {digest}\n"
    );
    for section in sections {
        let _ = writeln!(out, "{}\t{}", section.count, section.key);
    }
    out
}

/// Read an index back: the digest it was taken from, and its sections.
fn parse_index(text: &str) -> Result<(String, Vec<Section>)> {
    let mut digest = None;
    let mut sections = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(value) = line.strip_prefix("definition-sha256 = ") {
            digest = Some(value.trim().to_string());
            continue;
        }
        let Some((count, key)) = line.split_once('\t') else {
            bail!("index line {}: expected `count<TAB>heading`", n + 1);
        };
        sections.push(Section {
            key: key.to_string(),
            count: count
                .parse()
                .with_context(|| format!("index line {}: `{count}` is not a count", n + 1))?,
            first: None,
        });
    }
    let digest = digest.context("the index names no `definition-sha256`")?;
    Ok((digest, sections))
}

/// The conformance suite, whose `clause` fields are checks rather than claims.
const SUITE: &str = "src/conformance/suite.rs";

/// Every `[Prefix §Section]` citation in the tree for the given prefixes, which file makes it, and
/// how strong it is.
///
/// `src/` and `tests/` both, because an integration test naming a section is exactly the evidence a
/// doc comment is not.
fn collect_citations<'p>(
    root: &Path,
    prefixes: &[&'p str],
) -> Result<BTreeMap<(&'p str, String), Vec<Citation>>> {
    let mut out: BTreeMap<(&'p str, String), Vec<Citation>> = BTreeMap::new();
    let mut files = rust_files(&root.join("src"))?;
    files.extend(rust_files(&root.join("tests"))?);
    files.sort();

    for file in files {
        let source = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        let shown = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string()
            .replace('\\', "/");
        // Everything after a file's first `#[cfg(test)]` is test code. Exact for this crate, where
        // the test module is the last item in every file that has one.
        let tests_begin = source.find("#[cfg(test)]").unwrap_or(usize::MAX);
        let is_suite = shown == SUITE;

        for prefix in prefixes {
            let opener = format!("[{prefix} §");
            for (at, _) in source.match_indices(&opener) {
                let rest = &source[at + opener.len()..];
                let Some(end) = rest.find(']') else { continue };
                // `[Def §Object Privacy, CL API-02]` cites one section and adds a note.
                let key = citation_key(rest[..end].split(',').next().unwrap_or(""));
                if key.is_empty() {
                    continue;
                }
                let evidence = if is_suite && on_a_clause_line(&source, at) {
                    Evidence::Check
                } else if shown.starts_with("tests/") || at > tests_begin {
                    Evidence::Test
                } else {
                    Evidence::Mention
                };
                let entry = out.entry((*prefix, key)).or_default();
                match entry.iter_mut().find(|c| c.file == shown) {
                    // One file may both describe a rule and test it; the stronger reading wins.
                    Some(existing) => existing.evidence = existing.evidence.max(evidence),
                    None => entry.push(Citation {
                        file: shown.clone(),
                        evidence,
                    }),
                }
            }
        }
    }
    Ok(out)
}

/// The heading a citation names, with a line break inside it undone.
///
/// rustfmt and a 100-column limit wrap a long citation like any other text, so
/// `[Def §Discovery and Configuration` / `//! of Local VTNs]` is one citation over two comment
/// lines. Read verbatim, its key holds a newline and a comment marker and names nothing.
fn citation_key(raw: &str) -> String {
    raw.lines()
        .map(|line| {
            let line = line.trim_start();
            line.strip_prefix("//!")
                .or_else(|| line.strip_prefix("///"))
                .or_else(|| line.strip_prefix("//"))
                .unwrap_or(line)
        })
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether the citation at `at` is the value of a `clause` field rather than prose around one.
///
/// A `Check`'s `clause` is what the suite *asserts against*; the same file's module documentation
/// cites sections it merely describes, and counting those would make the suite evidence for itself.
fn on_a_clause_line(source: &str, at: usize) -> bool {
    let line_start = source[..at].rfind('\n').map_or(0, |i| i + 1);
    source[line_start..at].contains("clause:")
}

/// Every `.rs` file under a directory.
fn rust_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .with_context(|| format!("reading {}", dir.display()))?
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_requirement_is_a_capitalised_keyword_and_nothing_else() {
        assert!(is_normative("A VTN *MUST* use TLS."));
        assert!(is_normative("A VTN SHALL return a 400."));
        assert!(is_normative("The VTN MUST NOT allow creation."));
        // Recommendations and permissions are a different severity and are not counted.
        assert!(!is_normative("A VEN SHOULD support MQTT 5."));
        assert!(!is_normative("A VEN MAY be pre-configured."));
        // Lower case is prose, and a longer word is a different word.
        assert!(!is_normative("this must be true"));
        assert!(!is_normative("MUSTARD is not a keyword"));
        // A keyword in quotes is named, not used.
        assert!(!is_normative(
            r#"The key words "MUST", "MUST NOT", "SHALL" are to be interpreted as in BCP 14."#
        ));
        assert!(is_normative("MUST"));
        assert!(is_normative(r#"A "VEN" MUST reconnect."#));
        assert!(is_normative(
            r#"* capital 'T" MUST BE used as date and time separator."#
        ));
    }

    #[test]
    fn a_citation_wrapped_over_comment_lines_is_one_key() {
        assert_eq!(
            citation_key("Discovery and Configuration\n//! of Local VTNs"),
            "Discovery and Configuration of Local VTNs"
        );
        assert_eq!(
            citation_key("Response\n        // Filtering"),
            "Response Filtering"
        );
        assert_eq!(citation_key(" Object Privacy "), "Object Privacy");
    }

    #[test]
    fn an_excerpt_is_one_readable_line() {
        assert_eq!(excerpt("  A VTN   SHALL\n  do it. "), "A VTN SHALL do it.");
        let long = "word ".repeat(80);
        let short = excerpt(&long);
        assert!(short.ends_with('…'));
        assert!(short.chars().count() <= 141);
    }

    #[test]
    fn asciidoc_headings_are_recognised_and_delimiters_are_not() {
        assert_eq!(heading("== Object Privacy"), Some((2, "Object Privacy")));
        assert_eq!(
            heading("===== VEN and Resource Objects"),
            Some((5, "VEN and Resource Objects"))
        );
        assert_eq!(
            heading("= OpenADR 3 1.1.0 Definitions"),
            Some((1, "OpenADR 3 1.1.0 Definitions"))
        );
        // An example block's delimiter, a Markdown heading, and prose.
        assert_eq!(heading("===="), None);
        assert_eq!(heading("## Object Privacy"), None);
        assert_eq!(heading("=x"), None);
        assert_eq!(heading("not a heading"), None);
        assert_eq!(heading(""), None);
    }

    const FIXTURE: &str = "\
:doctype: book
// A VTN MUST ignore this comment.
= Title

== Prose only
Nothing normative here.

== Notifications
A VTN SHALL support webhook notifications.

=== MQTT
A VTN SHALL provide upload topics.

----
MUST: this is an example payload
== not a heading either
----

=== WebSocket
A VTN *MUST* reject an upgrade without TLS.
A client *MUST* reconnect.
A VTN MAY do the other thing.

== Security

=== MQTT
MQTT clients *MUST* use MQTTS.

////
A VTN MUST ignore a comment block.
////
";

    /// Headings at every level, counts per section, verbatim blocks and comments skipped, and a
    /// duplicated heading text keyed by its parent.
    #[test]
    fn asciidoc_sections_are_extracted_with_their_requirements() {
        let sections = sections(FIXTURE).unwrap();
        let keyed: Vec<(&str, usize)> =
            sections.iter().map(|s| (s.key.as_str(), s.count)).collect();
        assert_eq!(
            keyed,
            [
                ("Title", 0),
                ("Prose only", 0),
                ("Notifications", 1),
                ("Notifications > MQTT", 1),
                ("WebSocket", 2),
                ("Security", 0),
                ("Security > MQTT", 1),
            ]
        );
        let websocket = &sections[4];
        assert_eq!(
            websocket.first,
            Some((
                20,
                "A VTN *MUST* reject an upgrade without TLS.".to_string()
            ))
        );
    }

    /// What `trace --update` writes is what `trace` reads back on a machine without the Definition,
    /// less the prose, and the header ties it to the Definition it was taken from.
    #[test]
    fn the_index_round_trips() {
        let sections = sections(FIXTURE).unwrap();
        let digest = "b7303afb76ea526e934584c1790dd14b62c71e5f2b7de7dea0ebe5f193a55b3a";
        let text = render_index("1.1.0", digest, &sections);
        assert!(
            !text.contains("upload topics"),
            "the index carries no prose"
        );
        let (read_digest, read) = parse_index(&text).unwrap();
        assert_eq!(read_digest, digest);
        let without_prose: Vec<Section> = sections
            .into_iter()
            .map(|s| Section { first: None, ..s })
            .collect();
        assert_eq!(read, without_prose);
        assert_eq!(render_index("1.1.0", digest, &read), text);

        assert!(parse_index("3\tNo digest\n").is_err());
        assert!(parse_index(&format!("definition-sha256 = {digest}\nthree\tx\n")).is_err());
    }

    #[test]
    fn a_heading_text_used_twice_under_one_parent_is_refused() {
        let doc = "== A\n=== B\nX MUST y.\n=== B\n";
        assert!(sections(doc).unwrap_err().to_string().contains("`A > B`"));
    }
}
