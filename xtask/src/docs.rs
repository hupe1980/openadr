//! `check-docs`: what the documentation says to type, typed.
//!
//! * The console blocks of the pages in [`SESSIONS`] run in order, in one shell per page, against
//!   the VTN the page starts. A command must succeed, and what the page shows it printing must be
//!   what it prints. `…` in a page, a time and a request id match anything.
//! * Every `--option` a page gives to an `openadr` command must be one that command has.
//! * Every ```` ```rust ```` block compiles. What a page takes as given (`client`, `ven_secret`) is
//!   declared in `xtask/docs/<page>.rs`.
//!
//! `xtask/docs/<page>.sh` prepares a session. It may define `before`, which is called with each
//! command before the command runs.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};

/// The pages whose commands are run.
const SESSIONS: [&str; 3] = [
    "README.md",
    "site/content/docs/getting-started.md",
    "site/content/docs/cli.md",
];
/// Commands that install something, build this repository or look at the network. They are not run.
const NOT_RUN: [&str; 5] = ["brew ", "docker ", "cargo ", "openadr discover", "diff "];
/// The port the pages use, and where the check listens unless `$OPENADR_DOCS_PORT` says otherwise.
const PORT: &str = "3000";
const CHECK_PORT: &str = "38139";

pub fn run(root: &Path) -> Result<()> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .canonicalize()?;
    let pages = pages(root)?;
    let mut wrong = Vec::new();

    cargo(
        root,
        &["build", "--quiet", "--features", "cli", "--bin", "openadr"],
        &target,
    )?;
    let binary = target.join("debug");

    let options = options(&pages, &binary.join("openadr"), &mut wrong)?;
    println!("{options} options in the pages exist");

    for name in SESSIONS {
        let page = &pages[name];
        let ran = session(root, name, page, &binary, &target, &mut wrong)?;
        println!("{name}: {ran} commands run");
    }
    match snippets(root, &pages, &target) {
        Ok(compiled) => println!("{compiled} Rust snippets compile"),
        Err(e) => wrong.push(e.to_string()),
    }

    ensure!(wrong.is_empty(), "\n{}", wrong.join("\n\n"));
    Ok(())
}

/// Every page a reader gets, by path.
pub fn pages(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut names: Vec<String> = vec![
        "README.md".into(),
        "deploy/README.md".into(),
        "site/templates/index.html".into(),
    ];
    for entry in fs::read_dir(root.join("site/content/docs"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.ends_with(".md") {
            names.push(format!("site/content/docs/{name}"));
        }
    }
    names
        .into_iter()
        .map(|name| {
            let text = fs::read_to_string(root.join(&name)).with_context(|| name.clone())?;
            Ok((name, text))
        })
        .collect()
}

fn cargo(dir: &Path, args: &[&str], target: &Path) -> Result<()> {
    let status = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(args)
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", target)
        .status()?;
    ensure!(status.success(), "cargo {} failed", args.join(" "));
    Ok(())
}

/// The fenced blocks of a page whose language is `language`, each with the line it starts after.
fn blocks<'a>(page: &'a str, language: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut open: Option<(usize, bool, usize, String)> = None;
    for (n, line) in page.lines().enumerate() {
        let trimmed = line.trim_start();
        match (&mut open, trimmed.strip_prefix("```")) {
            (None, Some(info)) => {
                let mut info = info.split(',').map(str::trim);
                let wanted = info.next() == Some(language) && info.all(|i| i != "compile_fail");
                open = Some((n + 1, wanted, line.len() - trimmed.len(), String::new()));
            }
            (Some(_), Some("")) => {
                let (at, wanted, _, text) = open.take().expect("the block is open");
                if wanted {
                    found.push((at, text));
                }
            }
            (Some((_, _, indent, text)), _) => {
                let line: &'a str = line.get(*indent..).unwrap_or(trimmed);
                text.push_str(line);
                text.push('\n');
            }
            (None, None) => {}
        }
    }
    found
}

struct Step {
    line: usize,
    command: String,
    /// What the page shows it printing.
    output: String,
}

/// The commands of a page. A line that ends in `\`, or leaves a quote open, goes on.
fn steps(page: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    for (at, block) in blocks(page, "console") {
        let mut going_on = false;
        for (n, line) in block.lines().enumerate() {
            if let Some(command) = line.strip_prefix("$ ").filter(|_| !going_on) {
                steps.push(Step {
                    line: at + n + 1,
                    command: command.to_string(),
                    output: String::new(),
                });
            } else if let Some(step) = steps.last_mut() {
                let text = if going_on {
                    &mut step.command
                } else {
                    &mut step.output
                };
                text.push('\n');
                text.push_str(line);
            }
            going_on = steps.last().is_some_and(|s| {
                s.output.is_empty()
                    && (s.command.ends_with('\\') || s.command.matches('\'').count() % 2 == 1)
            });
        }
    }
    steps
}

fn options(
    pages: &BTreeMap<String, String>,
    openadr: &Path,
    wrong: &mut Vec<String>,
) -> Result<usize> {
    let mut help: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0;
    for (name, page) in pages {
        for step in steps(page) {
            let command = step.command.split('#').next().unwrap_or_default();
            for call in command.split("openadr ").skip(1) {
                let mut words = call.split_whitespace();
                let Some(sub) = words
                    .next()
                    .filter(|s| s.chars().all(|c| c.is_alphabetic() || c == '-'))
                else {
                    continue;
                };
                if !help.contains_key(sub) {
                    let output = Command::new(openadr).args([sub, "--help"]).output()?;
                    if !output.status.success() {
                        continue;
                    }
                    help.insert(sub.into(), String::from_utf8(output.stdout)?);
                }
                for word in words.take_while(|w| !w.starts_with(['|', '>'])) {
                    let word = word.trim_start_matches(['"', '(', '[']);
                    let Some(option) = word.strip_prefix("--") else {
                        continue;
                    };
                    let option: String = option
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .collect();
                    let known = named(&help[sub]).contains(format!("--{option}").as_str());
                    if !known {
                        wrong.push(format!(
                            "{name}:{}: `openadr {sub}` has no option --{option}",
                            step.line
                        ));
                    }
                    count += 1;
                }
            }
        }
    }

    // The tables and the prose: an option is one that some command has, and every option of the VTN
    // is described somewhere.
    let helps = [
        "vtn",
        "dev",
        "get",
        "post",
        "watch",
        "conformance",
        "discover",
    ]
    .map(|sub| {
        let output = Command::new(openadr).args([sub, "--help"]).output();
        output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    });
    let helps = helps.into_iter().collect::<std::io::Result<Vec<_>>>()?;
    let all: BTreeSet<&str> = helps.iter().flat_map(|h| named(h)).collect();
    let described: BTreeSet<&str> = pages.values().flat_map(|page| named(page)).collect();
    for (name, page) in pages {
        for (n, line) in page.lines().enumerate() {
            for quoted in line.split('`').skip(1).step_by(2) {
                if !quoted.starts_with("--") {
                    continue;
                }
                for option in named(quoted) {
                    if !all.contains(option) {
                        wrong.push(format!("{name}:{}: no command has {option}", n + 1));
                    }
                    count += 1;
                }
            }
        }
    }
    for option in named(&helps[0]) {
        if option != "--help" && !described.contains(option) {
            wrong.push(format!("no page describes `openadr vtn {option}`"));
        }
    }
    Ok(count)
}

/// The long options in a text.
fn named(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("--") && w.len() > 3)
        .collect()
}

/// Run the commands of a page, and return how many ran.
fn session(
    root: &Path,
    name: &str,
    page: &str,
    binary: &Path,
    target: &Path,
    wrong: &mut Vec<String>,
) -> Result<usize> {
    let port = std::env::var("OPENADR_DOCS_PORT").unwrap_or_else(|_| CHECK_PORT.into());
    let here = |text: &str| {
        text.replace(&format!(":{PORT}"), &format!(":{port}"))
            .replace("0.0.0.0", "127.0.0.1")
            .replace("localhost", "127.0.0.1")
    };
    let stem = Path::new(name).file_stem().unwrap().to_string_lossy();
    let dir = target.join("check-docs").join(&*stem);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("out"))?;
    if let Ok(setup) = fs::read_to_string(root.join(format!("xtask/docs/{stem}.sh"))) {
        fs::write(dir.join("setup.sh"), here(&setup))?;
    }

    let steps: Vec<Step> = steps(page)
        .into_iter()
        .filter(|s| !NOT_RUN.iter().any(|skip| s.command.starts_with(skip)))
        .collect();
    ensure!(!steps.is_empty(), "{name} has no commands");

    let mut script = String::from(
        "before() { :; }\n[ -f setup.sh ] && . ./setup.sh\nserver=\n\
         stop() { [ -z \"$server\" ] || { kill $server; wait $server; server=; } 2>/dev/null; }\n\
         trap stop EXIT\n",
    );
    for (n, step) in steps.iter().enumerate() {
        let command = here(&step.command);
        writeln!(script, "before {}", quoted(&command))?;
        if is_server(&command) {
            let code = command.split(" #").next().unwrap_or_default().trim_end();
            writeln!(
                script,
                "stop; rm -f .openadr-dev.env\n{code} --listen 127.0.0.1:{port} >out/{n} 2>&1 &\nserver=$!\n\
                 echo 1 >out/{n}.status\nfor _ in $(seq 100); do\n\
                 if ! kill -0 $server 2>/dev/null; then break; fi\n\
                 if grep -qE 'listening|openadr conformance' out/{n} 2>/dev/null && curl -sf \
                 http://127.0.0.1:{port}/openadr3/1.1.0/auth/server >/dev/null; then echo 0 >out/{n}.status; break; fi\n\
                 sleep 0.1; done"
            )?;
        } else if command.starts_with("openadr watch") {
            let code = command.split(" #").next().unwrap_or_default().trim_end();
            writeln!(
                script,
                "{code} >out/{n} 2>&1 & watch=$!\nsleep 2\n\
                 if kill $watch 2>/dev/null; then echo 0; else echo 1; fi >out/{n}.status\n\
                 wait $watch 2>/dev/null"
            )?;
        } else {
            writeln!(
                script,
                "{{ {command}\n}} >out/{n} 2>&1\necho $? >out/{n}.status"
            )?;
        }
    }
    fs::write(dir.join("session.sh"), script)?;

    let mut path = binary.as_os_str().to_owned();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let mut bash = Command::new("bash");
    for (key, _) in std::env::vars().filter(|(k, _)| k.starts_with("OPENADR_")) {
        bash.env_remove(key);
    }
    bash.arg("session.sh")
        .current_dir(&dir)
        .env("PATH", path)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .status()?;

    for (n, step) in steps.iter().enumerate() {
        let read =
            |file: String| fs::read_to_string(dir.join("out").join(file)).unwrap_or_default();
        let (printed, status) = (read(n.to_string()), read(format!("{n}.status")));
        let refused = step.output.lines().any(|l| l.starts_with("error:"));
        let mut complain = |why: &str| {
            wrong.push(format!(
                "{name}:{}: $ {}\n{why}\n--- it printed\n{}",
                step.line,
                step.command,
                printed
                    .lines()
                    .rev()
                    .take(12)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        };
        if (status.trim() == "0") == refused {
            complain(&format!("exit status {}", status.trim()));
        }
        for line in here(&step.output).lines().filter(|l| !l.trim().is_empty()) {
            if !matches(line, &printed) {
                complain(&format!(
                    "the page shows a line that it does not print: {line}"
                ));
            }
        }
    }
    Ok(steps.len())
}

fn is_server(command: &str) -> bool {
    command.starts_with("openadr dev") || command.starts_with("openadr vtn")
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Whether `printed` holds the words of `line` in order, on one line or several.
fn matches(line: &str, printed: &str) -> bool {
    let mut rest = printed;
    line.split_whitespace()
        .flat_map(|word| word.split('…'))
        .filter(|part| !part.is_empty() && !varies(part))
        .all(|part| match rest.find(part) {
            Some(at) => {
                rest = &rest[at + part.len()..];
                true
            }
            None => false,
        })
}

/// A time or a request id, which are new at every run.
fn varies(word: &str) -> bool {
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let digits = word.chars().filter(char::is_ascii_digit).count();
    (word.ends_with('Z') && word.contains('T') && digits >= 14)
        || (word.len() == 36 && word.matches('-').count() == 4)
}

/// Compile every Rust block, and return how many there are.
///
/// Each becomes a file of its own in which it keeps its line number, so an error points at the page.
fn snippets(root: &Path, pages: &BTreeMap<String, String>, target: &Path) -> Result<usize> {
    let dir = target.join("check-docs/snippets");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let mut lib = String::from("#![allow(warnings)]\n");
    let mut count = 0;
    for (name, page) in pages {
        let stem = Path::new(name).file_stem().unwrap().to_string_lossy();
        let given: String = fs::read_to_string(root.join(format!("xtask/docs/{stem}.rs")))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .fold(String::new(), |all, line| all + line + " ");
        for (at, code) in blocks(page, "rust") {
            let file = format!("{stem}.md.{at}.rs");
            let text = format!(
                "pub async fn snippet() -> Result<(), Box<dyn std::error::Error>> {{ use crate::given; {given} let _ = {{{}{code}}}; Ok(()) }}\n",
                "\n".repeat(at)
            );
            fs::write(dir.join(&file), text)?;
            writeln!(lib, "#[path = {file:?}] mod s{count};")?;
            count += 1;
        }
    }
    lib.push_str("pub fn given<T>() -> T { unimplemented!() }\n");
    fs::write(dir.join("lib.rs"), lib)?;
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            "{}\nopenadr = {{ path = {:?}, features = [{}] }}\n",
            include_str!("../docs/Cargo.toml.in"),
            root,
            // What the pages use; the argument parser is not among it.
            r#""ven", "conformance", "internal-auth", "external-auth", "sqlite", "postgres", "webhook", "mqtt", "websocket", "mdns", "tls", "jiff""#
        ),
    )?;
    fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock"))?;
    if cargo(
        &dir,
        &["check", "--quiet", "--message-format", "short"],
        target,
    )
    .is_err()
    {
        bail!(
            "a Rust snippet does not compile. The file name and the line number above are the page's. \
             What a page takes as given is declared in xtask/docs/<page>.rs"
        );
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_goes_on_and_then_prints() {
        let page = "x\n```console\n$ a \\\n  b\nout\n$ curl -d '{\n  }'\n\n$ c\n```\n$ not this\n";
        let steps = steps(page);
        let seen: Vec<_> = steps
            .iter()
            .map(|s| (s.line, s.command.as_str(), s.output.trim()))
            .collect();
        assert_eq!(
            seen,
            [
                (3, "a \\\n  b", "out"),
                (6, "curl -d '{\n  }'", ""),
                (9, "c", "")
            ]
        );
    }

    #[test]
    fn what_is_new_at_every_run_matches_anything() {
        let printed = "error: gone (request 5b82306a-c47b-4f22-adb0-07a01ed38206)\n  see: x\n";
        assert!(matches(
            "error: gone (request 00000000-0000-0000-0000-000000000000)",
            printed
        ));
        assert!(matches("error: … see: x", printed));
        assert!(!matches("error: lost", printed));
        assert!(varies("2026-02-11T09:00:00Z"));
        assert!(!varies("evt-00000001"));
    }

    #[test]
    fn a_block_that_must_not_compile_is_left_out() {
        let page = "```rust\na\n```\n```rust,compile_fail\nb\n```\n```rust,ignore\nc\n```\n";
        let found: Vec<_> = blocks(page, "rust").into_iter().map(|(_, t)| t).collect();
        assert_eq!(found, ["a\n", "c\n"]);
    }
}
