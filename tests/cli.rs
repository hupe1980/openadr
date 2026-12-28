//! The `openadr` binary, as a shell sees it: exit status, standard output and standard error.

#![cfg(feature = "cli")]

use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

/// A command with nothing in its environment.
fn openadr(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openadr"));
    command.env_clear().args(args);
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Kills its process when a test ends, however it ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Lines of a pipe as they arrive.
fn lines(pipe: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn next(lines: &mpsc::Receiver<String>) -> String {
    lines.recv_timeout(Duration::from_secs(60)).expect("a line")
}

/// An `openadr dev` on a free port, and the environment it wrote.
struct Dev {
    _server: Running,
    env: Vec<(String, String)>,
    dir: PathBuf,
}

impl Dev {
    fn start(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join("dev.env");
        let mut server = openadr(&["dev", "--listen", "127.0.0.1:0", "--env-file"])
            .arg(&env_file)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let banner = lines(server.stdout.take().unwrap());
        let server = Running(server);
        // The last thing it does before it settles, so the env file is there and complete.
        while !next(&banner).contains("openadr conformance") {}
        let env = std::fs::read_to_string(&env_file).unwrap();
        let env = env
            .lines()
            .filter_map(|l| l.strip_prefix("export ")?.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Self {
            _server: server,
            env,
            dir,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = openadr(args);
        command.envs(self.env.iter().cloned());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[test]
fn a_wrong_command_line_exits_2_and_names_what_is_wrong() {
    let url = "http://127.0.0.1:9/x";
    for (args, named) in [
        (&["frobnicate"][..], "frobnicate"),
        (&["get", "programs"], "OPENADR_URL"),
        (&["get", "programs", "--url", "vtn.example"], "--url"),
        (&["get", "program", "--url", url], "programs"),
        (
            &["get", "events", "--url", url, "--limit", "many"],
            "--limit",
        ),
        (
            &["get", "events", "--url", url, "--all", "--skip", "2"],
            "--skip",
        ),
        (
            &["get", "events", "evt-1", "--url", url, "--active"],
            "--active",
        ),
        (
            &["get", "programs", "--url", url, "--event", "e"],
            "--event",
        ),
        (
            &["get", "programs", "--url", url, "--client-id", "a"],
            "--client-secret",
        ),
        (&["post", "events", "--url", url], "--data"),
        (&["post", "events", "--url", url, "--data", "{"], "--data"),
        (
            &["watch", "events", "--url", url, "--interval", "0"],
            "--interval",
        ),
        (&["vtn", "--listen", "3000"], "--listen"),
        (&["vtn"], "--database"),
        (&["vtn", "--ephemeral", "--issuer", "x"], "--jwks-url"),
        (&["vtn", "--ephemeral", "--mqtt-retain"], "--mqtt-broker"),
        (
            &["vtn", "--ephemeral", "--client", "bl-1:hunter2"],
            "--client",
        ),
        (
            &[
                "vtn",
                "--ephemeral",
                "--bl-token",
                "a",
                "--client",
                "a:b:bl",
            ],
            "--client",
        ),
        (
            &["vtn", "--ephemeral", "--payload-validation", "hard"],
            "--payload-validation",
        ),
        (&["vtn", "--storage-key", "00"], "--database"),
        (
            &["vtn", "--no-webhooks", "--webhook-key", "k"],
            "--webhook-key",
        ),
        (
            &[
                "vtn",
                "--ephemeral",
                "--mqtt-broker",
                "mqtt://b",
                "--mqtt-bl-client",
                "bl",
            ],
            "--mqtt-callback-secret",
        ),
        (&["dev", "--listen", "0.0.0.0:3000"], "--ephemeral"),
        (&["dev", "--client", "a:b:bl"], "--client"),
        (&["conformance"], "OPENADR_URL"),
        (
            &["conformance", "--url", url, "--bl-client", "bl-1"],
            "--bl-client",
        ),
        (
            &["conformance", "--url", url, "--ven-token", "t"],
            "--ven-client-id",
        ),
        (&["trigger", "event"], "OPENADR_URL"),
        (&["trigger", "nothing"], "nothing"),
        (&["explain", "not-fund"], "not-found"),
    ] {
        let output = openadr(args).output().unwrap();
        let error = stderr(&output);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(error.contains(named), "{args:?}: {error}");
        assert!(!error.contains("hunter2"), "a secret in {error}");
    }
}

#[test]
fn an_empty_variable_counts_as_unset() {
    // How a workflow file spells "no token": the variable is there and says nothing.
    let output = openadr(&["get", "programs"])
        .env("OPENADR_URL", "")
        .output()
        .unwrap();
    assert!(stderr(&output).contains("no VTN"), "{}", stderr(&output));
}

#[test]
fn a_server_secret_may_come_from_the_environment() {
    let wrong = |name: &str| {
        let args = [
            "vtn",
            "--listen",
            "127.0.0.1:0",
            "--database",
            "/nowhere/openadr.sqlite",
            "--mqtt-broker",
            "mqtt://127.0.0.1:1",
        ];
        let output = openadr(&args).env(name, "short,hunter2").output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{name}: {}", stderr(&output));
        stderr(&output)
    };
    // Each is read, so a wrong one is refused, and none is repeated.
    for (variable, named) in [
        ("OPENADR_VTN_STORAGE_KEY", "32 bytes"),
        (
            "OPENADR_VTN_MQTT_CALLBACK_SECRET",
            "OPENADR_VTN_MQTT_CALLBACK_SECRET",
        ),
    ] {
        let error = wrong(variable);
        assert!(error.contains(named), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }
}

#[test]
fn help_and_completions_are_on_every_command() {
    let help = |args: &[&str]| {
        let output = openadr(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        String::from_utf8(output.stdout).unwrap()
    };
    for command in [
        "dev",
        "vtn",
        "get",
        "post",
        "put",
        "delete",
        "watch",
        "trigger",
        "conformance",
        "discover",
        "explain",
        "hash-secret",
        "completions",
        "version",
    ] {
        assert!(help(&["--help"]).contains(command));
        assert!(!help(&[command, "-h"]).is_empty());
        assert!(help(&[command, "--help"]).contains("Usage: openadr"));
        assert!(help(&["completions", "bash"]).contains(command));
    }
}

#[test]
fn get_says_when_a_page_is_not_everything() {
    let dev = Dev::start("get");
    let page = dev.run(&["get", "events", "--limit", "1"]);
    assert!(stderr(&page).contains("--all"), "{}", stderr(&page));
    assert_eq!(
        serde_json::from_slice::<Value>(&page.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let all = dev.run(&["get", "events", "--all"]);
    assert!(stderr(&all).is_empty(), "{}", stderr(&all));
    let all: Value = serde_json::from_slice(&all.stdout).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 3);

    let id = all[0]["id"].as_str().unwrap();
    assert_eq!(dev.json(&["get", "events", id])["id"], id);
    assert!(dev.json(&["get", "auth/server"])["tokenURL"].is_string());

    let missing = dev.run(&["get", "events", "evt-nothing"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("404"), "{}", stderr(&missing));
}

#[test]
fn dev_writes_the_env_file_last_and_only_if_it_runs() {
    let dev = Dev::start("dev");
    let url = &dev.env.iter().find(|(k, _)| k == "OPENADR_URL").unwrap().1;
    let address = url.trim_start_matches("http://").split('/').next().unwrap();
    let file = dev.dir.join("second.env");
    let second = openadr(&["dev", "--listen", address, "--env-file"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(1));
    assert!(stderr(&second).contains("--listen"), "{}", stderr(&second));
    assert!(!file.exists());

    // Everything a tariff needs is on, webhooks included.
    assert_eq!(dev.json(&["get", "notifiers"])["WEBHOOK"], true);
    for scenario in ["event", "report", "cancel"] {
        let output = dev.run(&["trigger", scenario]);
        assert!(output.status.success(), "{scenario}: {}", stderr(&output));
    }
}

#[test]
fn watch_prints_what_changed_and_stops_when_it_is_refused() {
    let dev = Dev::start("watch");
    let programs = dev.json(&["get", "programs"]);
    let program = programs[0]["id"].as_str().unwrap();
    let mut watch = dev
        .command(&["watch", "events", "--interval", "1s", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = lines(watch.stdout.take().unwrap());
    let _watch = Running(watch);
    let line = || serde_json::from_str::<Value>(&next(&out)).unwrap();
    for _ in 0..3 {
        assert_eq!(line()["change"], "present");
    }

    let body = |name: &str| {
        serde_json::json!({
            "programID": program,
            "eventName": name,
            "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT1H" },
            "intervals": [{ "id": 0, "payloads": [{ "type": "PRICE", "values": [0.25] }] }],
        })
        .to_string()
    };
    let created = dev.json(&["post", "events", "--data", &body("one")]);
    let id = created["id"].as_str().unwrap();
    let added = line();
    assert_eq!(
        (&added["change"], added["id"].as_str()),
        (&"added".into(), Some(id))
    );
    assert_eq!(added["object"]["eventName"], "one");

    dev.json(&["put", "events", id, "--data", &body("two")]);
    let changed = line();
    assert_eq!(changed["change"], "changed");
    assert_eq!(changed["members"], serde_json::json!(["eventName"]));

    dev.json(&["delete", "events", id]);
    let removed = line();
    assert_eq!(
        (&removed["change"], removed["id"].as_str()),
        (&"removed".into(), Some(id))
    );

    // A longer collection than one page is watched whole.
    for n in 0..60 {
        dev.json(&["post", "events", "--data", &body(&format!("n{n}"))]);
    }
    let mut seen = std::collections::BTreeSet::new();
    while seen.len() < 60 {
        let line = line();
        assert_eq!(line["change"], "added", "{line}");
        seen.insert(line["id"].to_string());
    }

    // A wrong secret will not become right.
    let refused = dev
        .command(&["watch", "events"])
        .env("OPENADR_CLIENT_SECRET", "wrong")
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("invalid_client"),
        "{}",
        stderr(&refused)
    );
}

/// A restarted VTN signs its tokens with another key, and `watch` goes on with a new one.
#[test]
fn watch_goes_on_after_the_vtn_restarted() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let listen = format!("127.0.0.1:{port}");
    let url = format!("http://{listen}/openadr3/1.1.0");
    let start = || {
        let args = ["vtn", "--listen", &listen, "--client", "bl:a-secret:bl"];
        let server = openadr(&args).stderr(Stdio::null()).spawn().unwrap();
        let server = Running(server);
        while std::net::TcpStream::connect(&listen).is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }
        server
    };
    let client = |args: &[&str]| {
        let mut command = openadr(args);
        command.args(["--url", &url, "--client-id", "bl"]);
        command.env("OPENADR_CLIENT_SECRET", "a-secret");
        command
    };
    let post = |name: &str| {
        let body = serde_json::json!({ "programName": name }).to_string();
        let output = client(&["post", "programs", "--data", &body])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
    };
    let first = start();
    post("before");
    let mut watch = client(&["watch", "programs", "--interval", "1s", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = lines(watch.stdout.take().unwrap());
    let _watch = Running(watch);
    assert!(next(&out).contains("before"));
    drop(first);
    let _second = start();
    post("after");
    while !next(&out).contains("after") {}
}

#[test]
fn conformance_reads_the_environment_and_writes_its_files() {
    let dev = Dev::start("conformance");
    let before = dev.json(&["get", "events", "--all"]);
    let (html, badge) = (dev.dir.join("report.html"), dev.dir.join("badge.json"));
    let output = dev
        .command(&["conformance", "--json", "--report"])
        .arg(&html)
        .arg("--badge")
        .arg(&badge)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    // Every credential it needs is in the env file.
    let skipped: Vec<_> = findings
        .iter()
        .filter(|f| f["outcome"] == "skipped")
        .collect();
    assert!(skipped.is_empty(), "{skipped:?}");
    let failed = findings
        .iter()
        .any(|f| f["outcome"] == "failed" && f["severity"] == "required");
    assert_eq!(output.status.code(), Some(i32::from(failed)));
    assert!(
        std::fs::read_to_string(html)
            .unwrap()
            .contains("<!doctype html>")
    );
    let badge: Value = serde_json::from_slice(&std::fs::read(badge).unwrap()).unwrap();
    assert!(badge["message"].as_str().unwrap().ends_with("required"));
    assert_eq!(dev.json(&["get", "events", "--all"]), before);

    // Nobody there: nothing was measured, which is not a pass.
    let nobody = openadr(&["conformance", "--url", "http://127.0.0.1:9/x"]);
    let output = { nobody }.output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn an_interrupted_conformance_run_cleans_up_and_exits_130() {
    let dev = Dev::start("interrupt");
    let before = dev.json(&["get", "programs", "--all"]);
    let child = dev
        .command(&["conformance"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Once it has created something. The process is this test's own.
    while dev.json(&["get", "programs", "--all"]) == before {}
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    let output = child.wait_with_output().unwrap();
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(130), "{error}");
    assert!(error.contains("interrupted"), "{error}");
    assert!(!error.contains("left behind"), "{error}");
    assert_eq!(dev.json(&["get", "programs", "--all"]), before);
}

#[test]
fn the_version_names_the_key_exchange() {
    for args in [["version"], ["--version"]] {
        let output = openadr(&args).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        // The release job and the formula's test read this line.
        let first = format!("openadr {} (OpenADR ", env!("CARGO_PKG_VERSION"));
        assert!(text.starts_with(&first), "{text}");
        let tls = text.lines().find(|l| l.starts_with("tls")).unwrap();
        assert!(tls.contains("aws-lc-rs · X25519MLKEM768, "), "{tls}");
        assert!(tls.contains("TLS 1.3, TLS 1.2"), "{tls}");
    }
}
