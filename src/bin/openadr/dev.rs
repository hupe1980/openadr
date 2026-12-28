//! `openadr dev`: a VTN with clients and data that moves, in one command.
//!
//! It is `openadr vtn` with presets, and takes the same server options. What it adds is what a
//! first run should not have to write: three clients with generated secrets, a price programme
//! whose 24-hour curve rolls forward every quarter hour, and a capacity programme with an event
//! two minutes out. The data goes in through the VTN's own API, as any client's would.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use openadr::client::{BusinessLogic, Client, ClientError, Credentials, Query};
use openadr::vtn::auth::{InternalAuth, Scope, Scopes};
use serde_json::{Value, json};

use super::args::{Listen, Result, usage};
use super::serve::{ServerArgs, Setup, log, serve};
use super::trigger::{CAPACITY_PROGRAM, PRICE_CURVE, capacity_event, rfc3339};

const BL_CLIENT: &str = "bl-1";
const VEN_CLIENT: &str = "ven-1";
/// Owns what `ven-1` must not see; `openadr conformance` needs one.
const OTHER_VEN_CLIENT: &str = "ven-2";
const PRICE_PROGRAM: &str = "dynamic-price";

/// Run a VTN with clients and moving data, for development.
///
/// The clients are bl-1 (business logic), ven-1 and ven-2 (VENs), with new secrets at every start.
/// Webhooks are signed. WebSocket notifications and the inspector page are on too when it
/// listens on loopback.
#[derive(Debug, Args)]
#[command(after_help = "\
In another terminal:
  $ source .openadr-dev.env
  $ openadr get events
  $ openadr watch events
  $ openadr trigger event
  $ openadr conformance")]
pub struct DevArgs {
    /// Address and port to listen on; one that others can reach needs --ephemeral too
    #[arg(long, value_name = "HOST:PORT", default_value = "127.0.0.1:3000")]
    listen: Listen,

    /// Where to write the credentials, for `source`
    #[arg(long, value_name = "PATH", default_value = ".openadr-dev.env")]
    env_file: PathBuf,

    #[command(flatten)]
    server: ServerArgs,
}

pub fn run(args: DevArgs) -> Result {
    // Quieter than `vtn`, so that the banner is what a first run sees.
    log("warn");
    let DevArgs {
        listen,
        env_file,
        mut server,
    } = args;
    if !server.ephemeral && !listen.is_loopback() {
        return Err(usage(format!(
            "a development VTN on {listen} prints its credentials and would offer itself to the \
             network. Listen on loopback, or pass --ephemeral for a container you publish only to \
             yourself"
        )));
    }
    // Not `read_environment`: a shell set up for a real VTN must not have its database seeded.
    server.check(&listen)?;
    let (listen, listener) = listen.bind()?;
    server.inspector = true;
    let webhook_key = server
        .webhook
        .webhook_key
        .get_or_insert_with(secret)
        .clone();
    if listen.is_loopback() {
        // The token never leaves this host.
        server.websocket.websocket = true;
        server.websocket.websocket_without_tls = true;
    }

    // 127.0.0.1 for a wildcard: a container's `localhost` may be ::1, where nothing listens.
    let mut reachable = listen.reachable();
    if reachable != listen {
        reachable.host = "127.0.0.1".into();
    }
    let credentials = Banner {
        root: format!("http://{reachable}"),
        base_path: server.base_path.clone(),
        env_file,
        durable: server.storage.database.is_some(),
        bl_secret: secret(),
        ven_secret: secret(),
        other_ven_secret: secret(),
        webhook_key,
    };
    let url = credentials.url();
    let business_logic = Scopes::new(Scope::BUSINESS_LOGIC);
    let auth = InternalAuth::builder(format!("{url}/auth/token"))
        .client(BL_CLIENT, &credentials.bl_secret, business_logic)?
        .client(VEN_CLIENT, &credentials.ven_secret, Scopes::new(Scope::VEN))?
        .client(
            OTHER_VEN_CLIENT,
            &credentials.other_ven_secret,
            Scopes::new(Scope::VEN),
        )?;

    let setup = Setup {
        listen,
        listener,
        authenticator: std::sync::Arc::new(auth.build()),
        requires_auth: true,
        tls: None,
        server,
    };
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::select! {
                // Ends when the process is told to stop, or when it cannot start.
                served = serve(setup) => served,
                failed = seed_and_roll(&credentials) => failed,
            }
        })
}

/// 24 bytes from a CSPRNG seeded by the operating system, as hex (dev-stack/SR-003).
fn secret() -> String {
    use rand::Rng as _;
    let bytes: [u8; 24] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a run tells its user, on the terminal and in the env file.
struct Banner {
    root: String,
    base_path: String,
    env_file: PathBuf,
    durable: bool,
    bl_secret: String,
    ven_secret: String,
    other_ven_secret: String,
    webhook_key: String,
}

impl Banner {
    fn url(&self) -> String {
        format!("{}{}", self.root, self.base_path)
    }

    fn env(&self) -> String {
        format!(
            "# openadr dev: credentials for this run only. `source` this file.\n\
             export OPENADR_URL={url}\n\
             export OPENADR_CLIENT_ID={BL_CLIENT}\n\
             export OPENADR_CLIENT_SECRET={bl}\n\
             export OPENADR_VEN_CLIENT_ID={VEN_CLIENT}\n\
             export OPENADR_VEN_CLIENT_SECRET={ven}\n\
             export OPENADR_VEN2_CLIENT_ID={OTHER_VEN_CLIENT}\n\
             export OPENADR_VEN2_CLIENT_SECRET={other}\n\
             export OPENADR_WEBHOOK_KEY={key}\n",
            url = self.url(),
            bl = self.bl_secret,
            ven = self.ven_secret,
            other = self.other_ven_secret,
            key = self.webhook_key,
        )
    }

    fn render(&self) -> String {
        let storage = match self.durable {
            true => "",
            false => "   (in memory: gone when you stop it)",
        };
        format!(
            "\n  OpenADR {spec} development VTN\n\n  \
             VTN        {url}{storage}\n  \
             Inspector  {root}/_inspect#bl={BL_CLIENT}:{bl}&ven={VEN_CLIENT}:{ven}\n  \
             Clients    {BL_CLIENT}   business logic\n             \
             {VEN_CLIENT}  VEN\n             \
             {OTHER_VEN_CLIENT}  VEN\n  \
             Secrets    in {env}, new at every start\n  \
             Data       {PRICE_PROGRAM}   a 24-hour price curve that moves every 15 minutes\n             \
             {CAPACITY_PROGRAM}  an event in 2 minutes, and one for feeder-7, which {VEN_CLIENT} cannot see\n\n  \
             Try        source {env}\n             \
             openadr get events\n             \
             openadr watch events\n             \
             openadr trigger event\n             \
             openadr conformance\n",
            spec = openadr::SPEC_VERSION,
            url = self.url(),
            root = self.root,
            bl = self.bl_secret,
            ven = self.ven_secret,
            env = self.env_file.display(),
        )
    }
}

/// Write the env file with mode 0600, whole or not at all, and never through a symlink
/// (dev-stack/SR-001).
///
/// A new file next to it is written first and then renamed. The rename replaces what is at the
/// path, a link included, and does not follow it.
fn write_env_file(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("it names no file"))?;
    let mut temporary = name.to_os_string();
    temporary.push(format!(".{}", secret()));
    let temporary = path.with_file_name(temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options
        .open(&temporary)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Wait for the VTN, seed it, say how to reach it, then roll the price curve forward for good.
async fn seed_and_roll(banner: &Banner) -> Result {
    let client = Client::<BusinessLogic>::builder(&banner.url())?
        .credentials(Credentials::new(BL_CLIENT, &banner.bl_secret))
        .build()?;
    ready(&client).await?;
    let (price, curve) = seed(&client)
        .await
        .map_err(|e| format!("the VTN runs and could not be seeded: {e}"))?;
    write_env_file(&banner.env_file, &banner.env())
        .map_err(|e| format!("--env-file {}: {e}", banner.env_file.display()))?;
    println!("{}", banner.render());

    // At every quarter hour, so that the first interval is the current one and a watcher sees the
    // event change.
    loop {
        let wait = 900 - now().rem_euclid(900);
        tokio::time::sleep(Duration::from_secs(wait.unsigned_abs())).await;
        if let Err(e) = put_curve(&client, &curve, &price).await {
            eprintln!("openadr dev: could not roll the price curve forward: {e}");
        }
    }
}

/// The server starts next to this; give it ten seconds.
async fn ready(client: &Client<BusinessLogic>) -> Result {
    for _ in 0..200 {
        if client.auth_server().await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("the VTN did not answer within ten seconds".into())
}

/// The ids of the price programme and its curve, created unless a database has them from last time.
async fn seed(
    client: &Client<BusinessLogic>,
) -> std::result::Result<(String, String), ClientError> {
    let (price, _) = ensure_program(client, PRICE_PROGRAM, "PRICE", "KWH", "Dynamic price").await?;
    let query = Query::new().param("programID", price.as_str());
    let events: Vec<Value> = client.get_all_json("events", &query).await?;
    let curve = match events.iter().find(|e| e["eventName"] == PRICE_CURVE) {
        Some(event) => {
            let id = id_of(event);
            put_curve(client, &id, &price).await?;
            id
        }
        None => create(client, "events", &price_curve(&price, now())).await?,
    };

    let kind = "IMPORT_CAPACITY_LIMIT";
    let (capacity, new) =
        ensure_program(client, CAPACITY_PROGRAM, kind, "KW", "Capacity limit").await?;
    if new {
        let soon = capacity_event(&capacity, "capacity-limit-seeded", now() + 120, 3600, 11.0);
        create(client, "events", &soon).await?;
        // For a feeder ven-1 has no grant for, so that the inspector has something to hide.
        let name = "capacity-limit-feeder-7";
        let mut feeder = capacity_event(&capacity, name, now() + 1800, 7200, 4.0);
        feeder["targets"] = json!(["feeder-7"]);
        create(client, "events", &feeder).await?;
    }
    Ok((price, curve))
}

fn id_of(object: &Value) -> String {
    object["id"].as_str().unwrap_or_default().to_string()
}

async fn create(
    client: &Client<BusinessLogic>,
    collection: &str,
    body: &Value,
) -> std::result::Result<String, ClientError> {
    let created: Value = client.send_json("POST", collection, Some(body)).await?;
    Ok(id_of(&created))
}

async fn put_curve(
    client: &Client<BusinessLogic>,
    event: &str,
    program: &str,
) -> std::result::Result<(), ClientError> {
    let path = format!("events/{event}");
    let body = price_curve(program, now());
    client.send_json::<Value>("PUT", &path, Some(&body)).await?;
    Ok(())
}

/// The id of the programme with this name, and whether it had to be created.
async fn ensure_program(
    client: &Client<BusinessLogic>,
    name: &str,
    payload_type: &str,
    units: &str,
    long_name: &str,
) -> std::result::Result<(String, bool), ClientError> {
    let query = Query::new().param("programName", name);
    let found: Vec<Value> = client.get_json("programs", &query).await?;
    if let Some(program) = found.first() {
        return Ok((id_of(program), false));
    }
    let body = json!({
        "programName": name,
        "attributes": [{
            "type": "PROGRAM_LONG_NAME",
            "values": [format!("{long_name} (seeded by openadr dev)")],
        }],
        "eventPayloadDescriptors": [{ "payloadType": payload_type, "units": units }],
    });
    Ok((create(client, "programs", &body).await?, true))
}

/// Seconds since the epoch, now.
fn now() -> i64 {
    openadr::model::Timestamp::now().as_second()
}

/// 96 quarter-hour prices from the current quarter: a morning and an evening peak, a midday dip.
fn price_curve(program_id: &str, at: i64) -> Value {
    let start = at - at.rem_euclid(900);
    let intervals: Vec<Value> = (0..96)
        .map(|i| {
            let hour = ((start + i * 900).rem_euclid(86_400)) as f64 / 3600.0;
            let price = price_at(hour);
            json!({ "id": i, "payloads": [{ "type": "PRICE", "values": [price] }] })
        })
        .collect();
    json!({
        "programID": program_id,
        "eventName": PRICE_CURVE,
        "intervalPeriod": { "start": rfc3339(start), "duration": "PT15M" },
        "intervals": intervals,
    })
}

/// EUR/kWh at an hour of the (UTC) day, rounded to four places.
fn price_at(hour: f64) -> f64 {
    let bump = |centre: f64, width: f64| (-((hour - centre) / width).powi(2)).exp();
    let price = 0.18 + 0.10 * bump(8.0, 1.5) + 0.16 * bump(19.0, 2.0) - 0.08 * bump(13.0, 2.0);
    (price * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn banner() -> Banner {
        Banner {
            root: "http://127.0.0.1:3000".into(),
            base_path: "/vtn".into(),
            env_file: ".openadr-dev.env".into(),
            durable: false,
            bl_secret: "s1".into(),
            ven_secret: "s2".into(),
            other_ven_secret: "s3".into(),
            webhook_key: "s4".into(),
        }
    }

    // dev-stack/SR-001: the env file is ours, private, whole, and never written through a link.
    #[cfg(unix)]
    #[test]
    fn the_env_file_is_private_and_never_follows_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("openadr-dev-{}", secret()));
        std::fs::create_dir(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "precious").unwrap();
        let path = dir.join(".openadr-dev.env");
        std::os::unix::fs::symlink(&victim, &path).unwrap();

        write_env_file(&path, &banner().env()).unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        for line in [
            "export OPENADR_URL=http://127.0.0.1:3000/vtn",
            "export OPENADR_CLIENT_SECRET=s1",
            "export OPENADR_VEN2_CLIENT_ID=ven-2",
        ] {
            assert!(text.contains(line), "{text}");
        }
        // A directory in its place is an error, and nothing is left next to it.
        assert!(write_env_file(&dir, "x").is_err());
        let files = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(files, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // dev-stack/SR-003: 192 bits, different every time.
    #[test]
    fn secrets_are_long_and_never_repeat() {
        let (a, b) = (secret(), secret());
        assert_eq!(a.len(), 48);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_taken_port_is_reported_with_a_way_out() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen: Listen = taken.local_addr().unwrap().to_string().parse().unwrap();
        let error = listen.bind().unwrap_err().to_string();
        assert!(error.contains("--listen 127.0.0.1:"), "{error}");
        let (free, _held) = "127.0.0.1:0".parse::<Listen>().unwrap().bind().unwrap();
        assert_ne!(free.port, 0);
    }

    #[test]
    fn the_curve_starts_at_the_current_quarter_and_covers_a_day() {
        let curve = price_curve("p", 1_700_000_123);
        let quarter = 1_700_000_123 - 1_700_000_123_i64.rem_euclid(900);
        assert_eq!(curve["intervalPeriod"]["start"], rfc3339(quarter));
        assert_eq!(curve["intervals"].as_array().unwrap().len(), 96);
        assert!(
            price_at(19.0) > price_at(13.0),
            "the evening peak is above the midday dip"
        );
    }

    // inspector/SR-002: the link carries credentials in the fragment, which a browser never sends.
    #[test]
    fn the_inspector_link_keeps_credentials_out_of_the_request() {
        let text = banner().render();
        let link = text.lines().find(|l| l.contains("_inspect")).unwrap();
        assert!(
            link.contains(":3000/_inspect#bl=bl-1:s1&ven=ven-1:s2"),
            "{link}"
        );
        assert!(!link.contains('?'), "{link}");
    }
}
