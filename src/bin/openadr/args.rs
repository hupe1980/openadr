//! What several commands read the same way: the environment, addresses, durations, credentials.

use std::time::Duration;

use clap::Args;
use openadr::client::{Client, Credentials, Role};

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The command line or the environment is wrong. Exit status 2, like the parser's own errors.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Usage(String);

pub fn usage(message: impl Into<String>) -> Box<dyn std::error::Error> {
    Box::new(Usage(message.into()))
}

/// An environment variable. Set and empty is unset: that is how a workflow file or a Compose file
/// spells "none".
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// A single-threaded runtime for a command that makes a few requests.
pub fn block_on<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

// ---------------------------------------------------------------------------
// The VTN to talk to
// ---------------------------------------------------------------------------

/// How to reach the VTN.
#[derive(Debug, Args)]
#[command(next_help_heading = "Connection")]
pub struct Connection {
    /// Base URL of the VTN, with its base path [env: OPENADR_URL]
    #[arg(long, value_name = "URL")]
    url: Option<String>,

    /// A bearer token [env: OPENADR_TOKEN]
    #[arg(long, conflicts_with_all = ["client_id", "client_secret"])]
    token: Option<String>,

    /// OAuth2 client ID, exchanged for a token at the endpoint the VTN names
    /// [env: OPENADR_CLIENT_ID]
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,

    /// The secret of --client-id [env: OPENADR_CLIENT_SECRET]
    #[arg(long, value_name = "SECRET")]
    client_secret: Option<String>,
}

/// What a request authenticates with.
#[derive(Debug, PartialEq, Eq)]
pub enum Login {
    Token(String),
    Client {
        id: String,
        secret: String,
    },
    /// Nothing: a public tariff server asks for no credentials.
    Anonymous,
}

impl Connection {
    /// A client for the role the caller's requests need. Which role the credentials really have is
    /// for the VTN to say, with a `403`.
    pub fn client<R: Role>(&self) -> Result<Client<R>> {
        let builder = Client::<R>::builder(&base_url(self.url.as_deref())?)?;
        Ok(match self.login(env)? {
            Login::Token(token) => builder.bearer_token(token),
            Login::Client { id, secret } => builder.credentials(Credentials::new(id, secret)),
            Login::Anonymous => builder,
        }
        .build()?)
    }

    /// Flags first. A flag for one kind of credential hides the environment's other kind.
    fn login(&self, env: impl Fn(&str) -> Option<String>) -> Result<Login> {
        if let Some(token) = &self.token {
            return Ok(Login::Token(token.clone()));
        }
        let by_flag = self.client_id.is_some() || self.client_secret.is_some();
        if !by_flag && let Some(token) = env("OPENADR_TOKEN") {
            return Ok(Login::Token(token));
        }
        // One half may come from each: `--client-id` on the command line, the secret not.
        let id = self.client_id.clone().or_else(|| env("OPENADR_CLIENT_ID"));
        let secret = self
            .client_secret
            .clone()
            .or_else(|| env("OPENADR_CLIENT_SECRET"));
        match (id, secret) {
            (Some(id), Some(secret)) => Ok(Login::Client { id, secret }),
            (None, None) => Ok(Login::Anonymous),
            (Some(_), None) => Err(usage(
                "there is a client ID and no secret: pass --client-secret or set \
                 OPENADR_CLIENT_SECRET",
            )),
            (None, Some(_)) => Err(usage(
                "there is a client secret and no ID: pass --client-id or set OPENADR_CLIENT_ID",
            )),
        }
    }
}

/// The VTN's base URL, from `--url` or the environment, checked before anything is sent.
pub fn base_url(flag: Option<&str>) -> Result<String> {
    let (from, url) = match flag {
        Some(url) => ("--url", url.to_string()),
        None => match env("OPENADR_URL") {
            Some(url) => ("OPENADR_URL", url),
            None => return Err(usage("no VTN: pass --url or set OPENADR_URL")),
        },
    };
    match url::Url::parse(&url) {
        Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => Ok(url),
        _ => Err(usage(format!(
            "{from} is {url:?}; it takes an http or https URL with the base path, like \
             http://localhost:3000{}",
            openadr::DEFAULT_BASE_PATH
        ))),
    }
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// Where to listen: a host or an address, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    /// Without the brackets of an IPv6 address.
    pub host: String,
    pub port: u16,
}

impl std::str::FromStr for Listen {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let wrong = || "expected <HOST>:<PORT>, like 127.0.0.1:3000 or [::1]:3000".to_string();
        let (host, port) = text.rsplit_once(':').ok_or_else(wrong)?;
        let port = port.parse().map_err(|_| wrong())?;
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if bare.is_empty() || (bare.contains(':') && bare == host) {
            return Err(wrong());
        }
        Ok(Self {
            host: bare.to_string(),
            port,
        })
    }
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl Listen {
    /// Whether only this host can reach it.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// Bind it. Port 0 becomes the port the system chose, in the address that comes back.
    pub fn bind(self) -> Result<(Self, std::net::TcpListener)> {
        let bound = std::net::TcpListener::bind((self.host.as_str(), self.port)).and_then(|l| {
            l.set_nonblocking(true)?;
            Ok((l.local_addr()?.port(), l))
        });
        match bound {
            Ok((port, listener)) => Ok((Self { port, ..self }, listener)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                let next = self.port.wrapping_add(1);
                let host = &self.host;
                Err(format!(
                    "cannot listen on {self}: {e}. Pass another one, like --listen {host}:{next}"
                )
                .into())
            }
            Err(e) => Err(format!("cannot listen on {self}: {e}").into()),
        }
    }

    /// Where a client on this host connects: a wildcard is an address to bind, not one to call.
    pub fn reachable(&self) -> Self {
        let host = match self.host.as_str() {
            "0.0.0.0" | "::" => "localhost".to_string(),
            host => host.to_string(),
        };
        Self {
            host,
            port: self.port,
        }
    }
}

/// `90d`, `12h`, `30m`, `45s`, or a number of seconds: the way other tools write it, not ISO 8601.
pub fn duration(text: &str) -> std::result::Result<Duration, String> {
    let wrong =
        || "expected a duration, like 90d, 12h, 30m, 45s or a number of seconds".to_string();
    let text = text.trim();
    let digits = text.trim_end_matches(['d', 'h', 'm', 's']);
    let unit = match &text[digits.len()..] {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        "s" | "" => 1,
        _ => return Err(wrong()),
    };
    let count: u64 = digits.parse().map_err(|_| wrong())?;
    count
        .checked_mul(unit)
        .map(Duration::from_secs)
        .ok_or_else(wrong)
}

/// A [`duration`] that is not zero.
pub fn some_duration(text: &str) -> std::result::Result<Duration, String> {
    match duration(text)? {
        Duration::ZERO => Err("it must be longer than zero".into()),
        duration => Ok(duration),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(token: Option<&str>, id: Option<&str>, secret: Option<&str>) -> Connection {
        Connection {
            url: None,
            token: token.map(str::to_string),
            client_id: id.map(str::to_string),
            client_secret: secret.map(str::to_string),
        }
    }

    fn client(id: &str, secret: &str) -> Login {
        Login::Client {
            id: id.into(),
            secret: secret.into(),
        }
    }

    #[test]
    fn a_flag_beats_the_environment_whichever_kind_it_is() {
        let everything = |name: &str| Some(name.to_string());
        let login = |c: Connection| c.login(everything).unwrap();
        assert_eq!(
            login(connection(None, None, None)),
            Login::Token("OPENADR_TOKEN".into())
        );
        assert_eq!(
            login(connection(Some("t"), None, None)),
            Login::Token("t".into())
        );
        assert_eq!(
            login(connection(None, Some("id"), Some("secret"))),
            client("id", "secret")
        );
        // The secret stays out of the process table.
        assert_eq!(
            login(connection(None, Some("id"), None)),
            client("id", "OPENADR_CLIENT_SECRET")
        );
    }

    #[test]
    fn half_a_credential_names_the_missing_half() {
        let nothing = |_: &str| None;
        assert_eq!(
            connection(None, None, None).login(nothing).unwrap(),
            Login::Anonymous
        );
        for (c, missing) in [
            (connection(None, Some("id"), None), "--client-secret"),
            (connection(None, None, Some("s")), "--client-id"),
        ] {
            let error = c.login(nothing).unwrap_err().to_string();
            assert!(error.contains(missing), "{error}");
        }
    }

    #[test]
    fn an_address_is_a_host_and_a_port() {
        let listen = |text: &str| text.parse::<Listen>();
        for text in ["127.0.0.1:3000", "localhost:80", "[::1]:3000", "[::]:0"] {
            assert_eq!(listen(text).unwrap().to_string(), text);
        }
        for text in ["3000", ":3000", "127.0.0.1", "::1:3000", "host:http", ""] {
            assert!(listen(text).is_err(), "{text:?}");
        }
        for text in ["127.0.0.1:3000", "localhost:3000", "[::1]:3000"] {
            assert!(listen(text).unwrap().is_loopback(), "{text}");
        }
        for text in [
            "0.0.0.0:3000",
            "10.0.0.5:3000",
            "[::]:3000",
            "example.com:80",
        ] {
            assert!(!listen(text).unwrap().is_loopback(), "{text}");
        }
        for (text, reachable) in [
            ("0.0.0.0:3000", "localhost:3000"),
            ("[::]:3000", "localhost:3000"),
            ("10.0.0.5:3000", "10.0.0.5:3000"),
        ] {
            assert_eq!(listen(text).unwrap().reachable().to_string(), reachable);
        }
    }

    #[test]
    fn a_duration_reads_the_way_an_operator_writes_one() {
        for (text, seconds) in [
            ("90d", 90 * 86_400),
            ("12h", 12 * 3_600),
            ("30m", 1_800),
            ("45s", 45),
            (" 3600 ", 3_600),
        ] {
            assert_eq!(duration(text).unwrap(), Duration::from_secs(seconds));
        }
        for text in ["P90D", "", "-1d", "d", "1dh", "99999999999999999999d"] {
            assert!(duration(text).is_err(), "{text:?}");
        }
        assert!(some_duration("0d").is_err());
    }
}
