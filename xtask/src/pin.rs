//! `spec.lock` — exactly which specification inputs this repository builds against.
//!
//! OpenADR 3 release 1.1.0 arrives in three pieces, and each is held still a different way:
//!
//! * the **OpenAPI document** is vendored under `spec/` (Apache-2.0) and pinned by its SHA-256, so
//!   a CI runner — which cannot fetch the release package; it sits behind a registration form —
//!   reads exactly the document the crate was written from;
//! * the **enumeration schemas** live in the Alliance's public repository, which `spec-sync` fetches
//!   at the pinned commit;
//! * the **Definition** is not redistributable. Its SHA-256 is pinned so that a local copy, when
//!   there is one, is the release the checked-in section index was taken from.
//!
//! Parsed by hand rather than with a TOML dependency, because the parser is the security boundary:
//! the URL and commit end up as arguments to `git`, and a commit that begins with a dash is an
//! option rather than a revision. So a [`SpecPin`] cannot be constructed from anything but an
//! `https://` URL and exactly forty lowercase hex digits, and a digest is exactly sixty-four.

use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use sha2::Digest as _;

/// The file, relative to the repository root.
pub const PIN_PATH: &str = "spec.lock";

/// A validated pin of a git repository at one commit — the enumeration schemas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecPin {
    pub url: String,
    pub commit: String,
}

/// Everything `spec.lock` records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecLock {
    /// The enumeration schemas repository.
    pub schemas: SpecPin,
    /// SHA-256 of the vendored `spec/openadr3-v<version>.yaml`.
    pub openapi_sha256: String,
    /// SHA-256 of the release package's `Definition-v<version>.adoc`, which is not vendored.
    pub definition_sha256: String,
}

impl SpecLock {
    /// Parse `spec.lock`. Comments (`#`) and blank lines are ignored; anything else must be one of
    /// the four `key = "value"` lines, each exactly once.
    pub fn parse(text: &str) -> Result<Self> {
        let (mut url, mut commit, mut openapi, mut definition) = (None, None, None, None);
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                bail!("{PIN_PATH}:{}: expected `key = \"value\"`", n + 1);
            };
            let value = value.trim();
            let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
                bail!(
                    "{PIN_PATH}:{}: the value must be a double-quoted string",
                    n + 1
                );
            };
            let slot = match key.trim() {
                "schemas-url" => &mut url,
                "schemas-commit" => &mut commit,
                "openapi-sha256" => &mut openapi,
                "definition-sha256" => &mut definition,
                other => bail!("{PIN_PATH}:{}: unknown key `{other}`", n + 1),
            };
            if slot.replace(value.to_string()).is_some() {
                bail!("{PIN_PATH}:{}: `{}` appears twice", n + 1, key.trim());
            }
        }
        let missing = |key: &str| anyhow::anyhow!("{PIN_PATH}: no `{key}`");
        let schemas = SpecPin::new(
            url.ok_or_else(|| missing("schemas-url"))?,
            commit.ok_or_else(|| missing("schemas-commit"))?,
        )?;
        let openapi_sha256 = digest(openapi.ok_or_else(|| missing("openapi-sha256"))?)?;
        let definition_sha256 = digest(definition.ok_or_else(|| missing("definition-sha256"))?)?;
        Ok(Self {
            schemas,
            openapi_sha256,
            definition_sha256,
        })
    }

    /// Render the file, keeping the header comment of the one it replaces.
    pub fn render(&self, previous: &str) -> String {
        let mut out: String = previous
            .lines()
            .take_while(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        out.push_str(&format!(
            "schemas-url = \"{}\"\nschemas-commit = \"{}\"\nopenapi-sha256 = \"{}\"\n\
             definition-sha256 = \"{}\"\n",
            self.schemas.url, self.schemas.commit, self.openapi_sha256, self.definition_sha256
        ));
        out
    }
}

/// A SHA-256 as written in the lock: sixty-four lowercase hex digits.
fn digest(value: String) -> Result<String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("{PIN_PATH}: a sha256 must be 64 lowercase hex digits, not `{value}`");
    }
    Ok(value)
}

impl SpecPin {
    /// Validate a URL and commit.
    pub fn new(url: String, commit: String) -> Result<Self> {
        let host = url.strip_prefix("https://").unwrap_or("");
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~/:@".contains(c))
        {
            bail!(
                "{PIN_PATH}: `schemas-url` must be an https:// URL of plain characters, not `{url}`"
            );
        }
        if commit.len() != 40
            || !commit
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            bail!("{PIN_PATH}: `schemas-commit` must be 40 lowercase hex digits, not `{commit}`");
        }
        Ok(Self { url, commit })
    }

    /// The first twelve digits, for messages.
    pub fn short(&self) -> &str {
        &self.commit[..12]
    }
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Read `path` and return its bytes only if they hash to `expected`, the digest `spec.lock` records
/// under `key`.
///
/// The bytes that were hashed are the bytes returned, so nothing can change between the check and
/// the read. A mismatch names both digests and both ways out — the file was changed by accident
/// (restore it), or a new release was put there on purpose (record its digest, after reading what
/// changed) — because those are the only two ways a pinned input stops matching its pin.
pub fn read_verified(path: &Path, expected: &str, key: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        bail!(
            "{} has sha256 {actual}, but {PIN_PATH} pins `{key} = \"{expected}\"`.\n\
             If the file was changed by accident, restore it (`git checkout -- <file>`, or a fresh \
             copy from the OpenADR Alliance's release package). If it is a new release put there on \
             purpose, read what changed and then record the new digest as `{key}` in {PIN_PATH}.",
            path.display()
        );
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://github.com/oadr3-org/openadr3-schemas";
    const SHA: &str = "9912c340f816f4e3fe13315ed7cc1082d8fa1a8b";
    const D1: &str = "60b692bff5da9f910f5739aa89e352eed34c096d97018396eb3dfb17c060471b";
    const D2: &str = "b7303afb76ea526e934584c1790dd14b62c71e5f2b7de7dea0ebe5f193a55b3a";

    fn lock_text() -> String {
        format!(
            "# header\nschemas-url = \"{URL}\"\nschemas-commit = \"{SHA}\"\n\
             openapi-sha256 = \"{D1}\"\ndefinition-sha256 = \"{D2}\"\n"
        )
    }

    #[test]
    fn a_well_formed_lock_parses_and_renders_back() {
        let text = lock_text();
        let lock = SpecLock::parse(&text).unwrap();
        assert_eq!(lock.schemas.commit, SHA);
        assert_eq!(lock.openapi_sha256, D1);
        assert_eq!(lock.definition_sha256, D2);
        assert_eq!(lock.render(&text), text);
    }

    // spec-pin/SR-003: a value git would read as an option never reaches git.
    #[test]
    fn values_git_would_read_as_options_are_refused() {
        for commit in [
            "--upload-pack=touch /tmp/x",
            "-c",
            &SHA.to_uppercase(),
            &SHA[..39],
        ] {
            assert!(SpecPin::new(URL.into(), commit.into()).is_err(), "{commit}");
        }
        for url in [
            "http://github.com/x",
            "-oProxyCommand=touch /tmp/x",
            "ext::sh -c touch% /tmp/x",
            "file:///etc",
            "https://",
            "https://host/a b",
        ] {
            assert!(SpecPin::new(url.into(), SHA.into()).is_err(), "{url}");
        }
    }

    #[test]
    fn a_duplicate_missing_malformed_or_unknown_key_is_refused() {
        let dup = format!("schemas-url = \"{URL}\"\n{}", lock_text());
        assert!(
            SpecLock::parse(&dup)
                .unwrap_err()
                .to_string()
                .contains(":3:")
        );
        assert!(SpecLock::parse(&format!("schemas-url = \"{URL}\"\n")).is_err());
        assert!(
            SpecLock::parse("branch = \"main\"\n")
                .unwrap_err()
                .to_string()
                .contains(":1:")
        );
        assert!(SpecLock::parse(&format!("schemas-commit = {SHA}\n")).is_err());
        let short = lock_text().replace(D1, &D1[..63]);
        assert!(
            SpecLock::parse(&short)
                .unwrap_err()
                .to_string()
                .contains("64")
        );
    }

    // A pinned input that differs from its pin by one byte is refused, with both ways out.
    #[test]
    fn a_modified_file_fails_its_digest() {
        let dir = std::env::temp_dir().join(format!("xtask-pin-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openadr3.yaml");
        fs::write(&path, "openapi: 3.0.0\n").unwrap();
        let pinned = sha256_hex(b"openapi: 3.0.0\n");
        assert_eq!(
            read_verified(&path, &pinned, "openapi-sha256").unwrap(),
            b"openapi: 3.0.0\n"
        );

        fs::write(&path, "openapi: 3.0.1\n").unwrap();
        let err = read_verified(&path, &pinned, "openapi-sha256")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&pinned)
                && err.contains(&sha256_hex(b"openapi: 3.0.1\n"))
                && err.contains("restore it")
                && err.contains("openapi-sha256"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
