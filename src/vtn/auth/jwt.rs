//! JWT bearer authentication against an external authorization server.
//!
//! The common production shape, and the one Dutch grid-aware charging uses: an authorization server
//! — Keycloak, Auth0, Entra, an in-house one — issues signed JWTs, and the VTN validates them
//! against the server's JWKS. Nothing is shared between the two but a URL.
//!
//! Three things here are load-bearing, and each is a documented way of getting JWT validation
//! wrong.
//!
//! * **The algorithm comes from the key, never from the token.** A token that says `alg: HS256` and
//!   a JWKS full of RSA public keys is the classic confusion attack: the "signature" is then an
//!   HMAC over a key the attacker can read. The algorithm accepted for a `kid` is derived from the
//!   JWK, and a symmetric key in a JWKS is refused outright.
//! * **Rotation is a cache miss, not a timer.** An unknown `kid` refetches the JWKS, once however
//!   many requests are waiting, and rate-limited so that a stream of nonsense tokens cannot turn the
//!   VTN into a load generator pointed at the authorization server. A key already held keeps
//!   answering while the set is refreshed behind it, up to a maximum age, so a key that was
//!   *withdrawn* stops working.
//! * **`clientID` is a configurable claim.** Keycloak puts it in `azp`, others in `client_id`, some
//!   only in `sub`, and the specification says only that the VTN discovers it "by means not
//!   specified here" `[Def §VEN Created Object Privacy]`.
//!
//! And a fourth that is less famous: **a key published for encryption is not a key for
//! verification.** A JWKS may carry both, distinguished by `use` and `key_ops` (RFC 7517 §4.2,
//! §4.3). Verifying a signature against a key its owner published for something else is using a key
//! outside its stated purpose, which is the whole reason those members exist.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk};
use serde_json::Value;

use super::{AuthError, Authenticator, Principal, Scopes};
use crate::core::{Clock, SystemClock};
use crate::model::{ClientId, Timestamp};

/// How tokens from an external authorization server are validated.
#[derive(Debug, Clone)]
pub struct JwtConfig {
    /// Where the signing keys are published, e.g.
    /// `https://sso.example.com/realms/openadr/protocol/openid-connect/certs`.
    pub jwks_url: String,
    /// The token endpoint to advertise from `GET /auth/server`.
    pub token_url: String,
    /// Required `iss`. Leaving it unset accepts any issuer, which is almost never what you want.
    pub issuer: Option<String>,
    /// Accepted `aud` values. Empty disables the check.
    pub audiences: Vec<String>,
    /// Claims to read the client identity from, in order of preference.
    ///
    /// Keycloak uses `azp`; many servers use `client_id`; `sub` is the fallback every server sets.
    pub client_id_claims: Vec<String>,
    /// Claims to read scopes from, in order of preference.
    ///
    /// `scope` is a space-separated string (RFC 8693); `scp` is an array. Both occur.
    pub scope_claims: Vec<String>,
    /// Tolerance for clock skew between the VTN and the authorization server.
    pub leeway: Duration,
    /// How old a key set may grow before the next token has it fetched again, in the background.
    pub refresh_after: Duration,
    /// How old a key set may be and still answer.
    ///
    /// This bounds how long a *withdrawn* key keeps working, and how long the VTN outlives its
    /// authorization server. Past it a token waits for a fresh set.
    pub max_age: Duration,
    /// Shortest interval between two fetches provoked by an unknown `kid`.
    ///
    /// Without it, a stream of tokens naming random key ids is a request amplifier aimed at the
    /// authorization server.
    pub min_refresh_interval: Duration,
    /// How long to wait for the JWKS endpoint.
    pub timeout: Duration,
}

impl JwtConfig {
    /// A configuration with the usual claim names and sensible windows.
    pub fn new(jwks_url: impl Into<String>, token_url: impl Into<String>) -> Self {
        Self {
            jwks_url: jwks_url.into(),
            token_url: token_url.into(),
            issuer: None,
            audiences: Vec::new(),
            client_id_claims: vec!["azp".into(), "client_id".into(), "sub".into()],
            scope_claims: vec!["scope".into(), "scp".into()],
            leeway: Duration::from_secs(60),
            refresh_after: Duration::from_secs(15 * 60),
            max_age: Duration::from_secs(60 * 60),
            min_refresh_interval: Duration::from_secs(30),
            timeout: Duration::from_secs(10),
        }
    }

    /// Require this `iss`.
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Require one of these `aud` values.
    pub fn with_audiences<I: Into<String>>(
        mut self,
        audiences: impl IntoIterator<Item = I>,
    ) -> Self {
        self.audiences = audiences.into_iter().map(Into::into).collect();
        self
    }

    /// Read the client identity from these claims, in order.
    pub fn with_client_id_claims<I: Into<String>>(
        mut self,
        claims: impl IntoIterator<Item = I>,
    ) -> Self {
        self.client_id_claims = claims.into_iter().map(Into::into).collect();
        self
    }
}

/// A key from the authorization server, with the one algorithm it may be used for.
#[derive(Clone)]
struct VerifyingKey {
    key: DecodingKey,
    algorithm: Algorithm,
}

#[derive(Default)]
struct KeyCache {
    keys: HashMap<String, VerifyingKey>,
    /// When the key set last came back, by the injected clock.
    fetched_at: Option<Timestamp>,
    /// When a fetch was last *attempted*, successfully or not. Separate from `fetched_at`: anchored
    /// on success, the rate limit would not apply while the authorization server is down, which is
    /// when it matters (D-137). Pacing, so monotonic.
    attempted_at: Option<Instant>,
}

/// Validates JWTs issued by an external authorization server.
pub struct JwtAuthenticator {
    config: JwtConfig,
    clock: Arc<dyn Clock>,
    http: reqwest::Client,
    cache: Arc<RwLock<KeyCache>>,
    /// Held by the one fetch in flight; whoever needs its result waits here.
    fetching: Arc<tokio::sync::Mutex<()>>,
}

/// What the cached set says about a `kid`.
enum Held {
    /// Held, and recent.
    Fresh(VerifyingKey),
    /// Held, due for a refresh, and still within its maximum age.
    Stale(VerifyingKey),
    /// Not held, by a set recent enough to be believed.
    Unknown,
    /// No set recent enough to say.
    Nothing,
}

impl std::fmt::Debug for JwtAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtAuthenticator")
            .field("jwks_url", &self.config.jwks_url)
            .field("issuer", &self.config.issuer)
            .finish_non_exhaustive()
    }
}

impl JwtAuthenticator {
    /// Build an authenticator. Keys are fetched lazily, on the first token.
    pub fn new(config: JwtConfig) -> Result<Self, AuthError> {
        // `reqwest` is built without a crypto provider of its own, so the process default has to
        // exist before a client does. See `crate::crypto`.
        crate::crypto::install_crypto_provider()
            .map_err(|e| AuthError::Unavailable(e.to_string()))?;
        let http = reqwest::Client::builder()
            .tls_backend_rustls()
            .timeout(config.timeout)
            .build()
            .map_err(|e| AuthError::Unavailable(e.to_string()))?;
        Ok(Self {
            config,
            http,
            clock: Arc::new(SystemClock),
            cache: Arc::default(),
            fetching: Arc::default(),
        })
    }

    /// Judge tokens and key ages by this clock.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The verifying key for a `kid`, refetching the key set if it is unknown or stale.
    async fn key_for(&self, kid: &str) -> Result<VerifyingKey, AuthError> {
        match self.held(kid) {
            Held::Fresh(key) => return Ok(key),
            Held::Stale(key) => {
                // Behind the answer, and skipped if a fetch is already running.
                if let Ok(turn) = self.fetching.clone().try_lock_owned()
                    && self.may_fetch()
                {
                    drop(self.fetch(turn));
                }
                return Ok(key);
            }
            Held::Unknown | Held::Nothing => {}
        }
        // Everyone else who needs the same set waits here, and finds it cached.
        let turn = self.fetching.clone().lock_owned().await;
        let failure = match self.held(kid) {
            Held::Fresh(key) | Held::Stale(key) => return Ok(key),
            _ if self.may_fetch() => self.fetch(turn).await.unwrap_or_else(|e| {
                Err(AuthError::Unavailable(format!(
                    "the JWKS fetch failed: {e}"
                )))
            }),
            _ => Ok(()),
        };
        match (self.held(kid), failure) {
            (Held::Fresh(key) | Held::Stale(key), _) => Ok(key),
            // Nothing current to judge by. Saying "invalid" would send an operator hunting for a
            // credential problem while the authorization server is down (D-137).
            (_, Err(e)) => Err(e),
            // A current set that does not name this `kid`: a bad token, not a rotation.
            (Held::Unknown, Ok(())) => Err(AuthError::Invalid),
            (Held::Nothing, Ok(())) => Err(AuthError::Unavailable(format!(
                "the key set from {} could not be refreshed",
                self.config.jwks_url
            ))),
        }
    }

    fn held(&self, kid: &str) -> Held {
        let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
        let Some(fetched_at) = cache.fetched_at else {
            return Held::Nothing;
        };
        // A clock set back says nothing about age, so the set is refreshed but still believed.
        let elapsed = self.clock.now().as_nanosecond() - fetched_at.as_nanosecond();
        let older_than = |limit: Duration| elapsed >= limit.as_nanos() as i128;
        if older_than(self.config.max_age) {
            return Held::Nothing;
        }
        let fresh = elapsed >= 0 && !older_than(self.config.refresh_after);
        match cache.keys.get(kid) {
            Some(key) if fresh => Held::Fresh(key.clone()),
            Some(key) => Held::Stale(key.clone()),
            None if fresh => Held::Unknown,
            None => Held::Nothing,
        }
    }

    /// Whether the last attempt is long enough ago for another.
    fn may_fetch(&self) -> bool {
        let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
        cache
            .attempted_at
            .is_none_or(|at| at.elapsed() >= self.config.min_refresh_interval)
    }

    /// Fetch the key set in a task of its own, holding the turn until it is cached.
    ///
    /// A task, because the request that asked may be abandoned by its client, and the requests
    /// waiting on the same set must not lose it.
    fn fetch(
        &self,
        turn: tokio::sync::OwnedMutexGuard<()>,
    ) -> tokio::task::JoinHandle<Result<(), AuthError>> {
        // Recorded before the request goes out, so a failure counts as a success does.
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .attempted_at = Some(Instant::now());
        let (http, url) = (self.http.clone(), self.config.jwks_url.clone());
        let (cache, clock) = (self.cache.clone(), self.clock.clone());
        tokio::spawn(async move {
            let _turn = turn;
            let keys = fetch_keys(&http, &url)
                .await
                .inspect_err(|e| tracing::warn!(error = %e, "could not refresh the key set"))?;
            let mut cache = cache.write().unwrap_or_else(|e| e.into_inner());
            cache.keys = keys;
            cache.fetched_at = Some(clock.now());
            Ok(())
        })
    }

    /// Turn a validated claim set into a principal.
    fn principal(&self, claims: &Value) -> Result<Principal, AuthError> {
        let client_id = self
            .config
            .client_id_claims
            .iter()
            .find_map(|name| claims.get(name).and_then(Value::as_str))
            // PostgreSQL text cannot hold U+0000, and nobody is named with one.
            .filter(|raw| !raw.contains('\0'))
            .and_then(|raw| ClientId::new(raw).ok());

        let scopes = self
            .config
            .scope_claims
            .iter()
            .find_map(|name| claims.get(name))
            .map(scopes_of)
            .unwrap_or_default();

        // `exp` was checked by validation; here it only says when a connection must end.
        let expires_at = claims
            .get("exp")
            .and_then(Value::as_f64)
            .and_then(|exp| Timestamp::from_second(exp as i64).ok());

        Ok(Principal {
            client_id,
            scopes,
            expires_at,
        })
    }
}

/// Read the usable keys of a published set.
async fn fetch_keys(
    http: &reqwest::Client,
    url: &str,
) -> Result<HashMap<String, VerifyingKey>, AuthError> {
    let response = http
        .get(url)
        .send()
        .await
        .map_err(|e| AuthError::Unavailable(e.to_string()))?;
    if !response.status().is_success() {
        return Err(AuthError::Unavailable(format!(
            "{} returned {}",
            url,
            response.status()
        )));
    }
    let set: jwk::JwkSet = response
        .json()
        .await
        .map_err(|e| AuthError::Unavailable(format!("unreadable JWKS: {e}")))?;

    let mut keys = HashMap::new();
    for key in &set.keys {
        let Some(kid) = key.common.key_id.clone() else {
            // A key with no `kid` cannot be selected by one, and selecting by trial would mean
            // trying every key against every token.
            continue;
        };
        if !usable_for_verification(key) {
            tracing::debug!(%kid, "ignoring a JWKS key its publisher did not offer for signatures");
            continue;
        }
        let Some(algorithm) = algorithm_of(key) else {
            tracing::warn!(%kid, "ignoring a JWKS key whose algorithm is unusable here");
            continue;
        };
        match DecodingKey::from_jwk(key) {
            Ok(decoding) => {
                keys.insert(
                    kid,
                    VerifyingKey {
                        key: decoding,
                        algorithm,
                    },
                );
            }
            Err(e) => tracing::warn!(%kid, error = %e, "ignoring an unreadable JWKS key"),
        }
    }
    if keys.is_empty() {
        return Err(AuthError::Unavailable(format!(
            "{} published no usable keys",
            url
        )));
    }

    Ok(keys)
}

/// Whether the key's publisher offered it for verifying signatures.
///
/// `use` and `key_ops` are how a key set says what each key is *for* (RFC 7517 §4.2, §4.3). Both are
/// optional, and a key that states neither is accepted — most authorization servers publish a
/// signing-only set and say nothing. A key that states `use: "enc"`, or lists `key_ops` without
/// `verify`, has been offered for something else, and using it anyway is using a key outside the
/// purpose its owner declared.
fn usable_for_verification(key: &jwk::Jwk) -> bool {
    use jwk::PublicKeyUse;

    if let Some(declared) = &key.common.public_key_use
        && !matches!(declared, PublicKeyUse::Signature)
    {
        return false;
    }
    match &key.common.key_operations {
        Some(ops) if !ops.is_empty() => ops
            .iter()
            .any(|op| matches!(op, jwk::KeyOperations::Verify | jwk::KeyOperations::Sign)),
        _ => true,
    }
}

/// The one algorithm a JWK may be used with.
///
/// Taken from the key, because taking it from the token is how algorithm-confusion attacks work.
fn algorithm_of(key: &jwk::Jwk) -> Option<Algorithm> {
    use jwk::{AlgorithmParameters, EllipticCurve, KeyAlgorithm};

    if let Some(declared) = key.common.key_algorithm {
        return match declared {
            KeyAlgorithm::RS256 => Some(Algorithm::RS256),
            KeyAlgorithm::RS384 => Some(Algorithm::RS384),
            KeyAlgorithm::RS512 => Some(Algorithm::RS512),
            KeyAlgorithm::PS256 => Some(Algorithm::PS256),
            KeyAlgorithm::PS384 => Some(Algorithm::PS384),
            KeyAlgorithm::PS512 => Some(Algorithm::PS512),
            KeyAlgorithm::ES256 => Some(Algorithm::ES256),
            KeyAlgorithm::ES384 => Some(Algorithm::ES384),
            KeyAlgorithm::EdDSA => Some(Algorithm::EdDSA),
            // An HMAC key published in a JWKS is a secret published in public. Refuse it rather
            // than validate tokens against a key anyone can read.
            _ => None,
        };
    }

    // No `alg`: infer the family from the key material, which is unambiguous for the ones we accept.
    match &key.algorithm {
        AlgorithmParameters::RSA(_) => Some(Algorithm::RS256),
        AlgorithmParameters::EllipticCurve(ec) => match ec.curve {
            EllipticCurve::P256 => Some(Algorithm::ES256),
            EllipticCurve::P384 => Some(Algorithm::ES384),
            _ => None,
        },
        AlgorithmParameters::OctetKeyPair(_) => Some(Algorithm::EdDSA),
        // `OctetKey` is a symmetric secret, and a symmetric secret in a *published* key set is not
        // a secret. Refused rather than used; so is any key type added after this was written.
        _ => None,
    }
}

/// Read scopes from either shape an authorization server uses.
fn scopes_of(value: &Value) -> Scopes {
    match value {
        Value::String(s) => Scopes::parse(s),
        Value::Array(items) => Scopes::new(
            items
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|s| s.parse().ok()),
        ),
        _ => Scopes::none(),
    }
}

#[async_trait]
impl Authenticator for JwtAuthenticator {
    async fn authenticate(&self, bearer: Option<&str>) -> Result<Principal, AuthError> {
        let token = bearer.ok_or(AuthError::Missing)?;
        let header = jsonwebtoken::decode_header(token).map_err(|_| AuthError::Invalid)?;
        // Without a `kid` there is no way to say which key signed this, and trying them all turns
        // one bad token into N signature verifications.
        let kid = header.kid.ok_or(AuthError::Invalid)?;
        let key = self.key_for(&kid).await?;

        let mut validation = Validation::new(key.algorithm);
        // `exp` and `nbf` are checked below, against this VTN's clock.
        validation.validate_exp = false;
        // `set_issuer` and `set_audience` check a claim the token *carries*: `jsonwebtoken`'s
        // validator matches `(present, configured)` and lets `(absent, configured)` fall through to
        // `Ok`. So a token with no `aud` at all passes an audience check, and one with no `iss`
        // passes an issuer check — which is precisely the replay these two options are set to stop,
        // and precisely the token shape a real Keycloak issues for `client_credentials` unless
        // somebody adds an audience mapper. Requiring the claim turns "absent" into a refusal
        // `[D-114]`. Same defect as `validate_nbf` in D-073, one claim over.
        if let Some(issuer) = &self.config.issuer {
            validation.set_issuer(&[issuer]);
            validation.required_spec_claims.insert("iss".to_string());
        }
        if self.config.audiences.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&self.config.audiences);
            validation.required_spec_claims.insert("aud".to_string());
        }

        let claims = jsonwebtoken::decode::<Value>(token, &key.key, &validation)
            .map_err(|_| AuthError::Invalid)?
            .claims;
        let claim = |name| match claims.get(name) {
            None => Ok(None),
            Some(value) => value.as_f64().map(Some).ok_or(AuthError::Invalid),
        };
        super::check_validity(
            claim("exp")?,
            claim("nbf")?,
            self.clock.now(),
            self.config.leeway,
        )?;
        self.principal(&claims)
    }

    fn token_url(&self) -> String {
        self.config.token_url.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jwk_from(value: serde_json::Value) -> jwk::Jwk {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_symmetric_key_in_a_jwks_is_refused() {
        // An `oct` key in a published key set is a shared secret that is not secret. Accepting it
        // would let anyone who can read the JWKS mint tokens.
        let key = jwk_from(json!({
            "kty": "oct",
            "kid": "shared",
            "alg": "HS256",
            "k": "c2VjcmV0"
        }));
        assert_eq!(algorithm_of(&key), None);
    }

    #[test]
    fn the_algorithm_comes_from_the_key() {
        let rsa = jwk_from(json!({
            "kty": "RSA", "kid": "a", "alg": "RS256",
            "n": "xGOr-H7A-PWG8kUJmXH-1ZDdYLXY0KsCcHfe1UwqhBrbjXPaMYcnbYbXOVEfHZ1Zsxq",
            "e": "AQAB"
        }));
        assert_eq!(algorithm_of(&rsa), Some(Algorithm::RS256));

        // No `alg`: inferred from the key material rather than from whatever the token claims.
        let bare = jwk_from(json!({
            "kty": "EC", "kid": "b", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        }));
        assert_eq!(algorithm_of(&bare), Some(Algorithm::ES256));
    }

    #[test]
    fn scopes_are_read_from_either_shape() {
        let from_string = scopes_of(&json!("read_all write_events openid"));
        assert!(from_string.contains(super::super::Scope::ReadAll));
        assert!(from_string.contains(super::super::Scope::WriteEvents));
        assert_eq!(
            from_string.as_slice().len(),
            2,
            "unknown scopes are ignored"
        );

        let from_array = scopes_of(&json!(["read_targets", "read_ven_objects"]));
        assert_eq!(from_array.as_slice().len(), 2);

        assert!(scopes_of(&json!(42)).is_empty());
    }

    #[test]
    fn the_client_id_claim_is_configurable() {
        let auth = JwtAuthenticator::new(
            JwtConfig::new("https://sso.example/jwks", "https://sso.example/token")
                .with_client_id_claims(["azp", "sub"]),
        )
        .unwrap();

        // Keycloak's shape: `azp` wins over `sub`.
        let keycloak = auth
            .principal(&json!({"sub": "uuid-1", "azp": "ven-7", "scope": "read_targets"}))
            .unwrap();
        assert_eq!(keycloak.client_id.unwrap().as_str(), "ven-7");

        // A server that only sets `sub` still works.
        let plain = auth.principal(&json!({"sub": "ven-9"})).unwrap();
        assert_eq!(plain.client_id.unwrap().as_str(), "ven-9");
        assert!(plain.scopes.is_empty());

        // No database column holds this one, so it names nobody.
        let nul = auth.principal(&json!({"sub": "ven\0"})).unwrap();
        assert_eq!(nul.client_id, None);
    }

    #[tokio::test]
    async fn a_token_without_a_kid_is_refused_without_a_network_call() {
        // The JWKS URL points nowhere; reaching it would be the test failing, not passing.
        let auth = JwtAuthenticator::new(JwtConfig::new(
            "http://127.0.0.1:1/jwks",
            "http://127.0.0.1:1/token",
        ))
        .unwrap();
        // `{"alg":"none"}` with no `kid`, an empty payload and an empty signature.
        let token = "eyJhbGciOiJub25lIn0.e30.";
        assert_eq!(
            auth.authenticate(Some(token)).await.unwrap_err(),
            AuthError::Invalid
        );
        assert_eq!(
            auth.authenticate(None).await.unwrap_err(),
            AuthError::Missing
        );
    }
}
