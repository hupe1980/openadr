//! Encrypting the credentials the VTN holds on somebody else's behalf.
//!
//! A subscription carries a `bearerToken`: the credential the *subscriber* wants presented when the
//! VTN calls their endpoint. The VTN does not own it, cannot derive it, and must be able to send it
//! — so it is encryption, not hashing, and the plaintext has to come back.
//!
//! ## Why field encryption rather than "encrypt the disk"
//!
//! Full-disk encryption is the deployment's job and is not this. It answers one threat — somebody
//! carries the disk away — and none of the four that actually reach a borrowed credential: a
//! database backup, a read replica, a support dump, and a read primitive in some other part of the
//! system. A credential belonging to a third party should not be recoverable from any of them, which
//! is why webhook providers that hold subscriber secrets encrypt the field rather than the volume.
//!
//! ## Rotating the key
//!
//! A [`Sealer`] holds one active key, which seals, and any number of retired ones, which only open.
//! Every sealed value names its key, so a rotation is: put the new key first and keep the old one
//! behind it; let the store re-seal what the old one sealed; drop the old one. Without the names a
//! lost key and a wrong one look the same, and without the second key changing it is losing it.
//!
//! Each value is also bound to the subscription it belongs to. Somebody who can write the database
//! but not read the key could otherwise copy one subscriber's sealed token into a subscription of
//! their own and have the VTN decrypt it and post it to them.
//!
//! ## Where it applies, and where it deliberately does not
//!
//! Two places put this value on disk and both are sealed: the `subscription` row's document, and the
//! `outbox` row's `bearer_token` column, which the fan-out derives from it. The queued notification
//! never holds one (the fan-out strips it). [`MemoryStorage`] seals
//! nothing, because "at rest" is the whole claim and an in-memory map is not at rest — sealing it
//! would be ceremony that makes the guarantee *look* uniform while protecting nothing.
//!
//! The webhook **signing key** is not here. It is one value on
//! [`WebhookConfig`](crate::vtn::notify::WebhookConfig), supplied per process by `--webhook-key`,
//! and it never reaches storage at all — so there is nothing at rest to seal.
//!
//! [`MemoryStorage`]: super::MemoryStorage

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use super::StorageError;

/// The scheme marker. A stored value that does not start with this is plaintext.
///
/// It is a *version* and not merely a flag: a second scheme is a second prefix, and a reader that
/// meets one it does not know says so instead of returning a credential it decrypted wrongly.
const V1: &str = "enc:v1:";

/// Nonce length for AES-256-GCM, in bytes.
const NONCE: usize = 12;

/// Seals and unseals the credentials a VTN stores for somebody else.
///
/// [`Sealer::plain`] is the identity, for a deployment that has not configured a key and for the
/// in-memory backend. It is not a silent default: `openadr vtn` warns at start-up when a durable
/// backend is storing subscriber credentials unsealed.
#[derive(Clone, Default)]
pub enum Sealer {
    /// Store as given.
    #[default]
    Plain,
    /// Seal with AES-256-GCM.
    Aead(std::sync::Arc<Keys>),
}

impl core::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never render the key, not even its length.
        f.write_str(match self {
            Sealer::Plain => "Sealer::Plain",
            Sealer::Aead(_) => "Sealer::Aead(<keys>)",
        })
    }
}

/// The keys, and the randomness that gives each sealing its own nonce.
///
/// No `Debug`: the whole point of [`Sealer`]'s hand-written one is that no derive anywhere can
/// start rendering key material into a log line.
#[allow(missing_debug_implementations)]
pub struct Keys {
    /// By identifier, the active one first. Never empty.
    keys: Vec<(String, LessSafeKey)>,
    rng: SystemRandom,
}

/// What a sealed value says it was sealed with: a hash of the key, so an operator never has to
/// invent or keep track of a name.
fn key_id(key: &[u8]) -> String {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"openadr storage key id\0");
    hash.update(key);
    hash.finish().as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Sealer {
    /// A sealer that stores values as given.
    pub fn plain() -> Self {
        Self::Plain
    }

    /// A sealer over 32-byte keys: the first seals, every one opens. No keys is [`Sealer::plain`].
    ///
    /// The keys are the operator's to manage. There is no derivation from a passphrase here on
    /// purpose: a key-derivation function has parameters, and parameters that live in this crate
    /// are parameters an operator cannot change when the advice about them changes.
    pub fn with_keys(keys: &[impl AsRef<[u8]>]) -> Result<Self, StorageError> {
        if keys.is_empty() {
            return Ok(Self::Plain);
        }
        let keys = keys
            .iter()
            .map(|key| {
                let key = key.as_ref();
                let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| {
                    StorageError::Unavailable(format!(
                        "a storage encryption key must be exactly {} bytes; got {}",
                        AES_256_GCM.key_len(),
                        key.len()
                    ))
                })?;
                Ok((key_id(key), LessSafeKey::new(unbound)))
            })
            .collect::<Result<_, StorageError>>()?;
        Ok(Self::Aead(std::sync::Arc::new(Keys {
            keys,
            rng: SystemRandom::new(),
        })))
    }

    /// Whether this sealer actually encrypts.
    pub fn is_sealing(&self) -> bool {
        matches!(self, Sealer::Aead(_))
    }

    /// What every value the active key sealed starts with, or `None` if nothing is sealed.
    pub(crate) fn active_prefix(&self) -> Option<String> {
        match self {
            Sealer::Plain => None,
            Sealer::Aead(keys) => Some(format!("{V1}{}:", keys.keys[0].0)),
        }
    }

    /// Seal `subscription`'s credential for storage.
    pub fn seal(&self, plaintext: &str, subscription: &str) -> Result<String, StorageError> {
        let Sealer::Aead(keys) = self else {
            return Ok(plaintext.to_string());
        };
        let (id, key) = &keys.keys[0];
        let mut nonce = [0u8; NONCE];
        keys.rng
            .fill(&mut nonce)
            .map_err(|_| StorageError::Unavailable("no randomness for a nonce".into()))?;

        let mut buffer = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(subscription.as_bytes()),
            &mut buffer,
        )
        .map_err(|_| StorageError::Unavailable("could not seal a stored credential".into()))?;

        let mut out = Vec::with_capacity(NONCE + buffer.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buffer);
        Ok(format!("{V1}{id}:{}", base64(&out)))
    }

    /// Read `subscription`'s stored credential back.
    ///
    /// A value with no scheme prefix is returned as it stands. That is deliberate and it is the
    /// only leniency here: it is what lets a deployment turn encryption *on* against a database
    /// that already has rows, without every existing subscription becoming undeliverable. It is not
    /// a downgrade risk — anybody who can write the row can already replace the credential outright.
    ///
    /// A value that *does* carry the prefix must decrypt. A missing key is an error rather than a
    /// silent pass-through, because the alternative is presenting ciphertext to a subscriber as
    /// though it were their token.
    pub fn unseal(&self, stored: &str, subscription: &str) -> Result<String, StorageError> {
        let Some(rest) = stored.strip_prefix(V1) else {
            return Ok(stored.to_string());
        };
        let unreadable = |why: String| Err(StorageError::Unavailable(why));
        let Sealer::Aead(keys) = self else {
            return unreadable(
                "this row holds a sealed credential and no storage encryption key is configured"
                    .into(),
            );
        };
        let Some((id, encoded)) = rest.split_once(':') else {
            return unreadable("a sealed credential does not name its key".into());
        };
        let Some((_, key)) = keys.keys.iter().find(|(known, _)| known == id) else {
            return unreadable(format!(
                "a credential was sealed with storage key {id}, which is not among the configured \
                 ones; add that key back, after the active one"
            ));
        };
        let Some(raw) = unbase64(encoded) else {
            return unreadable("a sealed credential is not base64".into());
        };
        if raw.len() < NONCE + AES_256_GCM.tag_len() {
            return unreadable("a sealed credential is too short to be one".into());
        }
        let (nonce, body) = raw.split_at(NONCE);
        let nonce: [u8; NONCE] = nonce.try_into().expect("split at NONCE");
        let mut buffer = body.to_vec();
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(subscription.as_bytes()),
                &mut buffer,
            )
            .map_err(|_| {
                StorageError::Unavailable(
                    "a sealed credential did not decrypt: it was altered, or belongs to another \
                     subscription"
                        .into(),
                )
            })?;
        String::from_utf8(plaintext.to_vec())
            .map_err(|_| StorageError::Unavailable("a sealed credential is not UTF-8".into()))
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: [u8; 32] = [7; 32];
    const NEW: [u8; 32] = [9; 32];

    fn sealer(keys: &[[u8; 32]]) -> Sealer {
        Sealer::with_keys(keys).unwrap()
    }

    #[test]
    fn a_sealed_value_round_trips_and_does_not_show_its_plaintext() {
        let s = sealer(&[OLD]);
        let sealed = s.seal("super-secret-token", "sub-1").unwrap();
        assert!(sealed.starts_with(&s.active_prefix().unwrap()), "{sealed}");
        assert!(!sealed.contains("super-secret-token"));
        assert_eq!(s.unseal(&sealed, "sub-1").unwrap(), "super-secret-token");
    }

    #[test]
    fn sealing_the_same_value_twice_gives_different_ciphertext() {
        // A per-value nonce. Without it, equal tokens are visibly equal in the database, which
        // tells a reader which subscribers share a credential.
        let s = sealer(&[OLD]);
        assert_ne!(
            s.seal("same", "sub-1").unwrap(),
            s.seal("same", "sub-1").unwrap()
        );
    }

    #[test]
    fn a_retired_key_opens_and_the_active_one_seals() {
        let old = sealer(&[OLD]).seal("token", "sub-1").unwrap();
        let rotating = sealer(&[NEW, OLD]);
        assert_eq!(rotating.unseal(&old, "sub-1").unwrap(), "token");

        // What it writes no longer needs the old key.
        let resealed = rotating.seal("token", "sub-1").unwrap();
        assert_eq!(sealer(&[NEW]).unseal(&resealed, "sub-1").unwrap(), "token");

        // And without the old key, the old value is refused by name.
        let err = sealer(&[NEW]).unseal(&old, "sub-1").unwrap_err();
        assert!(err.to_string().contains(&key_id(&OLD)), "{err}");
    }

    #[test]
    fn a_sealed_value_opens_only_for_its_own_subscription() {
        let s = sealer(&[OLD]);
        let sealed = s.seal("token", "sub-1").unwrap();
        assert!(s.unseal(&sealed, "sub-2").is_err());
    }

    #[test]
    fn a_tampered_ciphertext_is_refused() {
        let s = sealer(&[OLD]);
        let sealed = s.seal("token", "sub-1").unwrap();
        let prefix = s.active_prefix().unwrap();
        let mut raw = unbase64(sealed.strip_prefix(&prefix).unwrap()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = format!("{prefix}{}", base64(&raw));
        assert!(s.unseal(&tampered, "sub-1").is_err());
    }

    #[test]
    fn plaintext_passes_through_whether_or_not_a_key_is_configured() {
        // Turning encryption on must not make every existing subscription undeliverable.
        let plain = Sealer::with_keys(&[] as &[[u8; 32]]).unwrap();
        assert!(!plain.is_sealing());
        assert_eq!(plain.seal("token", "sub-1").unwrap(), "token");
        assert_eq!(plain.unseal("token", "sub-1").unwrap(), "token");
        assert_eq!(sealer(&[OLD]).unseal("token", "sub-1").unwrap(), "token");
    }

    #[test]
    fn a_sealed_row_is_refused_rather_than_returned_when_the_key_is_gone() {
        // The opposite direction: an operator who removes the key must not be handed ciphertext
        // and told it is a token.
        let sealed = sealer(&[OLD]).seal("token", "sub-1").unwrap();
        let err = Sealer::plain().unseal(&sealed, "sub-1").unwrap_err();
        assert!(err.to_string().contains("no storage encryption key"));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_by_name() {
        let err = Sealer::with_keys(&[[0u8; 16]]).unwrap_err();
        assert!(err.to_string().contains("exactly 32 bytes"));
    }

    #[test]
    fn the_key_never_appears_in_debug_output() {
        assert_eq!(format!("{:?}", sealer(&[OLD])), "Sealer::Aead(<keys>)");
    }
}
