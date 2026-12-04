//! TUF keys as data.
//!
//! A key's type is read from its `keytype` and `scheme` fields; a key this
//! build cannot verify with is set aside, never an error. A role is satisfied
//! once `threshold` distinct keys it authorizes have signed, so a root or
//! delegation that adds a new keytype next to the ones the fleet knows keeps
//! verifying on devices that predate it. Signers may only start relying on a
//! new keytype once a verifier that knows it has reached the fleet.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// A public key this build can verify signatures with.
enum VerifyingKey {
    Ed25519(ed25519_compact::PublicKey),
}

impl VerifyingKey {
    /// The key `entry` describes when this build supports its type and
    /// `key_id` is its correct TUF key ID.
    fn from_entry(key_id: &str, entry: &Value) -> Option<Self> {
        let key = known_key(key_id, entry)?;
        match key {
            tough::schema::key::Key::Ed25519 { keyval, .. } => {
                ed25519_compact::PublicKey::from_slice(keyval.public.as_ref())
                    .ok()
                    .map(Self::Ed25519)
            }
            _ => None,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519(pk) => ed25519_compact::Signature::from_slice(signature)
                .is_ok_and(|sig| pk.verify(message, &sig).is_ok()),
        }
    }

    /// The public key bytes, so one key listed under two key IDs counts once.
    fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(pk) => pk.to_vec(),
        }
    }
}

/// Why `entry` under `key_id` is not usable.
fn ignore_reason(key_id: &str, entry: &Value) -> &'static str {
    match serde_json::from_value::<tough::schema::key::Key>(entry.clone()) {
        Ok(_) if known_key(key_id, entry).is_none() => KEY_ID_MISMATCH,
        _ => UNSUPPORTED_TYPE,
    }
}

/// `entry` as a key tough can represent, when `key_id` is its key ID.
fn known_key(key_id: &str, entry: &Value) -> Option<tough::schema::key::Key> {
    let key: tough::schema::key::Key = serde_json::from_value(entry.clone()).ok()?;
    let computed = key.key_id().ok()?;
    (hex_encode(computed.as_ref()) == key_id.to_ascii_lowercase()).then_some(key)
}

/// A key the metadata lists that this build cannot verify with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredKey {
    pub key_id: String,
    pub keytype: String,
    /// Why it cannot be used.
    pub reason: &'static str,
}

const UNSUPPORTED_TYPE: &str = "keytype not supported by this version";
const KEY_ID_MISMATCH: &str = "key ID does not match the key";

/// The keys one metadata file declares (`root.json`'s `keys`, or a targets
/// file's `delegations.keys`), split into the ones this build can verify with
/// and the ones it sets aside.
#[derive(Default)]
pub struct KeyRing {
    usable: Vec<(String, VerifyingKey)>,
    ignored: Vec<IgnoredKey>,
}

impl KeyRing {
    fn from_map(keys: &Map<String, Value>) -> Self {
        let mut ring = Self::default();
        for (key_id, entry) in keys {
            let key_id_lower = key_id.to_ascii_lowercase();
            match VerifyingKey::from_entry(key_id, entry) {
                Some(key) => ring.usable.push((key_id_lower, key)),
                None => ring.ignored.push(IgnoredKey {
                    key_id: key_id_lower,
                    keytype: entry
                        .get("keytype")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    reason: ignore_reason(key_id, entry),
                }),
            }
        }
        ring
    }

    /// Number of keys this build can verify with.
    pub fn usable_count(&self) -> usize {
        self.usable.len()
    }

    /// Keys set aside because this build cannot verify with them.
    pub fn ignored(&self) -> &[IgnoredKey] {
        &self.ignored
    }

    /// Check that at least `threshold` distinct keys among `authorized` (hex
    /// key IDs) signed `message`. Signatures by keys this build cannot use, by
    /// keys the role does not authorize, or that do not verify, count for
    /// nothing; they are never an error on their own.
    pub fn verify_threshold(
        &self,
        message: &[u8],
        signatures: &[tough::schema::Signature],
        authorized: &[String],
        threshold: u64,
    ) -> Result<(), String> {
        // Count each public key once. A key ID hashes the whole key object, so
        // one public key listed twice with different extra fields has two
        // valid IDs; counting IDs would let one signature, repeated under
        // both, meet a threshold above 1.
        let mut valid_keys: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        for sig in signatures {
            let sig_key_id = hex_encode(sig.keyid.as_ref());
            if !authorized.contains(&sig_key_id) {
                continue;
            }
            if let Some((_, key)) = self.usable.iter().find(|(id, _)| *id == sig_key_id) {
                if key.verify(message, sig.sig.as_ref()) {
                    valid_keys.insert(key.public_bytes());
                }
            }
        }

        let valid = valid_keys.len() as u64;
        if valid >= threshold {
            return Ok(());
        }
        let unusable = self
            .ignored
            .iter()
            .filter(|k| authorized.contains(&k.key_id))
            .count();
        let mut message = format!("Insufficient valid signatures: got {valid}, need {threshold}");
        if unusable > 0 {
            message.push_str(&format!(
                " ({unusable} authorized key(s) of a type this device cannot verify)"
            ));
        }
        Err(message)
    }
}

/// Parse a signed TUF envelope whose `signed.keys` or
/// `signed.delegations.keys` may list keytypes this build does not know.
///
/// Returns the parsed metadata, with every key tough cannot represent left out
/// of its key map, and the [`KeyRing`] built from the full key map. Signatures
/// must still be checked against the raw text: leaving keys out of the parsed
/// copy changes nothing that was signed.
pub fn parse_signed<T: DeserializeOwned>(
    raw: &str,
) -> Result<(tough::schema::Signed<T>, KeyRing), serde_json::Error> {
    let mut envelope: Value = serde_json::from_str(raw)?;
    let mut ring = KeyRing::default();
    if let Some(keys) = key_map_mut(&mut envelope) {
        ring = KeyRing::from_map(keys);
        keys.retain(|key_id, entry| known_key(key_id, entry).is_some());
    }
    Ok((serde_json::from_value(envelope)?, ring))
}

/// `raw` with every key tough cannot represent left out of its key map, or
/// `None` when it has none. The result is what an avocadoctl that predates
/// keytype agility can parse. Its signatures no longer match, which is fine
/// for a trust anchor read from disk: no version checks its own signatures.
pub fn strip_unusable_keys(raw: &str) -> Option<String> {
    let mut envelope: Value = serde_json::from_str(raw).ok()?;
    let keys = key_map_mut(&mut envelope)?;
    let before = keys.len();
    keys.retain(|key_id, entry| known_key(key_id, entry).is_some());
    if keys.len() == before {
        return None;
    }
    serde_json::to_string_pretty(&envelope).ok()
}

/// The key map of a root (`signed.keys`) or of a targets file's delegations
/// (`signed.delegations.keys`).
fn key_map_mut(envelope: &mut Value) -> Option<&mut Map<String, Value>> {
    let signed = envelope.get_mut("signed")?.as_object_mut()?;
    if signed.contains_key("keys") {
        return signed.get_mut("keys")?.as_object_mut();
    }
    signed
        .get_mut("delegations")?
        .get_mut("keys")?
        .as_object_mut()
}

/// Every key a signed root lists as `(key ID, keytype)`, including keytypes
/// this build cannot verify with. Keytypes are shown as written, except that
/// `ecdsa-sha2-nistp256` stays `ecdsa`, as this listing always reported it.
pub fn listed_keytypes(raw: &str) -> Vec<(String, String)> {
    let Ok(envelope) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(keys) = envelope
        .get("signed")
        .and_then(|s| s.get("keys"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    keys.iter()
        .map(|(id, entry)| {
            let keytype = entry
                .get("keytype")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let keytype = match keytype {
                "ecdsa-sha2-nistp256" => "ecdsa",
                other => other,
            };
            (id.to_ascii_lowercase(), keytype.to_string())
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}
