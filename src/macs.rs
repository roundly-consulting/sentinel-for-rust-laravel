//! MACs over arbitrary bytes: with a ring's keys (`mac` / `verify_mac`, the shared secret is the
//! raw key, no HKDF) and with caller-held secrets (`sign_with_secret` / `verify_with_secrets`).

use crypto_for_rust_laravel::codec::base64url;
use serde::Serialize;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::config::{RingConfig, SentinelConfig};
use crate::enums::{Algorithm, KeyStatus, MacRejection, Purpose};
use crate::error::SentinelError;
use crate::keys::signers;
use crate::lang;
use crate::stores::{KeyInfo, KeyStores};
use crate::support::identifiers;

/// The most secrets one `verify_with_secrets` checks.
pub const MAX_SECRETS: usize = 8;

/// A MAC issued with a ring's signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuedMac {
    /// The ring.
    pub ring: String,
    /// The key id (send it with the MAC).
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The MAC, unpadded base64url.
    pub mac: String,
}

/// The ring, unless seals, the ledger or HTTP message signatures use it: a peer holding a MAC
/// secret could derive their subkeys or forge a signature.
fn mac_ring<'a>(config: &'a SentinelConfig, ring: &str) -> Result<&'a RingConfig, SentinelError> {
    let settings = config.ring(ring)?;
    if config.ledger_rings().iter().any(|name| name == ring) || config.signature_rings().iter().any(|name| name == ring)
    {
        let shown = if identifiers::is_ring(ring) { ring } else { "(invalid)" };
        return Err(SentinelError::NotAMacRing(shown.to_owned()));
    }
    Ok(settings)
}

/// MACs `message` with the ring's current signing key.
///
/// # Errors
///
/// A ring seals, the ledger or signatures use, no signing key, a non-HMAC key, or an algorithm
/// the ring doesn't allow.
pub async fn mac(stores: &KeyStores, ring: &str, message: &[u8]) -> Result<IssuedMac, SentinelError> {
    let settings = mac_ring(stores.config(), ring)?;
    let key = stores.signing_key(ring).await?;
    let algorithm = key.algorithm();
    if !algorithm.is_hmac() {
        return Err(SentinelError::NotHmac {
            ring: ring.to_owned(),
            key_id: key.key_id.clone(),
            algorithm,
        });
    }
    if !settings.allows(algorithm) {
        return Err(SentinelError::AlgorithmNotAllowed {
            ring: ring.to_owned(),
            algorithm,
        });
    }
    Ok(IssuedMac {
        ring: ring.to_owned(),
        key_id: key.key_id.clone(),
        algorithm,
        mac: base64url::encode(signers::sign(&key, Purpose::Mac, message)?),
    })
}

/// Verifies a MAC made with key `key_id` of `ring`; returns the key.
///
/// # Errors
///
/// [`SentinelError::MacRejected`] with the reason, or a ring that can't hold MAC keys.
pub async fn verify_mac(
    stores: &KeyStores,
    ring: &str,
    key_id: &str,
    message: &[u8],
    mac: &str,
) -> Result<KeyInfo, SentinelError> {
    let settings = mac_ring(stores.config(), ring)?;
    let key = if identifiers::is_key_id(key_id) {
        stores.find(ring, key_id).await?
    } else {
        None
    };
    let Some(key) = key else {
        return Err(SentinelError::mac_rejected(MacRejection::UnknownKey, ring, key_id));
    };
    let algorithm = key.algorithm();
    let refusal = match key.status {
        KeyStatus::Revoked => Some(MacRejection::RevokedKey),
        KeyStatus::Retired => Some(MacRejection::RetiredKey),
        KeyStatus::Pending => Some(MacRejection::PendingKey),
        _ if !algorithm.is_hmac() => Some(MacRejection::UnsupportedAlgorithm),
        _ if !settings.allows(algorithm) => Some(MacRejection::AlgorithmNotAllowed),
        _ => None,
    };
    if let Some(reason) = refusal {
        return Err(SentinelError::mac_rejected(reason, ring, key_id));
    }
    let provided = decode(mac);
    // Compare before the length check, as PHP does, so a short MAC costs the same.
    let matches = signers::verify(&key, Purpose::Mac, message, provided.as_deref().unwrap_or_default());
    match provided {
        Some(bytes) if bytes.len() == algorithm.hash_length() => {}
        _ => return Err(SentinelError::mac_rejected(MacRejection::Malformed, ring, key_id)),
    }
    if !matches {
        return Err(SentinelError::mac_rejected(MacRejection::Mismatch, ring, key_id));
    }
    Ok(KeyInfo::of(&key))
}

/// The bytes of a canonical unpadded base64url MAC, or `None`.
fn decode(mac: &str) -> Option<Vec<u8>> {
    let canonical = !mac.is_empty()
        && mac
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    let bytes = base64url::decode(mac).ok().filter(|_| canonical)?;
    (base64url::encode(&bytes) == mac).then_some(bytes)
}

/// The raw HMAC of `message` under a secret the caller holds (any non-empty length).
///
/// # Errors
///
/// A non-HMAC algorithm, or an empty secret.
pub fn sign_with_secret(message: &[u8], secret: &[u8], algorithm: Algorithm) -> Result<Vec<u8>, SentinelError> {
    signers::mac_with_secret(algorithm, message, secret)
}

/// The index of the lowest of 1–8 caller-held secrets the raw MAC matches, or `None`: constant
/// time over every secret, no early exit. A wrong-length MAC is `None`, never an error.
///
/// # Errors
///
/// A non-HMAC algorithm, no secrets, more than eight, or an empty one.
pub fn verify_with_secrets(
    message: &[u8],
    mac: &[u8],
    secrets: &[&[u8]],
    algorithm: Algorithm,
) -> Result<Option<usize>, SentinelError> {
    if !algorithm.is_hmac() {
        return Err(SentinelError::InvalidMacSecret(lang::macs_not_hmac(algorithm)));
    }
    if secrets.is_empty() {
        return Err(SentinelError::InvalidMacSecret(lang::line(
            "messages.macs.no_secrets",
            &[],
        )));
    }
    if secrets.len() > MAX_SECRETS {
        return Err(SentinelError::InvalidMacSecret(lang::line(
            "messages.macs.too_many_secrets",
            &[("max", &MAX_SECRETS.to_string())],
        )));
    }
    if secrets.iter().any(|secret| secret.is_empty()) {
        return Err(SentinelError::InvalidMacSecret(lang::line(
            "messages.macs.empty_secret",
            &[],
        )));
    }
    let length_ok = Choice::from(u8::from(mac.len() == algorithm.hash_length()));
    let mut found = Choice::from(0);
    let mut index: u64 = 0;
    for (position, secret) in secrets.iter().enumerate() {
        let expected = signers::mac_with_secret(algorithm, message, secret)?;
        let equal = if expected.len() == mac.len() {
            expected.as_slice().ct_eq(mac)
        } else {
            Choice::from(0)
        };
        let take = equal & !found;
        index = u64::conditional_select(&index, &(position as u64), take);
        found |= equal;
    }
    Ok(bool::from(found & length_ok).then(|| usize::try_from(index).unwrap_or_default()))
}
