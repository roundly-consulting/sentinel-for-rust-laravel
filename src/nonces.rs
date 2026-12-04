//! Nonces: issued one-time tokens and remembered (seen) values, stored only as SHA-256 digests in
//! `sentinel_nonces` (PHP's `NonceDigest` and `DatabaseNonceStore`).

use crypto_for_rust_laravel::codec::{base64url, hex};
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::random;
use laravel::db::{self, values};
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::Serialize;

use crate::config::SentinelConfig;
use crate::enums::NonceKind;
use crate::error::SentinelError;
use crate::models::Nonce;
use crate::support::{clock, identifiers};

/// The longest TTL of an issued nonce (30 days).
pub const MAX_TTL: i64 = 2_592_000;

/// `base64url(sha256(nonce))`.
pub fn digest(nonce: &str) -> String {
    base64url::encode(Digest::new(HashAlgorithm::Sha256).raw(nonce.as_bytes()))
}

/// `url:<route>` when that's a valid purpose, else `url:h.<hex sha256(route)>`.
pub fn route_purpose(route: &str) -> String {
    let purpose = format!("url:{route}");
    if identifiers::is_purpose(&purpose) {
        purpose
    } else {
        format!(
            "url:h.{}",
            hex::encode(Digest::new(HashAlgorithm::Sha256).raw(route.as_bytes()))
        )
    }
}

/// An issued nonce: hand `value` to the client; only its digest is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuedNonce {
    /// The nonce.
    pub value: String,
    /// Its purpose.
    pub purpose: String,
    /// When it expires.
    pub expires_at: Timestamp,
}

fn subject_key(subject: Option<&ModelRef>) -> Result<(Option<String>, Option<i64>), SentinelError> {
    match subject {
        None => Ok((None, None)),
        Some(subject) => {
            let id = crate::support::int_key(&subject.id)?;
            Ok((Some(subject.kind.clone()), Some(id)))
        }
    }
}

/// Issues a nonce for `purpose`, optionally bound to `subject`.
///
/// # Errors
///
/// An invalid purpose or TTL, or a database failure.
pub async fn issue(
    config: &SentinelConfig,
    purpose: &str,
    ttl: Option<i64>,
    subject: Option<&ModelRef>,
) -> Result<IssuedNonce, SentinelError> {
    if !identifiers::is_purpose(purpose) {
        return Err(SentinelError::InvalidPurpose(purpose.to_owned()));
    }
    let ttl = ttl.unwrap_or(config.nonce_ttl);
    if !(1..=MAX_TTL).contains(&ttl) {
        return Err(SentinelError::config("ttl", "must be between 1 and 2592000 seconds"));
    }
    let value = random::token(config.nonce_length)?;
    let now = clock::now();
    let expires_at = now.checked_add(SignedDuration::from_secs(ttl)).unwrap_or(now);
    let (subject_type, subject_id) = subject_key(subject)?;
    db::table("sentinel_nonces")
        .insert(values! {
            purpose: purpose,
            digest: digest(&value),
            kind: NonceKind::Issued.as_str(),
            subject_type: subject_type,
            subject_id: subject_id,
            expires_at: expires_at,
            created_at: now,
        })
        .await?;
    Ok(IssuedNonce {
        value,
        purpose: purpose.to_owned(),
        expires_at,
    })
}

/// Consumes an issued nonce once: `true` only for the first use before it expires, for the same
/// subject.
///
/// # Errors
///
/// An invalid purpose, or a database failure.
pub async fn consume(purpose: &str, nonce: &str, subject: Option<&ModelRef>) -> Result<bool, SentinelError> {
    if !identifiers::is_purpose(purpose) {
        return Err(SentinelError::InvalidPurpose(purpose.to_owned()));
    }
    if nonce.is_empty() || nonce.len() > 512 {
        return Ok(false);
    }
    let now = clock::now();
    let mut query = Nonce::query()
        .filter(Nonce::purpose.eq(purpose))
        .filter(Nonce::digest.eq(digest(nonce)))
        .filter(Nonce::kind.eq(NonceKind::Issued))
        .filter(Nonce::consumed_at.is_null())
        .filter(Nonce::expires_at.gt(now));
    query = match subject_key(subject)? {
        (Some(kind), Some(id)) => query
            .filter(Nonce::subject_type.eq(Some(kind)))
            .filter(Nonce::subject_id.eq(Some(id))),
        _ => query.filter(Nonce::subject_type.is_null()),
    };
    Ok(query.update().consumed_at(Some(now)).await? == 1)
}

/// Remembers a seen value until `until`: `false` when it's already remembered (a replay).
///
/// # Errors
///
/// A database failure.
pub async fn remember(purpose: &str, value: &str, until: Timestamp) -> Result<bool, SentinelError> {
    let digest = digest(value);
    let now = clock::now();
    let row = || {
        values! {
            purpose: purpose,
            digest: digest.as_str(),
            kind: NonceKind::Seen.as_str(),
            expires_at: until,
            created_at: now,
        }
    };
    if db::table("sentinel_nonces").insert_or_ignore(row()).await? == 1 {
        return Ok(true);
    }
    let purpose = purpose.to_owned();
    let digest_for_lock = digest.clone();
    let inserted = db::transaction(async move |_| {
        let existing = Nonce::query()
            .filter(Nonce::purpose.eq(purpose.as_str()))
            .filter(Nonce::digest.eq(digest_for_lock.as_str()))
            .lock_for_update()
            .first()
            .await?;
        if let Some(existing) = existing {
            if existing.expires_at > now {
                return Ok(false);
            }
            Nonce::query().filter(Nonce::id.eq(existing.id)).delete().await?;
        }
        Ok(db::table("sentinel_nonces")
            .insert_or_ignore(values! {
                purpose: purpose.as_str(),
                digest: digest_for_lock.as_str(),
                kind: NonceKind::Seen.as_str(),
                expires_at: until,
                created_at: now,
            })
            .await?
            == 1)
    })
    .await?;
    Ok(inserted)
}

/// Whether a value is remembered (and not expired), without recording it.
///
/// # Errors
///
/// A database failure.
pub async fn seen(purpose: &str, value: &str) -> Result<bool, SentinelError> {
    let existing = Nonce::query()
        .filter(Nonce::purpose.eq(purpose))
        .filter(Nonce::digest.eq(digest(value)))
        .first()
        .await?;
    Ok(existing.is_some_and(|nonce| nonce.expires_at > clock::now()))
}

/// Deletes expired nonces; returns how many.
///
/// # Errors
///
/// A database failure.
pub async fn prune(now: Timestamp) -> Result<u64, SentinelError> {
    Ok(Nonce::query().filter(Nonce::expires_at.le(now)).delete().await?)
}

/// Counts expired nonces.
///
/// # Errors
///
/// A database failure.
pub async fn count_expired(now: Timestamp) -> Result<u64, SentinelError> {
    Ok(Nonce::query().filter(Nonce::expires_at.le(now)).count().await?)
}
