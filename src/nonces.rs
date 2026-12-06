//! Nonces: issued one-time tokens and remembered (seen) values, stored only as SHA-256 digests in
//! `sentinel_nonces` (PHP's `NonceDigest` and `DatabaseNonceStore`).

use crypto_for_rust_laravel::codec::{base64url, hex};
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::random;
use laravel::db::{self, values};
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::{Deserialize, Serialize};

use crate::config::SentinelConfig;
use crate::enums::NonceKind;
use crate::error::SentinelError;
use crate::models::Nonce;
use crate::support::{clock, identifiers, on_connection};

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

/// An issued nonce: hand `value` to the client; only its digest is stored. Its `Debug` redacts
/// the value (a bearer secret).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct IssuedNonce {
    /// The nonce.
    pub value: String,
    /// Its purpose.
    pub purpose: String,
    /// When it expires.
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for IssuedNonce {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuedNonce")
            .field("value", &"[redacted]")
            .field("purpose", &self.purpose)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn subject_key(subject: Option<&ModelRef>) -> Result<(Option<String>, Option<crate::ActorKey>), SentinelError> {
    match subject {
        None => Ok((None, None)),
        Some(subject) => {
            let id = crate::support::actor_key(subject)?;
            Ok((Some(subject.kind.clone()), Some(id)))
        }
    }
}

/// Issues a nonce for `purpose`, optionally bound to `subject`, in the configured store.
///
/// # Errors
///
/// An invalid purpose or TTL, or the store's failure.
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
    store(config)?
        .issue(purpose, &digest(&value), expires_at, subject)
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
/// An invalid purpose, or the store's failure.
pub async fn consume(purpose: &str, nonce: &str, subject: Option<&ModelRef>) -> Result<bool, SentinelError> {
    if !identifiers::is_purpose(purpose) {
        return Err(SentinelError::InvalidPurpose(purpose.to_owned()));
    }
    if nonce.is_empty() || nonce.len() > 512 {
        return Ok(false);
    }
    store(&SentinelConfig::current())?
        .consume(purpose, &digest(nonce), clock::now(), subject)
        .await
}

/// Remembers a seen value until `until`: `false` when it's already remembered (a replay).
///
/// # Errors
///
/// The store's failure.
pub async fn remember(purpose: &str, value: &str, until: Timestamp) -> Result<bool, SentinelError> {
    store(&SentinelConfig::current())?
        .remember(purpose, &digest(value), until, clock::now())
        .await
}

/// Whether a value is remembered (and not expired), without recording it.
///
/// # Errors
///
/// The store's failure.
pub async fn seen(purpose: &str, value: &str) -> Result<bool, SentinelError> {
    store(&SentinelConfig::current())?
        .seen(purpose, &digest(value), clock::now())
        .await
}

/// Deletes expired nonces; returns how many (a cache store expires its own: always 0).
///
/// # Errors
///
/// The store's failure.
pub async fn prune(now: Timestamp) -> Result<u64, SentinelError> {
    store(&SentinelConfig::current())?.prune(now).await
}

/// Counts expired nonces.
///
/// # Errors
///
/// The store's failure.
pub async fn count_expired(now: Timestamp) -> Result<u64, SentinelError> {
    store(&SentinelConfig::current())?.count_expired(now).await
}

/// Where nonces live (PHP's `Contracts\NonceStore` + `InspectsNonces`). Only digests reach a
/// store. The built-in stores are `database` and `cache`; a host registers its own with
/// [`crate::Drivers::nonce_store`] and names it in `SENTINEL_NONCE_STORE`.
#[package_toolkit_for_rust_laravel::async_trait]
pub trait NonceStore: Send + Sync {
    /// Records an issued nonce.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn issue(
        &self,
        purpose: &str,
        digest: &str,
        expires_at: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<(), SentinelError>;

    /// Consumes an issued nonce atomically: `true` only once, before it expires, for its subject.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn consume(
        &self,
        purpose: &str,
        digest: &str,
        now: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError>;

    /// Remembers a seen value until `until`: `false` when it's already remembered.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn remember(
        &self,
        purpose: &str,
        digest: &str,
        until: Timestamp,
        now: Timestamp,
    ) -> Result<bool, SentinelError>;

    /// Whether a value is remembered, without recording it.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn seen(&self, purpose: &str, digest: &str, now: Timestamp) -> Result<bool, SentinelError>;

    /// Deletes expired nonces; returns how many.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn prune(&self, now: Timestamp) -> Result<u64, SentinelError>;

    /// Counts expired nonces (a dry-run prune).
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn count_expired(&self, _now: Timestamp) -> Result<u64, SentinelError> {
        Ok(0)
    }
}

/// The `database` store: `sentinel_nonces`, on `SENTINEL_DB_CONNECTION`.
#[derive(Debug, Clone, Default)]
pub struct DatabaseNonceStore {
    connection: Option<String>,
}

impl DatabaseNonceStore {
    /// The store over `config`.
    pub fn new(config: &SentinelConfig) -> Self {
        Self {
            connection: crate::support::key_connection(config.connection.as_deref()),
        }
    }
}

async fn database_remember(
    purpose: &str,
    digest: &str,
    until: Timestamp,
    now: Timestamp,
) -> Result<bool, SentinelError> {
    let row = || {
        values! {
            purpose: purpose,
            digest: digest,
            kind: NonceKind::Seen.as_str(),
            expires_at: until,
            created_at: now,
        }
    };
    if db::table("sentinel_nonces").insert_or_ignore(row()).await? == 1 {
        return Ok(true);
    }
    let purpose = purpose.to_owned();
    let digest = digest.to_owned();
    let inserted = db::transaction(async move |_| {
        let existing = Nonce::query()
            .filter(Nonce::purpose.eq(purpose.as_str()))
            .filter(Nonce::digest.eq(digest.as_str()))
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
                digest: digest.as_str(),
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

#[package_toolkit_for_rust_laravel::async_trait]
impl NonceStore for DatabaseNonceStore {
    async fn issue(
        &self,
        purpose: &str,
        digest: &str,
        expires_at: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<(), SentinelError> {
        let (subject_type, subject_id) = subject_key(subject)?;
        let insert = || {
            db::table("sentinel_nonces").insert(values! {
                purpose: purpose,
                digest: digest,
                kind: NonceKind::Issued.as_str(),
                subject_type: subject_type,
                subject_id: subject_id,
                expires_at: expires_at,
                created_at: clock::now(),
            })
        };
        on_connection(self.connection.as_deref(), insert).await?;
        Ok(())
    }

    async fn consume(
        &self,
        purpose: &str,
        digest: &str,
        now: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError> {
        let mut query = Nonce::query()
            .filter(Nonce::purpose.eq(purpose))
            .filter(Nonce::digest.eq(digest))
            .filter(Nonce::kind.eq(NonceKind::Issued))
            .filter(Nonce::consumed_at.is_null())
            .filter(Nonce::expires_at.gt(now));
        query = match subject_key(subject)? {
            (Some(kind), Some(id)) => query
                .filter(Nonce::subject_type.eq(Some(kind)))
                .filter(Nonce::subject_id.eq(Some(id))),
            _ => query.filter(Nonce::subject_type.is_null()),
        };
        // One conditional UPDATE: of racing consumers, exactly one sees a changed row.
        let update = || query.update().consumed_at(Some(now));
        Ok(on_connection(self.connection.as_deref(), update).await? == 1)
    }

    async fn remember(
        &self,
        purpose: &str,
        digest: &str,
        until: Timestamp,
        now: Timestamp,
    ) -> Result<bool, SentinelError> {
        on_connection(self.connection.as_deref(), || {
            database_remember(purpose, digest, until, now)
        })
        .await
    }

    async fn seen(&self, purpose: &str, digest: &str, now: Timestamp) -> Result<bool, SentinelError> {
        let query = Nonce::query()
            .filter(Nonce::purpose.eq(purpose))
            .filter(Nonce::digest.eq(digest));
        let existing = on_connection(self.connection.as_deref(), || query.first()).await?;
        Ok(existing.is_some_and(|nonce| nonce.expires_at > now))
    }

    async fn prune(&self, now: Timestamp) -> Result<u64, SentinelError> {
        let query = Nonce::query().filter(Nonce::expires_at.le(now));
        Ok(on_connection(self.connection.as_deref(), || query.delete()).await?)
    }

    async fn count_expired(&self, now: Timestamp) -> Result<u64, SentinelError> {
        let query = Nonce::query().filter(Nonce::expires_at.le(now));
        Ok(on_connection(self.connection.as_deref(), || query.count()).await?)
    }
}

/// An issued nonce in the `cache` store.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedNonce {
    subject: Option<String>,
    expires: i64,
}

/// The `cache` store (PHP's `CacheNonceStore`): entries expire on their own, so `prune` has
/// nothing to do; consuming is one atomic `add` of a used marker.
#[derive(Debug, Clone)]
pub struct CacheNonceStore {
    store: String,
}

impl CacheNonceStore {
    /// The store over `config` (`SENTINEL_NONCE_CACHE_STORE`, else the default cache store).
    ///
    /// # Errors
    ///
    /// A cache store without atomic locks (`discard`) or one that isn't configured.
    pub fn new(config: &SentinelConfig) -> Result<Self, SentinelError> {
        Ok(Self {
            store: crate::idempotency::lockable_store("nonces.cache_store", config.nonce_cache_store.as_deref())?,
        })
    }

    /// The cache key of a nonce entry (PHP's `CacheNonceStore::key`).
    pub fn key(purpose: &str, digest: &str, suffix: &str) -> String {
        format!("sentinel:nonce:{purpose}:{digest}:{suffix}")
    }

    fn cache(&self) -> laravel::Result<laravel::cache::Repository> {
        laravel::cache::store(&self.store)
    }
}

fn subject_of(subject: Option<&ModelRef>) -> Result<Option<String>, SentinelError> {
    subject
        .map(|subject| Ok(format!("{}:{}", subject.kind, crate::support::actor_key(subject)?)))
        .transpose()
}

fn ttl(seconds: i64) -> std::time::Duration {
    std::time::Duration::from_secs(u64::try_from(seconds.max(1)).unwrap_or(1))
}

#[package_toolkit_for_rust_laravel::async_trait]
impl NonceStore for CacheNonceStore {
    async fn issue(
        &self,
        purpose: &str,
        digest: &str,
        expires_at: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<(), SentinelError> {
        let entry = CachedNonce {
            subject: subject_of(subject)?,
            expires: expires_at.as_second(),
        };
        self.cache()?
            .put(
                &Self::key(purpose, digest, "issued"),
                entry,
                ttl(expires_at.as_second() - clock::now().as_second()),
            )
            .await?;
        Ok(())
    }

    async fn consume(
        &self,
        purpose: &str,
        digest: &str,
        now: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError> {
        let cache = self.cache()?;
        let issued: Option<serde_json::Value> = cache.get(&Self::key(purpose, digest, "issued")).await?;
        let Some(issued) = issued.and_then(|value| serde_json::from_value::<CachedNonce>(value).ok()) else {
            return Ok(false);
        };
        if issued.expires <= now.as_second() || issued.subject != subject_of(subject)? {
            return Ok(false);
        }
        // `add` is atomic: of racing consumers, exactly one writes the marker.
        Ok(cache
            .add(
                &Self::key(purpose, digest, "used"),
                1,
                ttl(issued.expires - now.as_second()),
            )
            .await?)
    }

    async fn remember(
        &self,
        purpose: &str,
        digest: &str,
        until: Timestamp,
        now: Timestamp,
    ) -> Result<bool, SentinelError> {
        Ok(self
            .cache()?
            .add(
                &Self::key(purpose, digest, "used"),
                1,
                ttl(until.as_second() - now.as_second()),
            )
            .await?)
    }

    async fn seen(&self, purpose: &str, digest: &str, _now: Timestamp) -> Result<bool, SentinelError> {
        Ok(self.cache()?.has(&Self::key(purpose, digest, "used")).await?)
    }

    async fn prune(&self, _now: Timestamp) -> Result<u64, SentinelError> {
        Ok(0)
    }
}

/// The configured nonce store (`SENTINEL_NONCE_STORE`).
///
/// # Errors
///
/// A cache store without locks, or a name no driver is registered under.
pub fn store(config: &SentinelConfig) -> Result<std::sync::Arc<dyn NonceStore>, SentinelError> {
    Ok(match config.nonce_store.trim() {
        "database" => std::sync::Arc::new(DatabaseNonceStore::new(config)),
        "cache" => std::sync::Arc::new(CacheNonceStore::new(config)?),
        custom => config.drivers.build_nonce_store(custom, config)?,
    })
}
