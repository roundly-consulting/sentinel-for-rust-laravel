//! Custom key-store and anchor drivers (PHP's `Sentinel::extend()` / `Sentinel::extendAnchor()`).
//!
//! A host implements [`KeyStore`] or [`Anchor`] (or an idempotency or nonce store) and registers a
//! factory under a driver name in the settings:
//!
//! ```ignore
//! ApplicationBuilder::new().with_config(|config, _| {
//!     config.section_mut::<SentinelConfig>().drivers = Drivers::new()
//!         .key_store("kms", |ring, _settings| Ok(Arc::new(KmsKeyStore::new(ring)) as Arc<dyn KeyStore>))
//!         .anchor("s3-lock", |_name| Ok(Arc::new(S3Anchor::default()) as Arc<dyn Anchor>));
//! })
//! ```
//!
//! A ring then names the driver (`driver = "kms"`, or in a `chain`), and `SENTINEL_ANCHORS` the
//! anchor. The configured revocation list applies on top of every key store, built-in or custom.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use package_toolkit_for_rust_laravel::async_trait;

use crate::config::{RingConfig, SentinelConfig};
use crate::error::SentinelError;
use crate::idempotency::IdempotencyStore;
use crate::keys::SealingKey;
use crate::nonces::NonceStore;
use crate::seals::ledger::AnchorPayload;

/// A custom key store of one ring (PHP's `Contracts\KeyStore`). Keys it returns go through the
/// configured revocation list like every other key. Writes (`sentinel:key:generate`, rotation,
/// revocation) only ever go to a `database` driver.
#[async_trait]
pub trait KeyStore: Send + Sync {
    /// The key the ring signs with now; `None` when the store has none.
    ///
    /// # Errors
    ///
    /// The store's own failure.
    async fn signing_key(&self) -> Result<Option<SealingKey>, SentinelError>;

    /// The key `key_id`, if the store has it.
    ///
    /// # Errors
    ///
    /// The store's own failure.
    async fn find(&self, key_id: &str) -> Result<Option<SealingKey>, SentinelError>;

    /// Every key of the store.
    ///
    /// # Errors
    ///
    /// The store's own failure.
    async fn all(&self) -> Result<Vec<SealingKey>, SentinelError>;
}

/// A custom ledger anchor (PHP's `Contracts\Anchor`): somewhere outside the database that keeps
/// the newest checkpoint, so a rollback of the whole database shows.
#[async_trait]
pub trait Anchor: Send + Sync {
    /// Keeps `payload` as the newest checkpoint of its connection.
    ///
    /// # Errors
    ///
    /// The anchor refused or couldn't be reached (reported as `AnchorPublishFailed`).
    async fn publish(&self, payload: &AnchorPayload) -> Result<(), SentinelError>;

    /// The newest payload kept for `connection`; `None` when it keeps none (or can't be read back).
    ///
    /// # Errors
    ///
    /// The anchor couldn't be reached (reported as an `anchor_unreachable` finding).
    async fn latest(&self, connection: &str) -> Result<Option<AnchorPayload>, SentinelError>;

    /// A write-only anchor (PHP's `WriteOnlyAnchor`, like `log`) can't be read back: it is
    /// never re-sent a checkpoint it already took.
    fn write_only(&self) -> bool {
        false
    }
}

/// Builds the key store of one ring: `(ring name, ring settings)`.
pub type KeyStoreFactory = Arc<dyn Fn(&str, &RingConfig) -> Result<Arc<dyn KeyStore>, SentinelError> + Send + Sync>;

/// Builds an anchor: `(anchor name)`.
pub type AnchorFactory = Arc<dyn Fn(&str) -> Result<Arc<dyn Anchor>, SentinelError> + Send + Sync>;

/// Builds an idempotency store from the settings.
pub type IdempotencyStoreFactory =
    Arc<dyn Fn(&SentinelConfig) -> Result<Arc<dyn IdempotencyStore>, SentinelError> + Send + Sync>;

/// Builds a nonce store from the settings.
pub type NonceStoreFactory = Arc<dyn Fn(&SentinelConfig) -> Result<Arc<dyn NonceStore>, SentinelError> + Send + Sync>;

/// The custom drivers a host registered.
#[derive(Clone, Default)]
pub struct Drivers {
    key_stores: BTreeMap<String, KeyStoreFactory>,
    anchors: BTreeMap<String, AnchorFactory>,
    idempotency_stores: BTreeMap<String, IdempotencyStoreFactory>,
    nonce_stores: BTreeMap<String, NonceStoreFactory>,
}

impl fmt::Debug for Drivers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Drivers")
            .field("key_stores", &self.key_stores.keys().collect::<Vec<_>>())
            .field("anchors", &self.anchors.keys().collect::<Vec<_>>())
            .field(
                "idempotency_stores",
                &self.idempotency_stores.keys().collect::<Vec<_>>(),
            )
            .field("nonce_stores", &self.nonce_stores.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The built-in key-store drivers.
pub const BUILT_IN_KEY_STORES: &[&str] = &["config", "database", "chain"];

/// The built-in idempotency and nonce stores.
pub const BUILT_IN_STORES: &[&str] = &["database", "cache"];

/// The built-in anchor drivers.
pub const BUILT_IN_ANCHORS: &[&str] = &["cache", "filesystem", "log"];

impl Drivers {
    /// No custom driver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the key-store driver `name` (a built-in name can't be replaced).
    #[must_use]
    pub fn key_store<F>(mut self, name: &str, factory: F) -> Self
    where
        F: Fn(&str, &RingConfig) -> Result<Arc<dyn KeyStore>, SentinelError> + Send + Sync + 'static,
    {
        if !BUILT_IN_KEY_STORES.contains(&name) {
            self.key_stores.insert(name.to_owned(), Arc::new(factory));
        }
        self
    }

    /// Registers the anchor driver `name` (a built-in name can't be replaced).
    #[must_use]
    pub fn anchor<F>(mut self, name: &str, factory: F) -> Self
    where
        F: Fn(&str) -> Result<Arc<dyn Anchor>, SentinelError> + Send + Sync + 'static,
    {
        if !BUILT_IN_ANCHORS.contains(&name) {
            self.anchors.insert(name.to_owned(), Arc::new(factory));
        }
        self
    }

    /// Registers the idempotency store `name` (PHP: binding `Contracts\\IdempotencyStore`); name it
    /// in `SENTINEL_IDEMPOTENCY_STORE`. `database` and `cache` can't be replaced.
    #[must_use]
    pub fn idempotency_store<F>(mut self, name: &str, factory: F) -> Self
    where
        F: Fn(&SentinelConfig) -> Result<Arc<dyn IdempotencyStore>, SentinelError> + Send + Sync + 'static,
    {
        if !BUILT_IN_STORES.contains(&name) {
            self.idempotency_stores.insert(name.to_owned(), Arc::new(factory));
        }
        self
    }

    /// Registers the nonce store `name` (PHP: binding `Contracts\\NonceStore`); name it in
    /// `SENTINEL_NONCE_STORE`. `database` and `cache` can't be replaced.
    #[must_use]
    pub fn nonce_store<F>(mut self, name: &str, factory: F) -> Self
    where
        F: Fn(&SentinelConfig) -> Result<Arc<dyn NonceStore>, SentinelError> + Send + Sync + 'static,
    {
        if !BUILT_IN_STORES.contains(&name) {
            self.nonce_stores.insert(name.to_owned(), Arc::new(factory));
        }
        self
    }

    /// Adds every driver of `other` (its registrations win).
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.key_stores.extend(other.key_stores);
        self.anchors.extend(other.anchors);
        self.idempotency_stores.extend(other.idempotency_stores);
        self.nonce_stores.extend(other.nonce_stores);
        self
    }

    /// Whether an idempotency store is known (built in or registered).
    pub fn has_idempotency_store(&self, name: &str) -> bool {
        BUILT_IN_STORES.contains(&name) || self.idempotency_stores.contains_key(name)
    }

    /// Whether a nonce store is known (built in or registered).
    pub fn has_nonce_store(&self, name: &str) -> bool {
        BUILT_IN_STORES.contains(&name) || self.nonce_stores.contains_key(name)
    }

    /// Builds the registered idempotency store `name`.
    ///
    /// # Errors
    ///
    /// An unregistered store, or the factory's own error.
    pub fn build_idempotency_store(
        &self,
        name: &str,
        config: &SentinelConfig,
    ) -> Result<Arc<dyn IdempotencyStore>, SentinelError> {
        let factory = self
            .idempotency_stores
            .get(name)
            .ok_or_else(|| unknown_store("idempotency.store", "Drivers::idempotency_store()"))?;
        factory(config)
    }

    /// Builds the registered nonce store `name`.
    ///
    /// # Errors
    ///
    /// An unregistered store, or the factory's own error.
    pub fn build_nonce_store(&self, name: &str, config: &SentinelConfig) -> Result<Arc<dyn NonceStore>, SentinelError> {
        let factory = self
            .nonce_stores
            .get(name)
            .ok_or_else(|| unknown_store("nonces.store", "Drivers::nonce_store()"))?;
        factory(config)
    }

    /// Whether a key-store driver is known (built in or registered).
    pub fn has_key_store(&self, name: &str) -> bool {
        BUILT_IN_KEY_STORES.contains(&name) || self.key_stores.contains_key(name)
    }

    /// Whether an anchor driver is known (built in or registered).
    pub fn has_anchor(&self, name: &str) -> bool {
        BUILT_IN_ANCHORS.contains(&name) || self.anchors.contains_key(name)
    }

    /// Builds the registered key store `driver` for `ring`.
    ///
    /// # Errors
    ///
    /// An unregistered driver, or the factory's own error.
    pub fn build_key_store(
        &self,
        driver: &str,
        ring: &str,
        settings: &RingConfig,
    ) -> Result<Arc<dyn KeyStore>, SentinelError> {
        let factory = self
            .key_stores
            .get(driver)
            .ok_or_else(|| unknown_driver(ring, driver))?;
        factory(ring, settings)
    }

    /// Builds the registered anchor `name`.
    ///
    /// # Errors
    ///
    /// An unregistered anchor, or the factory's own error.
    pub fn build_anchor(&self, name: &str) -> Result<Arc<dyn Anchor>, SentinelError> {
        let factory = self.anchors.get(name).ok_or_else(|| unknown_anchor(name))?;
        factory(name)
    }
}

fn shown(name: &str) -> &str {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid { name } else { "(invalid)" }
}

/// PHP's `InvalidSentinelConfigurationException::unknownDriver`.
pub(crate) fn unknown_driver(ring: &str, driver: &str) -> SentinelError {
    SentinelError::config(
        format!("keys.rings.{ring}.driver"),
        format!(
            "names an unknown key driver [{}]; use config, database, chain or one registered with Drivers::key_store()",
            shown(driver)
        ),
    )
}

/// PHP's `InvalidSentinelConfigurationException::unknownAnchor`.
pub(crate) fn unknown_anchor(anchor: &str) -> SentinelError {
    SentinelError::config(
        "ledger.anchors",
        format!(
            "names an unknown anchor driver [{}]; use cache, filesystem, log or one registered with Drivers::anchor()",
            shown(anchor)
        ),
    )
}

/// PHP's "must be database or cache — or bind … yourself".
pub(crate) fn unknown_store(key: &str, register: &str) -> SentinelError {
    SentinelError::config(
        key,
        format!("must be database or cache \u{2014} or one registered with {register}"),
    )
}
