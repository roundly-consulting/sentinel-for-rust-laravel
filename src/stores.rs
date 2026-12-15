//! Key stores: `config` (env), `database` (sealed envelopes) and `chain` (both, in order), with the
//! revocation list applied on top (PHP's `KeyStoreManager` and its stores).

use laravel::db::values;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::config::{RingConfig, SentinelConfig};
use crate::enums::{Algorithm, KeyStatus};
use crate::error::SentinelError;
use crate::events::KeyIntegrityViolated;
use crate::keys::{EnvelopeData, EnvelopeIdentity, KeyMaterial, SealingKey, codec, envelope, resolve_status};
use crate::models::Key;
use crate::support::{clock, identifiers, on_connection};

/// A key as listed: everything but the material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyInfo {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The status now.
    pub status: KeyStatus,
    /// `config` or `database`.
    pub driver: String,
    /// Whether it holds signing material.
    pub has_private: bool,
    /// When it activates.
    pub activates_at: Option<Timestamp>,
    /// When it stops signing.
    pub signs_until: Option<Timestamp>,
    /// When it stops verifying.
    pub verifies_until: Option<Timestamp>,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// Its label.
    pub label: Option<String>,
    /// The owner's morph type.
    pub owner_type: Option<String>,
    /// The owner's key.
    pub owner_id: Option<String>,
}

impl KeyInfo {
    pub(crate) fn config(ring: &str, key_id: &str, algorithm: Algorithm, status: KeyStatus, has_private: bool) -> Self {
        Self {
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
            algorithm,
            status,
            driver: "config".to_owned(),
            has_private,
            activates_at: None,
            signs_until: None,
            verifies_until: None,
            revoked_at: None,
            label: None,
            owner_type: None,
            owner_id: None,
        }
    }

    pub(crate) fn of(key: &SealingKey) -> Self {
        Self {
            ring: key.ring.clone(),
            key_id: key.key_id.clone(),
            algorithm: key.algorithm(),
            status: key.status,
            driver: key.driver.to_owned(),
            has_private: key.material().can_sign(),
            activates_at: key.activates_at,
            signs_until: key.signs_until,
            verifies_until: key.verifies_until,
            revoked_at: key.revoked_at,
            label: key.label.clone(),
            owner_type: key.owner_type.clone(),
            owner_id: key.owner_id.clone(),
        }
    }
}

/// Resolves keys of the configured rings.
#[derive(Debug, Clone)]
pub struct KeyStores {
    config: SentinelConfig,
}

fn is_public(algorithm: Algorithm, encoded: &str) -> Result<bool, SentinelError> {
    let bytes = codec::decode(encoded)?;
    Ok(match algorithm {
        Algorithm::Ed25519 => bytes.len() == 32,
        Algorithm::EcdsaP256Sha256 | Algorithm::EcdsaP384Sha384 => !bytes
            .windows(b"PRIVATE KEY".len())
            .any(|window| window == b"PRIVATE KEY"),
        _ => false,
    })
}

impl KeyStores {
    /// Stores over `config`.
    pub const fn new(config: SentinelConfig) -> Self {
        Self { config }
    }

    /// Stores over the current settings.
    pub fn current() -> Self {
        Self::new(SentinelConfig::current())
    }

    /// The settings they read.
    pub const fn config(&self) -> &SentinelConfig {
        &self.config
    }

    fn drivers(ring: &RingConfig) -> Vec<&str> {
        if ring.driver == "chain" {
            ring.drivers.iter().map(String::as_str).collect()
        } else {
            vec![ring.driver.as_str()]
        }
    }

    fn revoked(&self, key: SealingKey) -> SealingKey {
        let listed = self
            .config
            .revoked_keys()
            .contains(&format!("{}:{}", key.ring, key.key_id));
        if key.status != KeyStatus::Revoked && listed {
            key.with_status(KeyStatus::Revoked)
        } else {
            key
        }
    }

    /// The `config` driver's keys of a ring: the configured key, then `previous` (verify-only).
    ///
    /// # Errors
    ///
    /// Material or a `previous` entry that isn't valid.
    pub fn config_keys(&self, name: &str) -> Result<Vec<SealingKey>, SentinelError> {
        let ring = self.config.ring(name)?;
        let revoked = self.config.revoked_keys();
        let now = clock::now();
        let mut keys: Vec<SealingKey> = Vec::new();
        let status = |key_id: &str, verify_only: bool| {
            resolve_status(name, key_id, &revoked, now, None, None, None, None, None, verify_only)
        };
        if ring.key.is_some() || ring.public_key.is_some() {
            let key_id = ring.key_id.clone().ok_or_else(|| {
                SentinelError::config(
                    format!("keys.rings.{name}.key_id"),
                    "is required when a key is configured",
                )
            })?;
            let material = KeyMaterial::from_encoded(
                ring.algorithm,
                ring.key
                    .as_ref()
                    .map(package_toolkit_for_rust_laravel::config::Secret::expose),
                ring.public_key.as_deref(),
            )?;
            let verify_only = !material.can_sign();
            keys.push(SealingKey::new(name, &key_id, material, status(&key_id, verify_only)));
        }
        for (position, entry) in identifiers::csv(ring.previous.expose()).into_iter().enumerate() {
            let invalid = || {
                SentinelError::config(
                    format!("keys.rings.{name}.previous"),
                    format!(
                        "entry #{} must be kid|algorithm|base64:material with a valid key",
                        position + 1
                    ),
                )
            };
            let mut parts = entry.splitn(3, '|');
            let (Some(key_id), Some(algorithm), Some(material)) = (parts.next(), parts.next(), parts.next()) else {
                return Err(invalid());
            };
            let algorithm = Algorithm::from_value(algorithm).ok_or_else(invalid)?;
            if !identifiers::is_key_id(key_id) {
                return Err(invalid());
            }
            let material = if is_public(algorithm, material).map_err(|_| invalid())? {
                KeyMaterial::from_encoded(algorithm, None, Some(material))
            } else {
                KeyMaterial::from_encoded(algorithm, Some(material), None)
            }
            .map_err(|_| invalid())?;
            if keys.iter().any(|key| key.key_id == key_id) {
                return Err(SentinelError::config(
                    format!("keys.rings.{name}.previous"),
                    format!("repeats the key id [{key_id}]"),
                ));
            }
            keys.push(SealingKey::new(name, key_id, material, status(key_id, true)));
        }
        Ok(keys)
    }

    /// The key `key_id` of `ring`, with the revocation list applied; `None` when no store has it
    /// (or its row fails the integrity check).
    ///
    /// # Errors
    ///
    /// An unknown ring, invalid configured material, or a database failure.
    pub async fn find(&self, ring: &str, key_id: &str) -> Result<Option<SealingKey>, SentinelError> {
        let config = self.config.ring(ring)?;
        for driver in Self::drivers(config) {
            let found = match driver {
                "config" => self.config_keys(ring)?.into_iter().find(|key| key.key_id == key_id),
                "database" => self.database_find(ring, key_id).await?,
                custom => {
                    self.config
                        .drivers
                        .build_key_store(custom, ring, config)?
                        .find(key_id)
                        .await?
                }
            };
            if let Some(key) = found {
                return Ok(Some(self.revoked(key)));
            }
        }
        Ok(None)
    }

    /// The key a ring signs with now.
    ///
    /// # Errors
    ///
    /// No active key with signing material.
    pub async fn signing_key(&self, ring: &str) -> Result<SealingKey, SentinelError> {
        self.signing_key_from(ring).await.map(|(key, _)| key)
    }

    /// [`signing_key`](Self::signing_key), with the driver that holds it (`config`, `database` or
    /// a custom store's name).
    pub(crate) async fn signing_key_from(&self, ring: &str) -> Result<(SealingKey, String), SentinelError> {
        let config = self.config.ring(ring)?;
        let revoked = self.config.revoked_keys();
        for driver in Self::drivers(config) {
            let candidate = match driver {
                "config" => config
                    .key_id
                    .as_ref()
                    .and_then(|key_id| {
                        self.config_keys(ring)
                            .map(|keys| keys.into_iter().find(|key| key.key_id == *key_id))
                            .transpose()
                    })
                    .transpose()?
                    .filter(SealingKey::can_sign),
                "database" => self.database_signing_key(ring).await?,
                custom => self
                    .config
                    .drivers
                    .build_key_store(custom, ring, config)?
                    .signing_key()
                    .await?
                    .filter(SealingKey::can_sign),
            };
            if let Some(key) = candidate
                && !revoked.contains(&format!("{}:{}", key.ring, key.key_id))
            {
                return Ok((key, driver.to_owned()));
            }
        }
        Err(SentinelError::NoSigningKey(ring.to_owned()))
    }

    /// Every key of `ring` (or of every ring).
    ///
    /// # Errors
    ///
    /// An unknown ring, invalid configured material, or a database failure.
    pub async fn all(&self, ring: Option<&str>) -> Result<Vec<KeyInfo>, SentinelError> {
        let rings: Vec<String> = match ring {
            Some(ring) => vec![ring.to_owned()],
            None => self.config.rings.0.keys().cloned().collect(),
        };
        let mut keys = Vec::new();
        for name in rings {
            let config = self.config.ring(&name)?;
            for driver in Self::drivers(config) {
                let found = match driver {
                    "config" => self.config_keys(&name)?,
                    "database" => self.database_all(&name).await?,
                    custom => {
                        self.config
                            .drivers
                            .build_key_store(custom, &name, config)?
                            .all()
                            .await?
                    }
                };
                keys.extend(found.into_iter().map(|key| KeyInfo::of(&self.revoked(key))));
            }
        }
        Ok(keys)
    }

    /// Whether a ring has a database store to write to.
    pub fn writable(&self, ring: &str) -> bool {
        self.config
            .ring(ring)
            .is_ok_and(|config| Self::drivers(config).contains(&"database"))
    }

    /// Opens a key row: `None` (and a [`KeyIntegrityViolated`] event) when it fails its check.
    pub(crate) async fn open(&self, row: &Key) -> Option<SealingKey> {
        if let Ok(key) = self.open_row(row) {
            Some(key)
        } else {
            KeyIntegrityViolated::dispatch_for(&row.ring, &row.kid).await;
            None
        }
    }

    fn open_row(&self, row: &Key) -> Result<SealingKey, SentinelError> {
        let identity = identity_of(row);
        let (data, _) = envelope::open(&identity, &row.envelope, self.config.require_bound_label.0)?;
        Self::key_from(&self.config, &data)
    }

    pub(crate) fn key_from(config: &SentinelConfig, data: &EnvelopeData) -> Result<SealingKey, SentinelError> {
        let algorithm = Algorithm::from_value(&data.algorithm).ok_or_else(|| SentinelError::KeyIntegrity {
            ring: data.ring.clone(),
            key_id: data.key_id.clone(),
            field: "algorithm".to_owned(),
        })?;
        let material = KeyMaterial::from_encoded(algorithm, data.material.as_deref(), data.public.as_deref())?;
        let status = resolve_status(
            &data.ring,
            &data.key_id,
            &config.revoked_keys(),
            clock::now(),
            Some(KeyStatus::from_value(&data.status).unwrap_or(KeyStatus::Revoked)),
            Some(data.activates_at),
            data.signs_until,
            data.verifies_until,
            data.revoked_at,
            !material.can_sign(),
        );
        let (owner_type, owner_id) = match data.owner.as_deref().and_then(|owner| owner.rsplit_once(':')) {
            Some((kind, id)) => (Some(kind.to_owned()), Some(id.to_owned())),
            None => (None, None),
        };
        let mut key = SealingKey::new(&data.ring, &data.key_id, material, status);
        key.driver = "database";
        key.activates_at = Some(data.activates_at);
        key.signs_until = data.signs_until;
        key.verifies_until = data.verifies_until;
        key.revoked_at = data.revoked_at;
        key.label.clone_from(&data.label);
        key.owner_type = owner_type;
        key.owner_id = owner_id;
        Ok(key)
    }

    /// The connection of the key table: `SENTINEL_DB_CONNECTION`, or the application's default.
    pub(crate) fn connection(&self) -> Option<String> {
        crate::support::key_connection(self.config.connection.as_deref())
    }

    async fn database_find(&self, ring: &str, key_id: &str) -> Result<Option<SealingKey>, SentinelError> {
        let query = Key::query().filter(Key::ring.eq(ring)).filter(Key::kid.eq(key_id));
        let row = on_connection(self.connection().as_deref(), || query.first()).await?;
        Ok(match row {
            Some(row) => self.open(&row).await,
            None => None,
        })
    }

    async fn database_signing_key(&self, ring: &str) -> Result<Option<SealingKey>, SentinelError> {
        let query = Key::query()
            .filter(Key::ring.eq(ring))
            .filter(Key::status.eq(KeyStatus::Active))
            .order_by(Key::activates_at.desc())
            .order_by(Key::id.desc());
        let rows = on_connection(self.connection().as_deref(), || query.get()).await?;
        for row in rows {
            if let Some(key) = self.open(&row).await
                && key.can_sign()
            {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    async fn database_all(&self, ring: &str) -> Result<Vec<SealingKey>, SentinelError> {
        let query = Key::query()
            .filter(Key::ring.eq(ring))
            .order_by(Key::activates_at.asc())
            .order_by(Key::id.asc());
        let rows = on_connection(self.connection().as_deref(), || query.get()).await?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(key) = self.open(&row).await {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    fn writable_or_fail(&self, ring: &str) -> Result<(), SentinelError> {
        self.config.ring(ring)?;
        if self.writable(ring) {
            Ok(())
        } else {
            Err(SentinelError::ReadOnlyRing(ring.to_owned()))
        }
    }

    /// Stores a new key of `ring` in the database, sealed in its envelope.
    ///
    /// # Errors
    ///
    /// A ring without a database store, a taken key id, or a database failure.
    pub(crate) async fn insert(&self, data: EnvelopeData) -> Result<SealingKey, SentinelError> {
        self.writable_or_fail(&data.ring)?;
        let sealed = envelope::seal(&data)?;
        let (owner_type, owner_id) = owner_columns(data.owner.as_deref())?;
        let now = clock::now();
        let inserted = on_connection(self.connection().as_deref(), || {
            laravel::db::table("sentinel_keys").insert(values! {
                ring: data.ring.as_str(),
                kid: data.key_id.as_str(),
                algorithm: data.algorithm.as_str(),
                status: data.status.as_str(),
                envelope: sealed.as_str(),
                activates_at: data.activates_at,
                signs_until: data.signs_until,
                verifies_until: data.verifies_until,
                revoked_at: data.revoked_at,
                label: data.label.as_deref(),
                owner_type: owner_type.as_deref(),
                owner_id: owner_id,
                created_at: now,
                updated_at: now,
            })
        })
        .await;
        match inserted {
            Ok(_) => {}
            Err(error) if laravel::db::is_unique_violation(&error) => {
                return Err(SentinelError::KeyIdTaken {
                    ring: data.ring.clone(),
                    key_id: data.key_id.clone(),
                });
            }
            Err(error) => return Err(error.into()),
        }
        self.database_find(&data.ring, &data.key_id)
            .await?
            .ok_or_else(|| SentinelError::KeyIntegrity {
                ring: data.ring.clone(),
                key_id: data.key_id.clone(),
                field: "envelope".to_owned(),
            })
    }

    /// Changes a stored key under a row lock: its envelope is opened, changed and sealed again.
    ///
    /// # Errors
    ///
    /// An unknown key, a failing integrity check, or a database failure.
    pub(crate) async fn update(
        &self,
        ring: &str,
        key_id: &str,
        change: impl FnOnce(EnvelopeData) -> EnvelopeData + Send + 'static,
        revocation_reason: Option<String>,
    ) -> Result<SealingKey, SentinelError> {
        self.writable_or_fail(ring)?;
        let stores = self.clone();
        let (ring_name, kid) = (ring.to_owned(), key_id.to_owned());
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<SentinelError>));
        let kept = std::sync::Arc::clone(&slot);
        let outcome = on_connection(self.connection().as_deref(), || {
            laravel::db::transaction(async move |_| {
                let result = async {
                    let row = Key::query()
                        .filter(Key::ring.eq(ring_name.as_str()))
                        .filter(Key::kid.eq(kid.as_str()))
                        .lock_for_update()
                        .first()
                        .await?
                        .ok_or_else(|| SentinelError::UnknownKey {
                            ring: ring_name.clone(),
                            key_id: kid.clone(),
                        })?;
                    let (data, _) =
                        envelope::open(&identity_of(&row), &row.envelope, stores.config.require_bound_label.0)?;
                    let changed = change(data);
                    let sealed = envelope::seal(&changed)?;
                    let (owner_type, owner_id) = owner_columns(changed.owner.as_deref())?;
                    let update = Key::query().filter(Key::id.eq(row.id)).update_values(values! {
                        status: changed.status.as_str(),
                        envelope: sealed.as_str(),
                        activates_at: changed.activates_at,
                        signs_until: changed.signs_until,
                        verifies_until: changed.verifies_until,
                        revoked_at: changed.revoked_at,
                        label: changed.label.as_deref(),
                        owner_type: owner_type.as_deref(),
                        owner_id: owner_id,
                        updated_at: clock::now(),
                    });
                    update.await?;
                    if let Some(reason) = revocation_reason {
                        Key::query()
                            .filter(Key::id.eq(row.id))
                            .update()
                            .revocation_reason(Some(reason))
                            .await?;
                    }
                    Ok::<(), SentinelError>(())
                }
                .await;
                match result {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        *kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
                        Err(laravel::Error::msg("sentinel: key update rolled back"))
                    }
                }
            })
        })
        .await;
        if let Some(error) = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            return Err(error);
        }
        outcome?;
        self.database_find(ring, key_id)
            .await?
            .ok_or_else(|| SentinelError::KeyIntegrity {
                ring: ring.to_owned(),
                key_id: key_id.to_owned(),
                field: "envelope".to_owned(),
            })
    }

    /// Re-seals one stored key's envelope under the current `APP_KEY` (and `sentinel.key/2`).
    ///
    /// # Errors
    ///
    /// An unknown key or a database failure.
    pub(crate) async fn reseal(&self, ring: &str, key_id: &str, dry_run: bool) -> Result<KeyReseal, SentinelError> {
        on_connection(self.connection().as_deref(), || self.reseal_on(ring, key_id, dry_run)).await
    }

    /// Decides and writes under the row lock, in one transaction on the key connection (PHP's
    /// `DatabaseKeyStore::reseal`): a key change committed between a plain read and the write
    /// would otherwise be overwritten by an envelope sealed from the stale row.
    async fn reseal_on(&self, ring: &str, key_id: &str, dry_run: bool) -> Result<KeyReseal, SentinelError> {
        let require_bound_label = self.config.require_bound_label.0;
        let (ring_name, kid) = (ring.to_owned(), key_id.to_owned());
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<SentinelError>));
        let kept = std::sync::Arc::clone(&slot);
        let outcome = laravel::db::transaction(async move |_| {
            let result = async {
                let row = Key::query()
                    .filter(Key::ring.eq(ring_name.as_str()))
                    .filter(Key::kid.eq(kid.as_str()))
                    .lock_for_update()
                    .first()
                    .await?
                    .ok_or_else(|| SentinelError::UnknownKey {
                        ring: ring_name.clone(),
                        key_id: kid.clone(),
                    })?;
                let opened = envelope::open(&identity_of(&row), &row.envelope, false);
                let outcome = match &opened {
                    Ok((_, version)) if *version == envelope::VERSION => ResealOutcome::Current,
                    Err(_) => ResealOutcome::Failed,
                    Ok(_) if require_bound_label => ResealOutcome::Refused,
                    Ok(_) => ResealOutcome::Resealed,
                };
                if outcome == ResealOutcome::Resealed
                    && !dry_run
                    && let Ok((data, _)) = opened
                {
                    let sealed = envelope::seal(&data)?;
                    Key::query()
                        .filter(Key::id.eq(row.id))
                        .update()
                        .envelope(sealed)
                        .await?;
                }
                Ok::<(ResealOutcome, Option<String>), SentinelError>((outcome, row.label))
            }
            .await;
            result.map_err(|error| {
                *kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
                laravel::Error::msg("sentinel: key reseal rolled back")
            })
        })
        .await;
        if let Some(error) = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            return Err(error);
        }
        let (outcome, label) = outcome?;
        if outcome == ResealOutcome::Failed {
            KeyIntegrityViolated::dispatch_for(ring, key_id).await;
        }
        Ok(KeyReseal {
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
            outcome,
            label,
        })
    }
}

/// What re-sealing one key did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResealOutcome {
    /// Already `sentinel.key/2` under the current key.
    Current,
    /// Re-sealed (or would be, in a dry run).
    Resealed,
    /// Bound labels are required and the envelope is `/1`: left alone.
    Refused,
    /// The envelope doesn't open: an integrity failure.
    Failed,
}

/// One key's re-seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyReseal {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// What happened.
    pub outcome: ResealOutcome,
    /// The key's label.
    pub label: Option<String>,
}

pub(crate) fn identity_of(row: &Key) -> EnvelopeIdentity<'_> {
    EnvelopeIdentity {
        ring: &row.ring,
        key_id: &row.kid,
        algorithm: &row.algorithm,
        status: row.status.as_str(),
        activates_at: row.activates_at,
        signs_until: row.signs_until,
        verifies_until: row.verifies_until,
        revoked_at: row.revoked_at,
        owner: row
            .owner_type
            .as_ref()
            .map(|kind| format!("{kind}:{}", row.owner_id.map_or_else(String::new, |id| id.to_string()))),
        label: row.label.as_deref(),
    }
}

fn owner_columns(owner: Option<&str>) -> Result<(Option<String>, Option<crate::ActorKey>), SentinelError> {
    match owner.and_then(|owner| owner.rsplit_once(':')) {
        Some((kind, id)) => {
            let id = crate::support::actor_key(&package_toolkit_for_rust_laravel::reference::ModelRef::new(kind, id))?;
            Ok((Some(kind.to_owned()), Some(id)))
        }
        None => Ok((None, None)),
    }
}
