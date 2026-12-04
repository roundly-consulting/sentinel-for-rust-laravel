//! Key stores: `config` (env), `database` (sealed envelopes) and `chain` (both, in order), with the
//! revocation list applied on top (PHP's `KeyStoreManager` and its stores).

use laravel::time::Timestamp;
use serde::Serialize;

use crate::config::{RingConfig, SentinelConfig};
use crate::enums::{Algorithm, KeyStatus};
use crate::error::SentinelError;
use crate::events::KeyIntegrityViolated;
use crate::keys::{EnvelopeData, EnvelopeIdentity, KeyMaterial, SealingKey, codec, envelope, resolve_status};
use crate::models::Key;
use crate::support::{clock, identifiers};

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
                _ => self.database_find(ring, key_id).await?,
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
                _ => self.database_signing_key(ring).await?,
            };
            if let Some(key) = candidate
                && !revoked.contains(&format!("{}:{}", key.ring, key.key_id))
            {
                return Ok(key);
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
                    _ => self.database_all(&name).await?,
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
        match self.open_row(row) {
            Ok(key) => Some(key),
            Err(_) => {
                KeyIntegrityViolated::dispatch_for(&row.ring, &row.kid).await;
                None
            }
        }
    }

    fn open_row(&self, row: &Key) -> Result<SealingKey, SentinelError> {
        let owner = row
            .owner_type
            .as_ref()
            .map(|kind| format!("{kind}:{}", row.owner_id.map_or_else(String::new, |id| id.to_string())));
        let identity = EnvelopeIdentity {
            ring: &row.ring,
            key_id: &row.kid,
            algorithm: &row.algorithm,
            status: row.status.as_str(),
            activates_at: row.activates_at,
            signs_until: row.signs_until,
            verifies_until: row.verifies_until,
            revoked_at: row.revoked_at,
            owner,
            label: row.label.as_deref(),
        };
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

    async fn database_find(&self, ring: &str, key_id: &str) -> Result<Option<SealingKey>, SentinelError> {
        let row = Key::query()
            .filter(Key::ring.eq(ring))
            .filter(Key::kid.eq(key_id))
            .first()
            .await?;
        Ok(match row {
            Some(row) => self.open(&row).await,
            None => None,
        })
    }

    async fn database_signing_key(&self, ring: &str) -> Result<Option<SealingKey>, SentinelError> {
        let rows = Key::query()
            .filter(Key::ring.eq(ring))
            .filter(Key::status.eq(KeyStatus::Active))
            .order_by(Key::activates_at.desc())
            .order_by(Key::id.desc())
            .get()
            .await?;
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
        let rows = Key::query()
            .filter(Key::ring.eq(ring))
            .order_by(Key::activates_at.asc())
            .order_by(Key::id.asc())
            .get()
            .await?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(key) = self.open(&row).await {
                keys.push(key);
            }
        }
        Ok(keys)
    }
}
