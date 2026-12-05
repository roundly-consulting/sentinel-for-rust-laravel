//! Key management: generate, import, rotate, retire, revoke, re-seal envelopes, and MACs.

use crypto_for_rust_laravel::codec::base64;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::data::keys::{self as input, GeneratedKey, KeyDestination, RotationResult};
use crate::enums::{Algorithm, KeyStatus};
use crate::error::SentinelError;
use crate::events::{KeyGenerated, KeyImported, KeyRetired, KeyRevoked, KeyRotated, fire};
use crate::keys::{EnvelopeData, KeyMaterial, SealingKey, codec, generate_key_id};
use crate::macs::{self, IssuedMac};
use crate::models::Key;
use crate::stores::{KeyInfo, KeyReseal, KeyStores};
use crate::support::{clock, identifiers};

const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

fn reference(model: &ModelRef) -> (String, String) {
    let id = match &model.id {
        RefKey::Int(id) => id.to_string(),
        RefKey::String(id) => id.clone(),
    };
    (model.kind.clone(), id)
}

fn owner(model: Option<&ModelRef>) -> Option<String> {
    model.map(|model| {
        let (kind, id) = reference(model);
        format!("{kind}:{id}")
    })
}

fn check_label(label: Option<&str>) -> Result<(), SentinelError> {
    if label.is_some_and(|label| label.chars().count() > 191) {
        return Err(SentinelError::InvalidLabel);
    }
    Ok(())
}

fn allowed(stores: &KeyStores, ring: &str, algorithm: Algorithm) -> Result<(), SentinelError> {
    if stores.config().ring(ring)?.allows(algorithm) {
        Ok(())
    } else {
        Err(SentinelError::AlgorithmNotAllowed {
            ring: ring.to_owned(),
            algorithm,
        })
    }
}

fn private_of(material: &KeyMaterial) -> Result<Option<String>, SentinelError> {
    Ok(material.encoded_private()?.map(|private| private.as_str().to_owned()))
}

/// `SENTINEL_` for the default ring, else `SENTINEL_<RING>_`.
fn env_prefix(ring: &str) -> String {
    if ring == "default" {
        "SENTINEL_".to_owned()
    } else {
        format!("SENTINEL_{}_", ring.to_ascii_uppercase().replace('-', "_"))
    }
}

fn env_lines(ring: &str, key_id: &str, material: &KeyMaterial, clear_public: bool) -> Result<String, SentinelError> {
    let prefix = env_prefix(ring);
    let mut lines = vec![
        format!("{prefix}KEY_ID={key_id}"),
        format!("{prefix}ALGORITHM={}", material.algorithm()),
        format!("{prefix}KEY=\"{}\"", private_of(material)?.unwrap_or_default()),
    ];
    if let Some(public) = material.encoded_public() {
        lines.push(format!("{prefix}PUBLIC_KEY=\"{public}\""));
    } else if clear_public {
        lines.push(format!("{prefix}PUBLIC_KEY="));
    }
    Ok(lines.join("\n"))
}

fn env_entry(key_id: &str, material: &KeyMaterial) -> Result<String, SentinelError> {
    let encoded = match material.encoded_public() {
        Some(public) => public,
        None => private_of(material)?.unwrap_or_default(),
    };
    Ok(format!("{key_id}|{}|{encoded}", material.algorithm()))
}

fn env_previous(ring: &str, entries: &[String]) -> String {
    let variable = if ring == "http" {
        "SENTINEL_HTTP_KEYS".to_owned()
    } else {
        format!("{}PREVIOUS_KEYS", env_prefix(ring))
    };
    format!("{variable}=\"{}\"", entries.join(","))
}

fn data(
    ring: &str,
    key_id: &str,
    material: &KeyMaterial,
    status: KeyStatus,
    activates_at: Timestamp,
) -> Result<EnvelopeData, SentinelError> {
    Ok(EnvelopeData {
        ring: ring.to_owned(),
        key_id: key_id.to_owned(),
        algorithm: material.algorithm().as_str().to_owned(),
        material: private_of(material)?,
        public: material.encoded_public(),
        status: status.as_str().to_owned(),
        activates_at: clock::truncate(activates_at),
        signs_until: None,
        verifies_until: None,
        revoked_at: None,
        owner: None,
        label: None,
    })
}

/// Generates a key: stored in the ring's database store, or printed as environment lines.
#[derive(Debug, Clone, Copy, Default)]
pub struct GenerateKey;

impl GenerateKey {
    /// Generates the key.
    ///
    /// # Errors
    ///
    /// An unknown ring, an algorithm it doesn't allow, an invalid or taken key id, an invalid
    /// label, or a ring without a database store.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        request: input::GenerateKey,
    ) -> Result<GeneratedKey, SentinelError> {
        allowed(stores, &request.ring, request.algorithm)?;
        let key_id = match request.key_id {
            Some(key_id) => key_id,
            None => generate_key_id(&request.ring)?,
        };
        if !identifiers::is_key_id(&key_id) {
            return Err(SentinelError::InvalidKeyId(request.ring));
        }
        check_label(request.label.as_deref())?;
        if stores.find(&request.ring, &key_id).await?.is_some() {
            return Err(SentinelError::KeyIdTaken {
                ring: request.ring,
                key_id,
            });
        }
        let material = KeyMaterial::generate(request.algorithm)?;
        let event = KeyGenerated {
            ring: request.ring.clone(),
            key_id: key_id.clone(),
            algorithm: request.algorithm,
        };
        if request.destination == KeyDestination::Config {
            fire(event).await;
            return Ok(GeneratedKey {
                key: KeyInfo::config(&request.ring, &key_id, request.algorithm, KeyStatus::Active, true),
                env: Some(env_lines(&request.ring, &key_id, &material, false)?),
                public: material.encoded_public(),
            });
        }
        let mut envelope = data(
            &request.ring,
            &key_id,
            &material,
            KeyStatus::Active,
            request.activates_at.unwrap_or_else(clock::now),
        )?;
        envelope.owner = owner(request.owner.as_ref());
        envelope.label = request.label;
        let key = stores.insert(envelope).await?;
        fire(event).await;
        Ok(GeneratedKey {
            key: KeyInfo::of(&key),
            env: None,
            public: material.encoded_public(),
        })
    }
}

/// Parses imported material: `base64:` material, or a PEM public key.
fn imported(algorithm: Algorithm, material: &str, allow_private: bool) -> Result<KeyMaterial, SentinelError> {
    let material = material.trim();
    let encoded = if material.starts_with(codec::PREFIX) {
        material.to_owned()
    } else if !material.starts_with("-----BEGIN ") {
        return Err(SentinelError::InvalidKeyMaterial(
            "Key material must be base64:<bytes> or a PEM block.".to_owned(),
        ));
    } else if algorithm == Algorithm::Ed25519 {
        ed25519_public(material)?
    } else {
        codec::encode(material.as_bytes())
    };
    if algorithm.is_hmac() {
        return KeyMaterial::from_encoded(algorithm, Some(&encoded), None);
    }
    let bytes = codec::decode(&encoded)?;
    let private = if algorithm == Algorithm::Ed25519 {
        bytes.len() == 64
    } else {
        bytes
            .windows(b"PRIVATE KEY".len())
            .any(|window| window == b"PRIVATE KEY")
    };
    if private && !allow_private {
        return Err(SentinelError::InvalidKeyMaterial(
            "Private key material was given where a public key is expected; import it as a signing key or give the public key.".to_owned(),
        ));
    }
    if private {
        KeyMaterial::from_encoded(algorithm, Some(&encoded), None)
    } else {
        KeyMaterial::from_encoded(algorithm, None, Some(&encoded))
    }
}

fn ed25519_public(pem: &str) -> Result<String, SentinelError> {
    let wrong = |problem: &str| {
        SentinelError::InvalidKeyMaterial(format!("The key material is not a valid [ed25519] key: {problem}."))
    };
    let body = pem
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|rest| rest.strip_suffix("-----END PUBLIC KEY-----"))
        .filter(|body| {
            body.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=') || byte.is_ascii_whitespace()
            })
        })
        .ok_or_else(|| {
            wrong("only an Ed25519 public key is accepted as PEM; import a secret key as base64:<64-byte secret key>")
        })?;
    let compact: String = body
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    let der = base64::decode(&compact)
        .map_err(|_| SentinelError::InvalidKeyMaterial("The key material is not valid base64.".to_owned()))?;
    if der.len() != 44 || !der.starts_with(ED25519_SPKI_PREFIX) {
        return Err(wrong("the PEM is not an Ed25519 public key"));
    }
    Ok(codec::encode(&der[ED25519_SPKI_PREFIX.len()..]))
}

/// Imports a key into a ring's database store.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImportKey;

impl ImportKey {
    /// Imports the key.
    ///
    /// # Errors
    ///
    /// An unknown ring, an algorithm it doesn't allow, an invalid or taken key id, an invalid
    /// label or material, or a ring without a database store.
    pub async fn execute(&self, stores: &KeyStores, request: input::ImportKey) -> Result<KeyInfo, SentinelError> {
        allowed(stores, &request.ring, request.algorithm)?;
        if !identifiers::is_key_id(&request.key_id) {
            return Err(SentinelError::InvalidKeyId(request.ring));
        }
        check_label(request.label.as_deref())?;
        if !stores.writable(&request.ring) {
            return Err(SentinelError::ReadOnlyRing(request.ring));
        }
        let material = imported(request.algorithm, &request.material, request.signing)?;
        if stores.find(&request.ring, &request.key_id).await?.is_some() {
            return Err(SentinelError::KeyIdTaken {
                ring: request.ring,
                key_id: request.key_id,
            });
        }
        let signing = request.signing && material.can_sign();
        let status = if signing {
            KeyStatus::Active
        } else {
            KeyStatus::VerifyOnly
        };
        let mut envelope = data(
            &request.ring,
            &request.key_id,
            &material,
            status,
            request.activates_at.unwrap_or_else(clock::now),
        )?;
        envelope.owner = owner(request.owner.as_ref());
        envelope.label = request.label;
        let key = stores.insert(envelope).await?;
        let actor = request.actor.as_ref().map(reference);
        fire(KeyImported {
            ring: request.ring,
            key_id: request.key_id,
            algorithm: request.algorithm,
            signing,
            actor_type: actor.as_ref().map(|(kind, _)| kind.clone()),
            actor_id: actor.map(|(_, id)| id),
        })
        .await;
        Ok(KeyInfo::of(&key))
    }
}

/// A rotation racing another key write of its ring can deadlock on MySQL's gap locks; the loser
/// retries.
const ROTATE_ATTEMPTS: u32 = 10;

/// Rotates a ring to a new signing key: a database ring stores it and ends the old signers;
/// a `config` ring gets the environment lines to paste. A custom driver's key is refused
/// ([`SentinelError::CustomKeyDriver`]): its own store rotates it.
#[derive(Debug, Clone, Copy, Default)]
pub struct RotateKey;

impl RotateKey {
    /// Rotates the ring.
    ///
    /// # Errors
    ///
    /// An unknown ring, an algorithm it doesn't allow, or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        request: input::RotateKey,
    ) -> Result<RotationResult, SentinelError> {
        let config = stores.config().ring(&request.ring)?.clone();
        let current = match stores.signing_key_from(&request.ring).await {
            Ok(found) => Some(found),
            Err(SentinelError::NoSigningKey(_)) => None,
            Err(error) => return Err(error),
        };
        let algorithm = request
            .algorithm
            .or_else(|| current.as_ref().map(|(key, _)| key.algorithm()))
            .unwrap_or(config.algorithm);
        allowed(stores, &request.ring, algorithm)?;
        // Only a config key is rotated by printing environment lines: a custom driver's key would
        // be printed as a "previous" entry (its secret) for a rotation that never happens.
        if let Some((_, driver)) = current
            .as_ref()
            .filter(|(_, driver)| driver != "database" && driver != "config")
        {
            let shown = if identifiers::is_driver_name(driver) {
                driver.as_str()
            } else {
                "(invalid)"
            };
            return Err(SentinelError::CustomKeyDriver {
                ring: request.ring.clone(),
                driver: shown.to_owned(),
            });
        }
        let in_database = current
            .as_ref()
            .map_or_else(|| stores.writable(&request.ring), |(_, driver)| driver == "database");
        let result = if in_database {
            Self::database(stores, &request, algorithm).await?
        } else {
            Self::config(
                &request.ring,
                config.previous.expose(),
                algorithm,
                current.as_ref().map(|(key, _)| key),
            )?
        };
        fire(KeyRotated {
            ring: request.ring.clone(),
            key_id: result.current.key_id.clone(),
            algorithm,
            previous_key_id: result.previous.as_ref().map(|key| key.key_id.clone()),
        })
        .await;
        Ok(result)
    }

    /// Under the ring's lock, in one transaction on the key connection: the new key is stored and
    /// every older key of the ring that could still sign stops signing when it activates. A
    /// concurrent rotation waits for the lock and then ends this one's key too, so one key signs
    /// at a time, also when the ring had no key to lock yet (PHP's `RingLock::transaction`).
    async fn database(
        stores: &KeyStores,
        request: &input::RotateKey,
        algorithm: Algorithm,
    ) -> Result<RotationResult, SentinelError> {
        let name = stores.connection();
        let connection = match name.as_deref() {
            Some(name) => laravel::db::connection(name)?,
            None => laravel::db::manager().default_connection()?,
        };
        let ring = request.ring.clone();
        crate::support::on_connection(name.as_deref(), || {
            ring_lock::transaction(&connection, &ring, ROTATE_ATTEMPTS, async || {
                Self::locked(stores, request, algorithm).await
            })
        })
        .await
    }

    async fn locked(
        stores: &KeyStores,
        request: &input::RotateKey,
        algorithm: Algorithm,
    ) -> Result<RotationResult, SentinelError> {
        let activates_at = clock::truncate(request.activates_at.unwrap_or_else(clock::now));
        let signers = Self::lock_signers(&request.ring, activates_at).await?;
        let current = match stores.signing_key(&request.ring).await {
            Ok(key) => Some(key),
            Err(SentinelError::NoSigningKey(_)) => None,
            Err(error) => return Err(error),
        };
        let material = KeyMaterial::generate(algorithm)?;
        let key_id = generate_key_id(&request.ring)?;
        let new = stores
            .insert(data(
                &request.ring,
                &key_id,
                &material,
                KeyStatus::Active,
                activates_at,
            )?)
            .await?;
        for signer in signers {
            stores
                .update(
                    &request.ring,
                    &signer,
                    move |mut data| {
                        data.signs_until = Some(activates_at);
                        data
                    },
                    None,
                )
                .await?;
        }
        let previous = match current {
            Some(key) => stores.find(&request.ring, &key.key_id).await?,
            None => None,
        };
        Ok(RotationResult {
            current: KeyInfo::of(&new),
            previous: previous.as_ref().map(KeyInfo::of),
            env: None,
        })
    }

    /// Locks the ring's keys that may sign past `at`. Waiting for a row lock can end after
    /// another key write committed a key this read could not see yet: lock again until two reads
    /// agree (PHP's `lockSigners`).
    async fn lock_signers(ring: &str, at: Timestamp) -> Result<Vec<String>, SentinelError> {
        let mut locked: Option<Vec<String>> = None;
        loop {
            let read: Vec<String> = Key::query()
                .filter(Key::ring.eq(ring))
                .filter(Key::status.eq(KeyStatus::Active))
                .filter(Key::signs_until.is_null() | Key::signs_until.gt(at))
                .order_by(Key::id.asc())
                .lock_for_update()
                .get()
                .await?
                .into_iter()
                .map(|key| key.kid)
                .collect();
            if locked.as_ref() == Some(&read) {
                return Ok(read);
            }
            locked = Some(read);
        }
    }

    fn config(
        ring: &str,
        previous: &str,
        algorithm: Algorithm,
        current: Option<&SealingKey>,
    ) -> Result<RotationResult, SentinelError> {
        let key_id = generate_key_id(ring)?;
        let material = KeyMaterial::generate(algorithm)?;
        let mut entries = identifiers::csv(previous);
        if let Some(current) = current {
            entries.push(env_entry(&current.key_id, current.material())?);
        }
        let clear_public = current.is_some_and(|key| key.material().encoded_public().is_some());
        Ok(RotationResult {
            current: KeyInfo::config(ring, &key_id, algorithm, KeyStatus::Active, true),
            previous: current
                .map(|key| KeyInfo::config(ring, &key.key_id, key.algorithm(), KeyStatus::VerifyOnly, false)),
            env: Some(format!(
                "{}\n{}",
                env_lines(ring, &key_id, &material, clear_public)?,
                env_previous(ring, &entries)
            )),
        })
    }
}

async fn stored(stores: &KeyStores, ring: &str, key_id: &str) -> Result<SealingKey, SentinelError> {
    stores.config().ring(ring)?;
    let key = stores
        .find(ring, key_id)
        .await?
        .ok_or_else(|| SentinelError::UnknownKey {
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
        })?;
    if key.driver != "database" {
        return Err(SentinelError::ReadOnlyRing(ring.to_owned()));
    }
    Ok(key)
}

/// Retires a stored key: it verifies history only.
#[derive(Debug, Clone, Copy, Default)]
pub struct RetireKey;

impl RetireKey {
    /// Retires the key.
    ///
    /// # Errors
    ///
    /// An unknown ring or key, or a key that isn't stored in the database.
    pub async fn execute(&self, stores: &KeyStores, ring: &str, key_id: &str) -> Result<KeyInfo, SentinelError> {
        stored(stores, ring, key_id).await?;
        let now = clock::now();
        let retired = stores
            .update(
                ring,
                key_id,
                move |mut data| {
                    KeyStatus::Retired.as_str().clone_into(&mut data.status);
                    data.verifies_until = Some(data.verifies_until.filter(|until| *until < now).unwrap_or(now));
                    data
                },
                None,
            )
            .await?;
        fire(KeyRetired {
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
            algorithm: retired.algorithm(),
        })
        .await;
        Ok(KeyInfo::of(&retired))
    }
}

/// Revokes a stored key: it is never trusted again.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeKey;

impl RevokeKey {
    /// Revokes the key.
    ///
    /// # Errors
    ///
    /// No reason, an unknown ring or key, or a key that isn't stored in the database.
    pub async fn execute(&self, stores: &KeyStores, request: input::RevokeKey) -> Result<KeyInfo, SentinelError> {
        let reason = request.reason.trim().to_owned();
        if reason.is_empty() || reason.chars().count() > 1000 {
            return Err(SentinelError::ReasonRequired);
        }
        stored(stores, &request.ring, &request.key_id).await?;
        let now = clock::now();
        let revoked = stores
            .update(
                &request.ring,
                &request.key_id,
                move |mut data| {
                    KeyStatus::Revoked.as_str().clone_into(&mut data.status);
                    data.revoked_at = Some(data.revoked_at.unwrap_or(now));
                    data
                },
                Some(reason.clone()),
            )
            .await?;
        let actor = request.actor.as_ref().map(reference);
        fire(KeyRevoked {
            ring: request.ring,
            key_id: request.key_id,
            algorithm: revoked.algorithm(),
            reason,
            actor_type: actor.as_ref().map(|(kind, _)| kind.clone()),
            actor_id: actor.map(|(_, id)| id),
        })
        .await;
        Ok(KeyInfo::of(&revoked))
    }
}

/// Re-seals stored key envelopes under the current `APP_KEY` and `sentinel.key/2`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResealKeyEnvelopes;

impl ResealKeyEnvelopes {
    /// Re-seals every stored key of `ring` (or of every ring with a database store).
    ///
    /// # Errors
    ///
    /// An unknown ring or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        ring: Option<&str>,
        dry_run: bool,
    ) -> Result<Vec<KeyReseal>, SentinelError> {
        let rings: Vec<String> = match ring {
            Some(ring) => {
                stores.config().ring(ring)?;
                vec![ring.to_owned()]
            }
            None => stores
                .config()
                .rings
                .0
                .keys()
                .filter(|name| stores.writable(name))
                .cloned()
                .collect(),
        };
        let mut results = Vec::new();
        for name in rings {
            let query = Key::query().filter(Key::ring.eq(name.as_str())).order_by(Key::id.asc());
            let key_ids: Vec<String> = crate::support::on_connection(stores.connection().as_deref(), || query.get())
                .await?
                .into_iter()
                .map(|key| key.kid)
                .collect();
            for key_id in key_ids {
                results.push(stores.reseal(&name, &key_id, dry_run).await?);
            }
        }
        Ok(results)
    }
}

/// MACs bytes with a ring's signing key.
#[derive(Debug, Clone, Copy, Default)]
pub struct ComputeMac;

impl ComputeMac {
    /// The MAC.
    ///
    /// # Errors
    ///
    /// See [`macs::mac`].
    pub async fn execute(&self, stores: &KeyStores, ring: &str, message: &[u8]) -> Result<IssuedMac, SentinelError> {
        macs::mac(stores, ring, message).await
    }
}

/// Verifies a MAC made with one of a ring's keys.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyMac;

impl VerifyMac {
    /// The key that made the MAC.
    ///
    /// # Errors
    ///
    /// See [`macs::verify_mac`].
    pub async fn execute(
        &self,
        stores: &KeyStores,
        ring: &str,
        key_id: &str,
        message: &[u8],
        mac: &str,
    ) -> Result<KeyInfo, SentinelError> {
        macs::verify_mac(stores, ring, key_id, message, mac).await
    }
}

/// One rotation of a key ring at a time, across processes (PHP's `RingLock`). A rotation locks
/// the rows of the ring's keys that could still sign; an empty ring has no rows to lock, so two
/// first rotations could each store a key that signs. The lock is per ring, on the database that
/// stores its keys, and needs no table of its own:
///
/// - PostgreSQL: a transaction-level advisory lock, the transaction's first statement after
///   `SET TRANSACTION ISOLATION LEVEL READ COMMITTED` (the root transaction only), released at
///   commit or rollback. The key is the PHP twin's, so both twins exclude each other.
/// - MySQL / MariaDB: a named lock (`GET_LOCK`), the PHP twin's name, taken as the transaction's
///   first statement and released as its last. A pooled session can't hold it past the commit;
///   until the commit the locking reads of the signers keep a racing rotation waiting.
/// - SQLite: none needed: one writer at a time.
mod ring_lock {
    use laravel::db::{AnyConnection, Driver};

    use crate::error::SentinelError;

    /// The high half of every PostgreSQL advisory lock key Sentinel takes ("SENT").
    const NAMESPACE: i64 = 0x5345_4E54;

    /// Runs `work` in a transaction on `connection`, holding the ring's lock throughout.
    pub(super) async fn transaction<T, F>(
        connection: &AnyConnection,
        ring: &str,
        attempts: u32,
        work: F,
    ) -> Result<T, SentinelError>
    where
        F: AsyncFnOnce() -> Result<T, SentinelError> + Clone,
    {
        let driver = connection.driver();
        let ring = ring.to_owned();
        connection
            .transaction_with_attempts(attempts, async move |tx| match driver {
                Driver::Postgres => {
                    if tx.level() == 1 {
                        tx.query("set transaction isolation level read committed")
                            .statement()
                            .await?;
                    }
                    tx.query("select pg_advisory_xact_lock(cast($1 as bigint))")
                        .bind(advisory_key(&ring))
                        .statement()
                        .await?;
                    work().await.map_err(SentinelError::into_framework)
                }
                Driver::MySql | Driver::MariaDb => {
                    let database: Option<String> = tx.query("select database()").scalar().await?;
                    let name = lock_name(database.as_deref().unwrap_or_default(), &ring);
                    let acquired: Option<i64> = tx
                        .query("select get_lock(?, @@innodb_lock_wait_timeout)")
                        .bind(name.as_str())
                        .scalar()
                        .await?;
                    if acquired != Some(1) {
                        return Err(SentinelError::RingBusy(ring.clone()).into_framework());
                    }
                    let outcome = work().await.map_err(SentinelError::into_framework);
                    tx.query("select release_lock(?)")
                        .bind(name.as_str())
                        .statement()
                        .await?;
                    outcome
                }
                Driver::Sqlite => work().await.map_err(SentinelError::into_framework),
            })
            .await
            .map_err(SentinelError::lift)
    }

    /// The ring's PostgreSQL advisory lock key: Sentinel's namespace over the ring's CRC-32 (a
    /// collision only makes two rings wait for each other).
    pub(crate) fn advisory_key(ring: &str) -> i64 {
        (NAMESPACE << 32) | i64::from(crc32(ring.as_bytes()))
    }

    /// The ring's MySQL lock name: named locks are server-wide, so the database name keeps two
    /// applications' rings of one name apart.
    pub(crate) fn lock_name(database: &str, ring: &str) -> String {
        format!("sentinel:keys:{}", crc32(format!("{database}\0{ring}").as_bytes()))
    }

    /// CRC-32 (IEEE), PHP's `crc32()`.
    pub(crate) fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0_u32;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn keys_and_names_match_the_php_twin() {
            assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
            // PHP: RingLock::advisoryKey('default') and RingLock's lock name for database `app`.
            assert_eq!(advisory_key("default"), 6_000_288_205_039_861_983);
            assert_eq!(lock_name("app", "default"), "sentinel:keys:2181390840");
        }
    }
}
