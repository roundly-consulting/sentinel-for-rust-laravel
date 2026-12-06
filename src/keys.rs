//! Key material, HKDF subkeys, signing and verifying by purpose, the storage cipher and key
//! envelopes (PHP's `RoundlyConsulting\Sentinel\Keys`).

use std::fmt;

use crypto_for_rust_laravel::aead::Aes256Gcm;
use crypto_for_rust_laravel::codec::{base64, base64url};
use crypto_for_rust_laravel::hash::{HashAlgorithm, Hkdf, Hmac};
use crypto_for_rust_laravel::random;
use crypto_for_rust_laravel::signature::keys::{EcKey, HmacSecret, OkpKey};
use crypto_for_rust_laravel::signature::{EdDsa, Es, Signer, Verifier};
use laravel::time::Timestamp;
use zeroize::Zeroizing;

use crate::canonical::{Jv, encode};
use crate::enums::{Algorithm, KeyStatus, Purpose};
use crate::error::SentinelError;
use crate::support::clock;

/// The HKDF salt of every Sentinel subkey.
pub const HKDF_SALT: &str = "sentinel.hkdf/1";

/// HKDF with Sentinel's salt.
///
/// # Errors
///
/// Empty key material or an impossible length.
pub fn hkdf(hash: HashAlgorithm, ikm: &[u8], length: usize, info: &str) -> Result<Vec<u8>, SentinelError> {
    if ikm.is_empty() || length < 1 {
        return Err(SentinelError::wrong_type(
            Algorithm::HmacSha256,
            "the input keying material is empty",
        ));
    }
    Ok(Hkdf::new(hash).derive(ikm, length, info.as_bytes(), HKDF_SALT.as_bytes())?)
}

/// `sentinel/1/seal\0{ring}\0{kid}\0{alg}`.
pub fn seal_info(ring: &str, key_id: &str, algorithm: Algorithm) -> String {
    format!("sentinel/1/seal\0{ring}\0{key_id}\0{algorithm}")
}

/// `sentinel/1/ledger\0{ring}\0{kid}\0{alg}`.
pub fn ledger_info(ring: &str, key_id: &str, algorithm: Algorithm) -> String {
    format!("sentinel/1/ledger\0{ring}\0{key_id}\0{algorithm}")
}

/// `sentinel/1/field\0{ring}\0{kid}`.
pub fn field_info(ring: &str, key_id: &str) -> String {
    format!("sentinel/1/field\0{ring}\0{key_id}")
}

/// `sentinel/1/storage\0{purpose}`.
pub fn storage_info(purpose: &str) -> String {
    format!("sentinel/1/storage\0{purpose}")
}

/// `base64:` + standard base64, the only accepted encoding of key material.
pub mod codec {
    use super::{SentinelError, base64};

    /// The prefix.
    pub const PREFIX: &str = "base64:";

    /// Decodes `base64:…`.
    ///
    /// # Errors
    ///
    /// Material without the prefix, or that isn't canonical padded base64.
    pub fn decode(encoded: &str) -> Result<Vec<u8>, SentinelError> {
        let Some(body) = encoded.strip_prefix(PREFIX) else {
            return Err(SentinelError::InvalidKeyMaterial(
                "Key material must be encoded as \"base64:<standard base64>\"; raw strings (passphrases) are refused."
                    .to_owned(),
            ));
        };
        base64::decode(body).map_err(|_| {
            SentinelError::InvalidKeyMaterial(
                "Key material after \"base64:\" is not canonical, padded standard base64.".to_owned(),
            )
        })
    }

    /// Encodes bytes as `base64:…`.
    pub fn encode(bytes: &[u8]) -> String {
        format!("{PREFIX}{}", base64::encode(bytes))
    }
}

#[derive(Clone)]
enum Inner {
    Hmac(HmacSecret),
    Okp(OkpKey),
    Ec(EcKey),
}

/// Key material for one algorithm. Never prints, serializes or compares its secret.
#[derive(Clone)]
pub struct KeyMaterial {
    algorithm: Algorithm,
    inner: Inner,
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyMaterial")
            .field("algorithm", &self.algorithm)
            .field("material", &"[redacted]")
            .finish_non_exhaustive()
    }
}

const HMAC_MIN_BYTES: usize = 32;
const HMAC_MAX_BYTES: usize = 1024;

impl KeyMaterial {
    /// Material from its `base64:` encodings (private, public, or both).
    ///
    /// # Errors
    ///
    /// Material that isn't a valid key of `algorithm` (PHP's messages).
    pub fn from_encoded(
        algorithm: Algorithm,
        private: Option<&str>,
        public: Option<&str>,
    ) -> Result<Self, SentinelError> {
        if private.is_none() && public.is_none() {
            return Err(SentinelError::wrong_type(algorithm, "no material was given"));
        }
        let private = private.map(codec::decode).transpose()?.map(Zeroizing::new);
        let public = public.map(codec::decode).transpose()?;
        Self::from_bytes(algorithm, private.as_deref().map(Vec::as_slice), public.as_deref())
    }

    /// Fresh random material.
    ///
    /// # Errors
    ///
    /// The system random source failed.
    pub fn generate(algorithm: Algorithm) -> Result<Self, SentinelError> {
        let inner = match algorithm {
            Algorithm::HmacSha256 | Algorithm::HmacSha384 | Algorithm::HmacSha512 => {
                Inner::Hmac(HmacSecret::generate(algorithm.hash_length())?)
            }
            Algorithm::Ed25519 => Inner::Okp(OkpKey::generate()?),
            Algorithm::EcdsaP256Sha256 => Inner::Ec(EcKey::generate("P-256")?),
            Algorithm::EcdsaP384Sha384 => Inner::Ec(EcKey::generate("P-384")?),
        };
        Ok(Self { algorithm, inner })
    }

    fn from_bytes(algorithm: Algorithm, private: Option<&[u8]>, public: Option<&[u8]>) -> Result<Self, SentinelError> {
        let inner = match algorithm {
            Algorithm::HmacSha256 | Algorithm::HmacSha384 | Algorithm::HmacSha512 => {
                let (Some(secret), None) = (private, public) else {
                    return Err(SentinelError::wrong_type(
                        algorithm,
                        "an HMAC key is a single secret with no public half",
                    ));
                };
                if secret.len() < HMAC_MIN_BYTES {
                    return Err(SentinelError::InvalidKeyMaterial(format!(
                        "The {algorithm} key material must be at least {HMAC_MIN_BYTES} random bytes."
                    )));
                }
                if secret.len() > HMAC_MAX_BYTES {
                    return Err(SentinelError::InvalidKeyMaterial(format!(
                        "The {algorithm} key material must be at most {HMAC_MAX_BYTES} bytes."
                    )));
                }
                Inner::Hmac(HmacSecret::from_bytes(secret).map_err(|_| {
                    if secret.iter().all(|byte| *byte == secret[0]) {
                        SentinelError::InvalidKeyMaterial(format!(
                            "The {algorithm} secret is a single repeated byte; generate it with `sentinel:key:generate`."
                        ))
                    } else {
                        SentinelError::wrong_type(algorithm, "public-key material cannot be an HMAC secret")
                    }
                })?)
            }
            Algorithm::Ed25519 => {
                let key = match private {
                    Some(secret) => OkpKey::from_secret_key(secret).map_err(|_| {
                        SentinelError::wrong_type(
                            algorithm,
                            if secret.len() == 64 {
                                "the secret key does not embed its own public key"
                            } else {
                                "the secret key must be the 64-byte libsodium secret key"
                            },
                        )
                    })?,
                    None => OkpKey::ed25519(public.unwrap_or_default())
                        .map_err(|_| SentinelError::wrong_type(algorithm, "the public key must be 32 bytes"))?,
                };
                if let (Some(_), Some(public)) = (private, public)
                    && public != key.public_key().as_slice()
                {
                    return Err(SentinelError::wrong_type(
                        algorithm,
                        "the public key does not belong to the secret key",
                    ));
                }
                Inner::Okp(key)
            }
            Algorithm::EcdsaP256Sha256 | Algorithm::EcdsaP384Sha384 => {
                let refused = || SentinelError::wrong_type(algorithm, "expected PEM text of a P-256 or P-384 EC key");
                let key = match private {
                    Some(pem) => EcKey::private(pem).map_err(|_| refused())?,
                    None => EcKey::public(public.unwrap_or_default()).map_err(|_| refused())?,
                };
                let expected = if algorithm == Algorithm::EcdsaP256Sha256 {
                    "ES256"
                } else {
                    "ES384"
                };
                if key.algorithm().as_str() != expected {
                    return Err(SentinelError::InvalidKeyMaterial(format!(
                        "The EC key's curve does not match {algorithm}."
                    )));
                }
                if let (Some(_), Some(public)) = (private, public) {
                    let public = EcKey::public(public).map_err(|_| refused())?;
                    if public.public_pem() != key.public_pem() {
                        return Err(SentinelError::wrong_type(
                            algorithm,
                            "the public key does not belong to the private key",
                        ));
                    }
                }
                Inner::Ec(key)
            }
        };
        Ok(Self { algorithm, inner })
    }

    /// The algorithm.
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Whether the material can sign (holds a secret or private half).
    pub fn can_sign(&self) -> bool {
        match &self.inner {
            Inner::Hmac(_) => true,
            Inner::Okp(key) => key.is_private(),
            Inner::Ec(key) => key.is_private(),
        }
    }

    /// The HMAC root secret.
    fn hmac_root(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Hmac(secret) => Some(secret.expose()),
            _ => None,
        }
    }

    /// The private half, `base64:` encoded (the HMAC secret, the 64-byte Ed25519 secret key, the
    /// EC private key PEM).
    ///
    /// # Errors
    ///
    /// The EC key can't be written as PEM.
    pub fn encoded_private(&self) -> Result<Option<Zeroizing<String>>, SentinelError> {
        Ok(match &self.inner {
            Inner::Hmac(secret) => Some(Zeroizing::new(codec::encode(secret.expose()))),
            Inner::Okp(key) => key.secret_key().map(|secret| Zeroizing::new(codec::encode(secret))),
            Inner::Ec(key) if key.is_private() => Some(Zeroizing::new(codec::encode(key.private_pem()?.as_bytes()))),
            Inner::Ec(_) => None,
        })
    }

    /// The public half, `base64:` encoded (none for HMAC).
    pub fn encoded_public(&self) -> Option<String> {
        match &self.inner {
            Inner::Hmac(_) => None,
            Inner::Okp(key) => Some(codec::encode(key.public_key())),
            Inner::Ec(key) => Some(codec::encode(key.public_pem().as_bytes())),
        }
    }
}

/// A key of a ring, with its status.
#[derive(Clone)]
pub struct SealingKey {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    material: KeyMaterial,
    /// Its status now.
    pub status: KeyStatus,
    /// The driver it came from (`config`, `database`).
    pub driver: &'static str,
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

impl fmt::Debug for SealingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealingKey")
            .field("ring", &self.ring)
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm())
            .field("status", &self.status)
            .field("driver", &self.driver)
            .field("material", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl SealingKey {
    /// A key with only the identity fields set.
    pub fn new(ring: impl Into<String>, key_id: impl Into<String>, material: KeyMaterial, status: KeyStatus) -> Self {
        Self {
            ring: ring.into(),
            key_id: key_id.into(),
            material,
            status,
            driver: "config",
            activates_at: None,
            signs_until: None,
            verifies_until: None,
            revoked_at: None,
            label: None,
            owner_type: None,
            owner_id: None,
        }
    }

    /// The algorithm.
    pub const fn algorithm(&self) -> Algorithm {
        self.material.algorithm
    }

    /// The material.
    pub const fn material(&self) -> &KeyMaterial {
        &self.material
    }

    /// Whether it signs now.
    pub fn can_sign(&self) -> bool {
        self.status.can_sign() && self.material.can_sign()
    }

    /// Whether it verifies now.
    pub const fn can_verify(&self) -> bool {
        self.status.can_verify()
    }

    /// The same key in another status.
    #[must_use]
    pub fn with_status(mut self, status: KeyStatus) -> Self {
        self.status = status;
        self
    }
}

/// Signs and verifies with a key, for a purpose (PHP's `Signers`).
pub mod signers {
    use super::{
        Algorithm, EdDsa, Es, Hmac, Inner, Purpose, SealingKey, SentinelError, Signer, Verifier, hkdf, ledger_info,
        seal_info,
    };

    fn subkey(key: &SealingKey, purpose: Purpose) -> Result<Vec<u8>, SentinelError> {
        let algorithm = key.algorithm();
        let root = key
            .material
            .hmac_root()
            .ok_or_else(|| SentinelError::wrong_type(algorithm, "the key has no HMAC secret"))?;
        // RFC 9421 peers and raw-MAC peers MAC with the shared secret itself.
        match purpose {
            Purpose::Http | Purpose::Mac => Ok(root.to_vec()),
            Purpose::Seal => hkdf(
                algorithm.hash(),
                root,
                algorithm.hash_length(),
                &seal_info(&key.ring, &key.key_id, algorithm),
            ),
            Purpose::Ledger => hkdf(
                algorithm.hash(),
                root,
                algorithm.hash_length(),
                &ledger_info(&key.ring, &key.key_id, algorithm),
            ),
        }
    }

    /// Signs `message` (a MAC, or an Ed25519/ECDSA signature in raw `r‖s` form).
    ///
    /// # Errors
    ///
    /// A public-only key, or a failing signer.
    pub fn sign(key: &SealingKey, purpose: Purpose, message: &[u8]) -> Result<Vec<u8>, SentinelError> {
        if !key.material.can_sign() {
            return Err(SentinelError::InvalidKeyMaterial(format!(
                "The key [{}:{}] holds only public material and cannot sign.",
                key.ring, key.key_id
            )));
        }
        match &key.material.inner {
            Inner::Hmac(_) => Ok(Hmac::new(key.algorithm().hash()).sign(message, subkey(key, purpose)?)?),
            Inner::Okp(okp) => Ok(EdDsa::new(okp.clone()).sign(message)?),
            Inner::Ec(ec) => Ok(Es::new(ec.clone()).sign(message)?),
        }
    }

    /// Verifies `signature` over `message` (constant-time for MACs).
    pub fn verify(key: &SealingKey, purpose: Purpose, message: &[u8], signature: &[u8]) -> bool {
        match &key.material.inner {
            Inner::Hmac(_) => subkey(key, purpose)
                .is_ok_and(|subkey| Hmac::new(key.algorithm().hash()).verify(message, signature, subkey)),
            Inner::Okp(okp) => EdDsa::new(okp.clone()).verify(message, signature),
            Inner::Ec(ec) => Es::new(ec.clone()).verify(message, signature),
        }
    }

    /// The root HMAC secret, for field tags.
    pub fn hmac_root(key: &SealingKey) -> Option<&[u8]> {
        key.material.hmac_root()
    }

    /// A MAC with a caller-held secret (no HKDF).
    ///
    /// # Errors
    ///
    /// A non-HMAC algorithm or an empty secret.
    pub fn mac_with_secret(algorithm: Algorithm, message: &[u8], secret: &[u8]) -> Result<Vec<u8>, SentinelError> {
        if !algorithm.is_hmac() {
            return Err(SentinelError::InvalidMacSecret(crate::lang::macs_not_hmac(algorithm)));
        }
        if secret.is_empty() {
            return Err(SentinelError::InvalidMacSecret(crate::lang::line(
                "messages.macs.empty_secret",
                &[],
            )));
        }
        Ok(Hmac::new(algorithm.hash()).sign(message, secret)?)
    }
}

/// `<ring>-<Ymd>-<6 [a-z0-9]>`, or `k-<Ymd>-<6>` when that's longer than 64 characters.
///
/// # Errors
///
/// The system random source failed.
pub fn generate_key_id(ring: &str) -> Result<String, SentinelError> {
    let suffix = format!(
        "{}-{}",
        clock::now().strftime("%Y%m%d"),
        random::from_alphabet("abcdefghijklmnopqrstuvwxyz0123456789", 6)?
    );
    let key_id = format!("{ring}-{suffix}");
    Ok(if key_id.len() <= 64 {
        key_id
    } else {
        format!("k-{suffix}")
    })
}

/// AES-256-GCM under a key derived from `APP_KEY` (and its previous keys, for reading), with the
/// `sentinel:aes-256-gcm:` prefix (PHP's `StorageCipher`).
pub mod cipher {
    use super::{Aes256Gcm, HashAlgorithm, SentinelError, Zeroizing, base64, base64url, hkdf, storage_info};

    /// The purpose of key envelopes.
    pub const KEY_ENVELOPE: &str = "key-envelope";
    /// The purpose of stored idempotent responses.
    pub const IDEMPOTENT_RESPONSE: &str = "idempotent-response";
    const PREFIX: &str = "sentinel:aes-256-gcm:";

    fn bytes(app_key: &str) -> Vec<u8> {
        app_key
            .strip_prefix("base64:")
            .and_then(|body| base64::decode(body).ok())
            .unwrap_or_else(|| app_key.as_bytes().to_vec())
    }

    fn keys(purpose: &str) -> Result<Vec<Zeroizing<Vec<u8>>>, SentinelError> {
        package_toolkit_for_rust_laravel::app::ensure_running("Sentinel's APP_KEY envelopes")?;
        let config = laravel::config();
        let current = config
            .app
            .key
            .as_deref()
            .filter(|key| !key.is_empty())
            .ok_or(SentinelError::MissingAppKey)?;
        let mut keys = vec![derive(current, purpose)?];
        for previous in &config.app.previous_keys {
            if !previous.is_empty() {
                keys.push(derive(previous, purpose)?);
            }
        }
        Ok(keys)
    }

    fn derive(app_key: &str, purpose: &str) -> Result<Zeroizing<Vec<u8>>, SentinelError> {
        Ok(Zeroizing::new(hkdf(
            HashAlgorithm::Sha256,
            &bytes(app_key),
            Aes256Gcm::KEY_BYTES,
            &storage_info(purpose),
        )?))
    }

    /// Encrypts `plaintext` under the current `APP_KEY`, bound to `associated_data`.
    ///
    /// # Errors
    ///
    /// No `APP_KEY`.
    pub fn encrypt(purpose: &str, plaintext: &[u8], associated_data: &[u8]) -> Result<String, SentinelError> {
        let keys = keys(purpose)?;
        let key = keys.first().ok_or(SentinelError::MissingAppKey)?;
        let sealed = Aes256Gcm.seal(key, plaintext, associated_data)?;
        Ok(format!("{PREFIX}{}", base64url::encode(sealed)))
    }

    /// Decrypts a payload with the current or a previous `APP_KEY`; `None` when none opens it.
    ///
    /// # Errors
    ///
    /// No `APP_KEY`.
    pub fn decrypt(purpose: &str, payload: &str, associated_data: &[u8]) -> Result<Option<Vec<u8>>, SentinelError> {
        let Some(body) = payload.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        let Ok(sealed) = base64url::decode(body) else {
            return Ok(None);
        };
        for key in keys(purpose)? {
            if let Ok(plaintext) = Aes256Gcm.open(&key, &sealed, associated_data) {
                return Ok(Some(plaintext));
            }
        }
        Ok(None)
    }
}

/// A key envelope's contents (PHP's `EnvelopeData`).
#[derive(Clone, PartialEq, Eq)]
pub struct EnvelopeData {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm value.
    pub algorithm: String,
    /// The private material (`base64:`).
    pub material: Option<String>,
    /// The public material (`base64:`).
    pub public: Option<String>,
    /// The stored status.
    pub status: String,
    /// When it activates.
    pub activates_at: Timestamp,
    /// When it stops signing.
    pub signs_until: Option<Timestamp>,
    /// When it stops verifying.
    pub verifies_until: Option<Timestamp>,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// `<morph type>:<key>` of its owner.
    pub owner: Option<String>,
    /// Its label.
    pub label: Option<String>,
}

impl fmt::Debug for EnvelopeData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvelopeData")
            .field("ring", &self.ring)
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm)
            .field("material", &"[redacted]")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The identity columns of a key row, as the envelope binds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeIdentity<'a> {
    /// The ring.
    pub ring: &'a str,
    /// The key id.
    pub key_id: &'a str,
    /// The algorithm value.
    pub algorithm: &'a str,
    /// The status value.
    pub status: &'a str,
    /// When it activates.
    pub activates_at: Timestamp,
    /// When it stops signing.
    pub signs_until: Option<Timestamp>,
    /// When it stops verifying.
    pub verifies_until: Option<Timestamp>,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// `<morph type>:<key>`.
    pub owner: Option<String>,
    /// The label.
    pub label: Option<&'a str>,
}

/// Key envelopes `sentinel.key/2` (and reading legacy `sentinel.key/1`).
pub mod envelope {
    use super::{EnvelopeData, EnvelopeIdentity, Jv, SentinelError, Timestamp, cipher, clock, encode};

    /// The current version.
    pub const VERSION: &str = "sentinel.key/2";
    /// The legacy version (label unbound).
    pub const LEGACY_VERSION: &str = "sentinel.key/1";

    fn iso(at: Option<Timestamp>) -> Jv {
        at.map_or(Jv::Null, |at| Jv::Str(clock::iso(at)))
    }

    /// The envelope plaintext.
    ///
    /// # Errors
    ///
    /// Never for valid data.
    pub fn encode_data(data: &EnvelopeData) -> Result<String, SentinelError> {
        Ok(encode(&Jv::Object(vec![
            ("activates_at".to_owned(), Jv::Str(clock::iso(data.activates_at))),
            ("alg".to_owned(), Jv::str(&data.algorithm)),
            ("kid".to_owned(), Jv::str(&data.key_id)),
            ("label".to_owned(), Jv::opt(data.label.clone())),
            ("material".to_owned(), Jv::opt(data.material.clone())),
            ("owner".to_owned(), Jv::opt(data.owner.clone())),
            ("public".to_owned(), Jv::opt(data.public.clone())),
            ("revoked_at".to_owned(), iso(data.revoked_at)),
            ("ring".to_owned(), Jv::str(&data.ring)),
            ("signs_until".to_owned(), iso(data.signs_until)),
            ("status".to_owned(), Jv::str(&data.status)),
            ("v".to_owned(), Jv::str(VERSION)),
            ("verifies_until".to_owned(), iso(data.verifies_until)),
        ]))?)
    }

    /// The associated data binding the row's identity columns.
    ///
    /// # Errors
    ///
    /// Never for valid data.
    pub fn associated_data(identity: &EnvelopeIdentity<'_>, version: &str) -> Result<String, SentinelError> {
        let mut members = vec![
            ("activates_at".to_owned(), Jv::Str(clock::iso(identity.activates_at))),
            ("alg".to_owned(), Jv::str(identity.algorithm)),
            ("kid".to_owned(), Jv::str(identity.key_id)),
            ("owner".to_owned(), Jv::opt(identity.owner.clone())),
            ("revoked_at".to_owned(), iso(identity.revoked_at)),
            ("ring".to_owned(), Jv::str(identity.ring)),
            ("signs_until".to_owned(), iso(identity.signs_until)),
            ("status".to_owned(), Jv::str(identity.status)),
            ("v".to_owned(), Jv::str(version)),
            ("verifies_until".to_owned(), iso(identity.verifies_until)),
        ];
        if version == VERSION {
            members.push(("label".to_owned(), Jv::opt(identity.label.map(str::to_owned))));
        }
        Ok(encode(&Jv::Object(members))?)
    }

    /// Seals `data` for a row whose identity columns are `data`'s.
    ///
    /// # Errors
    ///
    /// No `APP_KEY`.
    pub fn seal(data: &EnvelopeData) -> Result<String, SentinelError> {
        let identity = EnvelopeIdentity {
            ring: &data.ring,
            key_id: &data.key_id,
            algorithm: &data.algorithm,
            status: &data.status,
            activates_at: data.activates_at,
            signs_until: data.signs_until,
            verifies_until: data.verifies_until,
            revoked_at: data.revoked_at,
            owner: data.owner.clone(),
            label: data.label.as_deref(),
        };
        cipher::encrypt(
            cipher::KEY_ENVELOPE,
            encode_data(data)?.as_bytes(),
            associated_data(&identity, VERSION)?.as_bytes(),
        )
    }

    fn mismatch(identity: &EnvelopeIdentity<'_>, field: &str) -> SentinelError {
        SentinelError::KeyIntegrity {
            ring: identity.ring.to_owned(),
            key_id: identity.key_id.to_owned(),
            field: field.to_owned(),
        }
    }

    /// Opens a row's envelope: the current version first, then (unless `require_bound_label`)
    /// the legacy one. The opened data must match the row's columns.
    ///
    /// # Errors
    ///
    /// An envelope that no `APP_KEY` opens, or contents that disagree with the row.
    pub fn open(
        identity: &EnvelopeIdentity<'_>,
        envelope: &str,
        require_bound_label: bool,
    ) -> Result<(EnvelopeData, &'static str), SentinelError> {
        if let Some(data) = open_as(identity, envelope, VERSION)? {
            return Ok((data, VERSION));
        }
        if !require_bound_label && let Some(data) = open_as(identity, envelope, LEGACY_VERSION)? {
            return Ok((data, LEGACY_VERSION));
        }
        Err(mismatch(identity, "envelope"))
    }

    fn open_as(
        identity: &EnvelopeIdentity<'_>,
        envelope: &str,
        version: &str,
    ) -> Result<Option<EnvelopeData>, SentinelError> {
        let Some(plaintext) = cipher::decrypt(
            cipher::KEY_ENVELOPE,
            envelope,
            associated_data(identity, version)?.as_bytes(),
        )?
        else {
            return Ok(None);
        };
        let decoded: serde_json::Value =
            serde_json::from_slice(&plaintext).map_err(|_| mismatch(identity, "envelope"))?;
        let serde_json::Value::Object(members) = decoded else {
            return Err(mismatch(identity, "envelope"));
        };
        let mut expected: Vec<&str> = vec![
            "activates_at",
            "alg",
            "kid",
            "label",
            "material",
            "owner",
            "public",
            "revoked_at",
            "ring",
            "signs_until",
            "status",
            "v",
            "verifies_until",
        ];
        if version == LEGACY_VERSION {
            expected.retain(|member| *member != "label");
        }
        let mut keys: Vec<&str> = members.keys().map(String::as_str).collect();
        keys.sort_unstable();
        if keys != expected || members.get("v").and_then(serde_json::Value::as_str) != Some(version) {
            return Err(mismatch(identity, "envelope"));
        }
        let string = |name: &str| -> Result<String, SentinelError> {
            members
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| mismatch(identity, name))
        };
        let nullable = |name: &str| -> Result<Option<String>, SentinelError> {
            match members.get(name) {
                Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
                _ => Err(mismatch(identity, name)),
            }
        };
        let moment = |name: &str| -> Result<Option<Timestamp>, SentinelError> {
            nullable(name)?
                .map(|value| clock::parse_iso(&value).ok_or_else(|| mismatch(identity, name)))
                .transpose()
        };
        let data = EnvelopeData {
            ring: string("ring")?,
            key_id: string("kid")?,
            algorithm: string("alg")?,
            material: nullable("material")?,
            public: nullable("public")?,
            status: string("status")?,
            activates_at: moment("activates_at")?.ok_or_else(|| mismatch(identity, "activates_at"))?,
            signs_until: moment("signs_until")?,
            verifies_until: moment("verifies_until")?,
            revoked_at: moment("revoked_at")?,
            owner: nullable("owner")?,
            label: if version == VERSION {
                nullable("label")?
            } else {
                identity.label.map(str::to_owned)
            },
        };
        assert_bound(identity, &data)?;
        Ok(Some(data))
    }

    fn assert_bound(identity: &EnvelopeIdentity<'_>, data: &EnvelopeData) -> Result<(), SentinelError> {
        let iso = |at: Option<Timestamp>| at.map(clock::iso);
        let checks: [(&str, bool); 10] = [
            ("ring", identity.ring == data.ring),
            ("kid", identity.key_id == data.key_id),
            ("algorithm", identity.algorithm == data.algorithm),
            ("status", identity.status == data.status),
            (
                "activates_at",
                clock::iso(identity.activates_at) == clock::iso(data.activates_at),
            ),
            ("signs_until", iso(identity.signs_until) == iso(data.signs_until)),
            (
                "verifies_until",
                iso(identity.verifies_until) == iso(data.verifies_until),
            ),
            ("revoked_at", iso(identity.revoked_at) == iso(data.revoked_at)),
            ("owner", identity.owner == data.owner),
            ("label", identity.label == data.label.as_deref()),
        ];
        for (field, matches) in checks {
            if !matches {
                return Err(SentinelError::KeyIntegrity {
                    ring: data.ring.clone(),
                    key_id: data.key_id.clone(),
                    field: field.to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// PHP's `KeyStatusResolver::resolve`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_status(
    ring: &str,
    key_id: &str,
    revoked: &[String],
    now: Timestamp,
    manual: Option<KeyStatus>,
    activates_at: Option<Timestamp>,
    signs_until: Option<Timestamp>,
    verifies_until: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    verify_only: bool,
) -> KeyStatus {
    let listed = revoked.iter().any(|entry| *entry == format!("{ring}:{key_id}"));
    if listed || revoked_at.is_some() || manual == Some(KeyStatus::Revoked) {
        KeyStatus::Revoked
    } else if manual == Some(KeyStatus::Retired) || verifies_until.is_some_and(|until| until <= now) {
        KeyStatus::Retired
    } else if activates_at.is_some_and(|at| at > now) {
        KeyStatus::Pending
    } else if verify_only || manual == Some(KeyStatus::VerifyOnly) || signs_until.is_some_and(|until| until <= now) {
        KeyStatus::VerifyOnly
    } else {
        KeyStatus::Active
    }
}
