//! The crate's errors, with PHP's messages.

use std::sync::Arc;

use crate::enums::{Algorithm, IdempotencyRejection, SignatureRejection, VerificationStatus};

/// A value the canonical format can't represent (PHP's `CanonicalizationException`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    /// Bytes that aren't UTF-8 where text is required.
    #[error("The value is not valid UTF-8.")]
    InvalidUtf8,
    /// JSON text that doesn't parse (or nests too deep).
    #[error("The value is not valid JSON.")]
    InvalidJson,
    /// A number the declared type can't hold exactly.
    #[error("The value cannot be represented exactly.")]
    NotRepresentable,
    /// Not an integer.
    #[error("The value is not an integer.")]
    NotInteger,
    /// Not a boolean.
    #[error("The value is not a boolean.")]
    NotBoolean,
    /// Not a datetime.
    #[error("The value is not a valid datetime.")]
    InvalidDatetime,
    /// Not a date.
    #[error("The value is not a valid date.")]
    InvalidDate,
    /// A float with no declared scale.
    #[error("A float must be declared with a scale (flt:N or dec:N).")]
    FloatRequiresDeclaration,
    /// A value of an unsupported type.
    #[error("A value of type [{0}] cannot be sealed.")]
    UnsupportedType(String),
}

impl CanonicalError {
    /// The machine-readable reason code (PHP's `CanonicalizationException::reason()`).
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidJson => "invalid_json",
            Self::NotRepresentable => "not_representable",
            Self::NotInteger => "not_integer",
            Self::NotBoolean => "not_boolean",
            Self::InvalidDatetime => "invalid_datetime",
            Self::InvalidDate => "invalid_date",
            Self::FloatRequiresDeclaration => "float_requires_declaration",
            Self::UnsupportedType(_) => "unsupported_type",
        }
    }
}

/// Everything the crate can fail with.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
#[non_exhaustive]
pub enum SentinelError {
    /// A configuration value is invalid.
    #[error("Configuration value [sentinel.{key}] {expectation}.")]
    #[status(500)]
    InvalidConfiguration {
        /// The key under `sentinel.`.
        key: String,
        /// What it must be.
        expectation: String,
    },
    /// A key ring isn't configured.
    #[error("Key ring [{0}] is not configured under sentinel.keys.rings.")]
    #[status(500)]
    UnknownRing(String),
    /// The ring has no key to sign with.
    #[error("Key ring [{0}] has no active key to sign with.")]
    #[status(500)]
    NoSigningKey(String),
    /// The ring has no such key.
    #[error("Key ring [{ring}] has no key [{key_id}].")]
    #[status(404)]
    UnknownKey {
        /// The ring.
        ring: String,
        /// The key id.
        key_id: String,
    },
    /// The ring's keys aren't in the database.
    #[error("Key ring [{0}] has no database driver to write keys to; its keys are managed in the environment.")]
    #[status(422)]
    ReadOnlyRing(String),
    /// The ring signs with a custom driver's key, which only that key store can rotate.
    #[error(
        "Key ring [{ring}] signs with a key from the custom driver [{driver}]; Sentinel cannot rotate it \u{2014} rotate it in that key store."
    )]
    #[status(422)]
    CustomKeyDriver {
        /// The ring.
        ring: String,
        /// The driver (`(invalid)` when it isn't a plain name).
        driver: String,
    },
    /// `ensure_idempotency` saw a logged-in user but no [`IdempotencyScope`](crate::http::middleware::IdempotencyScope):
    /// the user's keys would share the IP's scope, so the request is refused.
    #[error(
        "The request has a logged-in user but no IdempotencyScope; set one in your auth middleware (IdempotencyScope::user(guard, id))."
    )]
    #[status(500)]
    IdempotencyScopeMissing,
    /// Another rotation of the ring holds its lock (MySQL's named lock timed out).
    #[error("Another rotation of key ring [{0}] is still running; retry once it has finished.")]
    #[status(409)]
    RingBusy(String),
    /// The key id is taken.
    #[error("Key ring [{ring}] already has a key [{key_id}].")]
    #[status(422)]
    KeyIdTaken {
        /// The ring.
        ring: String,
        /// The key id.
        key_id: String,
    },
    /// A key id that breaks the rules.
    #[error("A key id in ring [{0}] must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}.")]
    #[status(422)]
    InvalidKeyId(String),
    /// A label that breaks the rules.
    #[error("A key label must be valid UTF-8 of at most 191 characters.")]
    #[status(422)]
    InvalidLabel,
    /// A revocation without a reason.
    #[error("A non-empty reason (at most 1000 characters) is required.")]
    #[status(422)]
    ReasonRequired,
    /// Key material that isn't valid for its algorithm.
    #[error("{0}")]
    #[status(422)]
    InvalidKeyMaterial(String),
    /// A stored key failed its integrity check.
    #[error("The stored key [{ring}:{key_id}] failed its integrity check ({field}).")]
    #[status(500)]
    KeyIntegrity {
        /// The ring.
        ring: String,
        /// The key id.
        key_id: String,
        /// What didn't match.
        field: String,
    },
    /// An algorithm a ring or seal doesn't allow.
    #[error("The algorithm [{algorithm}] is not allowed in key ring [{ring}].")]
    #[status(422)]
    AlgorithmNotAllowed {
        /// The ring.
        ring: String,
        /// The algorithm.
        algorithm: Algorithm,
    },
    /// A MAC with a key that isn't an HMAC key.
    #[error("The signing key [{key_id}] of key ring [{ring}] is an [{algorithm}] key; a MAC needs an hmac-* key.")]
    #[status(422)]
    NotHmac {
        /// The ring.
        ring: String,
        /// The key id.
        key_id: String,
        /// The algorithm.
        algorithm: Algorithm,
    },
    /// A ring that seals, keeps the ledger or signs HTTP can't hold MAC keys.
    #[error(
        "Key ring [{0}] cannot hold MAC keys: seals, the ledger or HTTP message signatures use it. Configure a ring of its own under sentinel.keys.rings."
    )]
    #[status(422)]
    NotAMacRing(String),
    /// A MAC was refused (`verify_mac`).
    #[error("{message}")]
    #[status(401)]
    MacRejected {
        /// Why.
        reason: crate::enums::MacRejection,
        /// The ring.
        ring: String,
        /// The key id.
        key_id: String,
        /// The PHP twin's message.
        message: String,
    },
    /// A MAC-with-secret argument that breaks the rules (translated message).
    #[error("{0}")]
    #[status(422)]
    InvalidMacSecret(String),
    /// The application key is missing (`APP_KEY`).
    #[error("No application encryption key has been specified.")]
    #[status(500)]
    MissingAppKey,
    /// A canonical document couldn't be built.
    #[error(transparent)]
    #[status(500)]
    Canonical(#[from] CanonicalError),
    /// The seal definition is invalid.
    #[error("{0}")]
    #[status(500)]
    InvalidSealDefinition(String),
    /// A model that must be saved first.
    #[error("A [{kind}] model must be persisted before it can be {action}.")]
    #[status(500)]
    NotPersisted {
        /// The morph type.
        kind: String,
        /// What was attempted.
        action: &'static str,
    },
    /// The row vanished during sealing.
    #[error("The row of [{kind}:{id}] disappeared between the write and the read-back.")]
    #[status(409)]
    RowVanished {
        /// The morph type.
        kind: String,
        /// The key.
        id: crate::HostKey,
    },
    /// A concurrent seal write.
    #[error("The seal [{seal}] of [{kind}:{id}] was changed concurrently; retry the write.")]
    #[status(409)]
    ConcurrentSeal {
        /// The morph type.
        kind: String,
        /// The key.
        id: crate::HostKey,
        /// The seal.
        seal: String,
    },
    /// Another checkpoint run raced this one.
    #[error("Another checkpoint run raced this one on connection [{0}]; retry.")]
    #[status(409)]
    CheckpointConflict(String),
    /// An acknowledgement or unseal was refused (no reason, or the policy said no).
    #[error("{0}")]
    #[status(403)]
    AcknowledgementDenied(String),
    /// A write refused because the row isn't intact.
    #[error("The sealed model [{kind}:{id}] is not intact ({status}); the write was refused.")]
    #[status(409)]
    TamperedModel {
        /// The morph type.
        kind: String,
        /// The key.
        id: crate::HostKey,
        /// The verdict.
        status: VerificationStatus,
    },
    /// A mass update refused because selected rows aren't intact; nothing was written.
    #[error("{} sealed model(s) are not intact; nothing was written.", .results.len())]
    #[status(409)]
    TamperedModels {
        /// The verdicts of the rows that aren't intact.
        results: Vec<crate::seals::VerificationResult>,
    },
    /// An anchor refused the newest checkpoint.
    #[error("{0}")]
    #[status(500)]
    AnchorPublish(String),
    /// A stored record is unusable.
    #[error("{0}")]
    #[status(500)]
    CorruptRecord(String),
    /// A structured field that doesn't parse or serialise.
    #[error("{0}")]
    #[status(400)]
    StructuredField(String),
    /// An HTTP message signature was rejected.
    #[error("The HTTP message signature was rejected ({reason}).")]
    #[status(401)]
    SignatureRejected {
        /// Why.
        reason: SignatureRejection,
        /// The key id it named, when it got that far.
        key_id: Option<String>,
    },
    /// An idempotent request was rejected.
    #[error("{rejection}")]
    #[status(400)]
    Idempotency {
        /// Why.
        rejection: IdempotencyRejection,
        /// Seconds to wait (in progress).
        retry_after: Option<u64>,
    },
    /// A host model reference whose key isn't one Sentinel's columns hold: an integer
    /// (`bigint`), or a UUID / ULID with the `uuid-*` / `ulid-*` features, each in its canonical
    /// spelling (`"05"` is refused, `"5"` names row 5).
    #[error("Only {expected} keys are supported for {role}, [{kind}:{id}] given.")]
    #[status(422)]
    UnsupportedKey {
        /// `sealed models` (`SENTINEL_KEY_TYPE`) or `actors` (`SENTINEL_ACTOR_KEY_TYPE`).
        role: &'static str,
        /// `integer`, `UUID` or `ULID`.
        expected: &'static str,
        /// The reference's morph name.
        kind: String,
        /// The key it carried.
        id: String,
    },
    /// A nonce or one-time token was rejected.
    #[error("nonce_rejected")]
    #[status(403)]
    NonceRejected,
    /// A purpose that breaks the rules.
    #[error("[{0}] is not a nonce purpose; use [a-z0-9][a-z0-9:._-]{{0,127}}.")]
    #[status(422)]
    InvalidPurpose(String),
    /// A signing option that breaks the rules.
    #[error("The signing option [{option}] {expectation}.")]
    #[status(500)]
    InvalidSigningOption {
        /// The option.
        option: &'static str,
        /// What it must be.
        expectation: &'static str,
    },
    /// A crypto failure.
    #[error("{0}")]
    #[status(500)]
    Crypto(String),
    /// A database or framework failure.
    #[error("{0}")]
    #[status(500)]
    Framework(Arc<laravel::Error>),
}

impl From<crypto_for_rust_laravel::CryptoError> for SentinelError {
    fn from(error: crypto_for_rust_laravel::CryptoError) -> Self {
        Self::Crypto(error.to_string())
    }
}

impl From<laravel::Error> for SentinelError {
    fn from(error: laravel::Error) -> Self {
        Self::lift(error)
    }
}

impl SentinelError {
    pub(crate) fn mac_rejected(reason: crate::enums::MacRejection, ring: &str, key_id: &str) -> Self {
        use crate::enums::MacRejection;
        let kid = if crate::support::identifiers::is_key_id(key_id) {
            key_id
        } else {
            "(invalid)"
        };
        let message = match reason {
            MacRejection::UnknownKey => format!("Key ring [{ring}] has no key [{kid}] to verify a MAC with."),
            MacRejection::PendingKey => format!("Key [{kid}] of ring [{ring}] is pending and verifies no MAC."),
            MacRejection::RetiredKey => format!("Key [{kid}] of ring [{ring}] is retired and verifies no MAC."),
            MacRejection::RevokedKey => format!("Key [{kid}] of ring [{ring}] is revoked and verifies no MAC."),
            MacRejection::UnsupportedAlgorithm => {
                format!("Key [{kid}] of ring [{ring}] is not an HMAC key; a MAC needs an hmac-* key.")
            }
            MacRejection::AlgorithmNotAllowed => {
                format!("The algorithm of key [{kid}] is not allowed in key ring [{ring}].")
            }
            MacRejection::Malformed => format!(
                "The MAC for key [{kid}] of ring [{ring}] is malformed: send the HMAC as unpadded base64url (RFC 4648 §5) of the full hash length."
            ),
            MacRejection::Mismatch => format!("The MAC does not match the message for key [{kid}] of ring [{ring}]."),
        };
        Self::MacRejected {
            reason,
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
            message,
        }
    }

    /// This error as a framework error for a transaction callback: a wrapped framework error is
    /// unwrapped, so the transaction still sees a deadlock or serialization failure and retries
    /// it ([`lift`](Self::lift) wraps it again).
    pub(crate) fn into_framework(self) -> laravel::Error {
        match self {
            Self::Framework(error) => {
                Arc::try_unwrap(error).unwrap_or_else(|shared| laravel::Error::from(Self::Framework(shared)))
            }
            other => laravel::Error::from(other),
        }
    }

    /// The package error inside a framework error (one that crossed a transaction or a
    /// listener), else the framework error itself.
    #[must_use]
    pub fn lift(error: laravel::Error) -> Self {
        error
            .downcast_ref::<Self>()
            .cloned()
            .unwrap_or_else(|| Self::Framework(Arc::new(error)))
    }

    /// `invalid_configuration` shorthand.
    pub(crate) fn config(key: impl Into<String>, expectation: impl Into<String>) -> Self {
        Self::InvalidConfiguration {
            key: key.into(),
            expectation: expectation.into(),
        }
    }

    /// A signature rejection.
    pub(crate) const fn rejected(reason: SignatureRejection, key_id: Option<String>) -> Self {
        Self::SignatureRejected { reason, key_id }
    }

    /// The rejection reason, for a rejected signature.
    pub fn signature_rejection(&self) -> Option<SignatureRejection> {
        match self {
            Self::SignatureRejected { reason, .. } => Some(*reason),
            _ => None,
        }
    }

    pub(crate) fn wrong_type(algorithm: Algorithm, detail: &str) -> Self {
        Self::InvalidKeyMaterial(format!("The key material is not a valid {algorithm} key: {detail}."))
    }
}

impl From<serde_json::Error> for SentinelError {
    fn from(error: serde_json::Error) -> Self {
        Self::Framework(Arc::new(laravel::Error::from(error)))
    }
}
