//! The closed sets, with PHP's string values (they reach the database, documents and the wire).

use crypto_for_rust_laravel::hash::HashAlgorithm;

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, laravel::Enum)]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $value)] $variant),+
        }

        impl $name {
            /// Every case, in PHP's declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stored value.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value),+
                }
            }

            /// The case for a stored value.
            pub fn from_value(value: &str) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

string_enum! {
    /// A key algorithm.
    Algorithm {
        /// HMAC-SHA256.
        HmacSha256 = "hmac-sha256",
        /// HMAC-SHA384.
        HmacSha384 = "hmac-sha384",
        /// HMAC-SHA512.
        HmacSha512 = "hmac-sha512",
        /// Ed25519.
        Ed25519 = "ed25519",
        /// ECDSA P-256 with SHA-256.
        EcdsaP256Sha256 = "ecdsa-p256-sha256",
        /// ECDSA P-384 with SHA-384.
        EcdsaP384Sha384 = "ecdsa-p384-sha384",
    }
}

impl Algorithm {
    /// Whether it's a MAC.
    pub const fn is_hmac(self) -> bool {
        matches!(self, Self::HmacSha256 | Self::HmacSha384 | Self::HmacSha512)
    }

    /// The hash it runs on.
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            Self::HmacSha256 | Self::EcdsaP256Sha256 => HashAlgorithm::Sha256,
            Self::HmacSha384 | Self::EcdsaP384Sha384 => HashAlgorithm::Sha384,
            Self::HmacSha512 | Self::Ed25519 => HashAlgorithm::Sha512,
        }
    }

    /// The hash's output length.
    pub const fn hash_length(self) -> usize {
        match self.hash() {
            HashAlgorithm::Sha384 => 48,
            HashAlgorithm::Sha512 => 64,
            _ => 32,
        }
    }

    /// Whether RFC 9421 registers it (HMAC-SHA384/512 aren't).
    pub const fn is_http_registered(self) -> bool {
        !matches!(self, Self::HmacSha384 | Self::HmacSha512)
    }
}

string_enum! {
    /// A key's lifecycle status.
    KeyStatus {
        /// Not active yet.
        Pending = "pending",
        /// Signs and verifies.
        Active = "active",
        /// Verifies only.
        VerifyOnly = "verify_only",
        /// Verifies history only.
        Retired = "retired",
        /// Never trusted again.
        Revoked = "revoked",
    }
}

impl KeyStatus {
    /// Whether a key in this status signs.
    pub const fn can_sign(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Whether a key in this status verifies.
    pub const fn can_verify(self) -> bool {
        matches!(self, Self::Active | Self::VerifyOnly)
    }
}

string_enum! {
    /// What a ledger entry records.
    SealEvent {
        /// First seal.
        Sealed = "sealed",
        /// Re-sealed after a write.
        Resealed = "resealed",
        /// Tampering acknowledged.
        Acknowledged = "acknowledged",
        /// A baseline seal of an existing row.
        Baseline = "baseline",
        /// Re-sealed under a new key.
        Rotated = "rotated",
        /// The row was deleted (tombstone).
        Deleted = "deleted",
        /// The seal was removed (tombstone).
        Unsealed = "unsealed",
    }
}

impl SealEvent {
    /// Whether it ends a history.
    pub const fn is_tombstone(self) -> bool {
        matches!(self, Self::Deleted | Self::Unsealed)
    }
}

string_enum! {
    /// A verification verdict.
    VerificationStatus {
        /// The row matches its seal.
        Intact = "intact",
        /// Intact under an older definition.
        Outdated = "outdated",
        /// Never sealed (and not required to be).
        Unsealed = "unsealed",
        /// The row (or seal) was changed.
        Tampered = "tampered",
        /// A required seal is gone.
        Missing = "missing",
        /// The seal row was replayed or rolled back.
        Stale = "stale",
        /// The sealing key is unknown.
        UnknownKey = "unknown_key",
        /// The sealing key was revoked.
        RevokedKey = "revoked_key",
        /// The sealing key was retired.
        RetiredKey = "retired_key",
        /// The algorithm isn't allowed any more.
        AlgorithmNotAllowed = "algorithm_not_allowed",
        /// The stored algorithm isn't the key's.
        AlgorithmMismatch = "algorithm_mismatch",
        /// The seal row is malformed.
        Malformed = "malformed",
        /// The row can't be verified (missing columns).
        Unverifiable = "unverifiable",
    }
}

impl VerificationStatus {
    /// Whether the verdict counts as intact.
    pub const fn is_intact(self, outdated_is_intact: bool) -> bool {
        match self {
            Self::Intact | Self::Unsealed => true,
            Self::Outdated => outdated_is_intact,
            _ => false,
        }
    }
}

string_enum! {
    /// Why an HTTP message signature was rejected.
    SignatureRejection {
        /// No (matching) signature.
        Missing = "missing_signature",
        /// Unparsable or inconsistent.
        Malformed = "malformed",
        /// Several labels, none chosen.
        Ambiguous = "ambiguous_signature",
        /// A required parameter is missing.
        MissingParameter = "missing_parameter",
        /// A required component isn't covered.
        MissingComponent = "missing_component",
        /// A component this verifier doesn't support.
        UnsupportedComponent = "unsupported_component",
        /// An algorithm RFC 9421 doesn't register here.
        UnsupportedAlgorithm = "unsupported_algorithm",
        /// The key is unknown (or not usable inbound).
        UnknownKey = "unknown_key",
        /// The key was revoked.
        RevokedKey = "revoked_key",
        /// `alg` isn't the key's algorithm.
        AlgorithmMismatch = "algorithm_mismatch",
        /// The profile or ring doesn't allow the algorithm.
        AlgorithmNotAllowed = "algorithm_not_allowed",
        /// The tag isn't the profile's.
        TagMismatch = "tag_mismatch",
        /// Created in the future.
        NotYetValid = "not_yet_valid",
        /// Older than the profile allows.
        TooOld = "too_old",
        /// Past its `expires`.
        Expired = "expired",
        /// The body doesn't match `Content-Digest`.
        DigestMismatch = "digest_mismatch",
        /// No supported digest algorithm.
        UnsupportedDigest = "unsupported_digest",
        /// The signature doesn't verify.
        InvalidSignature = "invalid_signature",
        /// The nonce was seen before.
        Replayed = "replayed",
    }
}

string_enum! {
    /// Why a MAC check failed.
    MacRejection {
        /// The key is unknown.
        UnknownKey = "unknown_key",
        /// The key isn't active yet.
        PendingKey = "pending_key",
        /// The key was retired.
        RetiredKey = "retired_key",
        /// The key was revoked.
        RevokedKey = "revoked_key",
        /// The key isn't an HMAC key.
        UnsupportedAlgorithm = "unsupported_algorithm",
        /// The ring doesn't allow the algorithm.
        AlgorithmNotAllowed = "algorithm_not_allowed",
        /// The MAC isn't base64url.
        Malformed = "malformed_mac",
        /// The MAC doesn't match.
        Mismatch = "mismatch",
    }
}

string_enum! {
    /// A ledger verification finding.
    LedgerFindingKind {
        /// A checkpoint sequence gap.
        CheckpointGap = "checkpoint_gap",
        /// A checkpoint's MAC or key is bad.
        CheckpointInvalid = "checkpoint_invalid",
        /// The entries no longer hash to the root.
        CheckpointMismatch = "checkpoint_mismatch",
        /// `previous_digest` doesn't chain.
        ChainBroken = "chain_broken",
        /// An anchor holds a newer checkpoint than the database.
        AnchorAhead = "anchor_ahead",
        /// An anchor's root differs.
        AnchorMismatch = "anchor_mismatch",
        /// An anchor's payload is bad.
        AnchorInvalid = "anchor_invalid",
        /// An anchor couldn't be read.
        AnchorUnreachable = "anchor_unreachable",
        /// An entry's MAC doesn't verify.
        EntryInvalid = "entry_invalid",
        /// An entry claims a checkpoint that doesn't exist.
        OrphanEntry = "orphan_entry",
        /// A sealed row is gone without a tombstone.
        EntityDeleted = "entity_deleted",
        /// A seal row is behind the ledger.
        SealRolledBack = "seal_rolled_back",
        /// A seal row is gone.
        SealMissing = "seal_missing",
        /// Entries wait too long for a checkpoint.
        Backlog = "backlog",
    }
}

impl LedgerFindingKind {
    /// Whether it's an integrity violation (not a warning).
    pub const fn is_violation(self) -> bool {
        !matches!(self, Self::Backlog | Self::AnchorUnreachable)
    }
}

string_enum! {
    /// Where a verification ran.
    VerificationContext {
        /// A direct API call.
        Api = "api",
        /// Middleware.
        Middleware = "middleware",
        /// On retrieval.
        Retrieve = "retrieve",
        /// A console command.
        Command = "command",
        /// A validation rule.
        Rule = "rule",
        /// A collection check.
        Collection = "collection",
        /// Before a write.
        Write = "write",
    }
}

string_enum! {
    /// What loading a model whose `verify_on_retrieve` seal fails does.
    Reaction {
        /// Fail with `TamperedModel` (after reporting).
        Throw = "throw",
        /// Only report (`TamperDetected` + a warning).
        Report = "report",
    }
}

string_enum! {
    /// What a write does to a row whose seal fails.
    TamperedWritePolicy {
        /// Refuse the write.
        Refuse = "refuse",
        /// Write and re-seal (recording the verdict).
        Reseal = "reseal",
        /// Write and leave the seal.
        Skip = "skip",
    }
}

string_enum! {
    /// A `Content-Digest` algorithm (RFC 9530).
    DigestAlgorithm {
        /// SHA-256.
        Sha256 = "sha-256",
        /// SHA-512.
        Sha512 = "sha-512",
    }
}

impl DigestAlgorithm {
    /// The hash.
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            Self::Sha256 => HashAlgorithm::Sha256,
            Self::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

string_enum! {
    /// A stored nonce row's kind.
    NonceKind {
        /// Issued, consumable once.
        Issued = "issued",
        /// Seen, remembered against replay.
        Seen = "seen",
    }
}

string_enum! {
    /// What an idempotent request may do.
    IdempotencyOutcome {
        /// Run the handler.
        Proceed = "proceed",
        /// Replay the stored response.
        Replay = "replay",
        /// Another request holds the key.
        InProgress = "in_progress",
        /// The key was used with another request.
        Reused = "reused",
        /// Completed, but the response can't be replayed.
        Unavailable = "unavailable",
    }
}

string_enum! {
    /// Why an idempotent request was rejected (the problem code).
    IdempotencyRejection {
        /// No key where one is required.
        Missing = "idempotency_key_missing",
        /// A key that isn't valid.
        Invalid = "invalid_idempotency_key",
        /// The key was used with another request.
        Reused = "idempotency_key_reused",
        /// Another request holds the key.
        InProgress = "idempotency_request_in_progress",
        /// The response can't be replayed.
        Unavailable = "idempotent_response_unavailable",
    }
}

impl IdempotencyRejection {
    /// The HTTP status.
    pub const fn status(self) -> u16 {
        match self {
            Self::Missing | Self::Invalid => 400,
            Self::Reused => 422,
            Self::InProgress | Self::Unavailable => 409,
        }
    }
}

string_enum! {
    /// A health check's result.
    HealthStatus {
        /// Fine.
        Ok = "ok",
        /// Needs attention.
        Warning = "warning",
        /// Broken.
        Failure = "failure",
    }
}

/// What a key signs for: seal and ledger MACs use HKDF subkeys, HTTP and raw MACs the root secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Seal MACs.
    Seal,
    /// Ledger entry and checkpoint MACs.
    Ledger,
    /// RFC 9421 signatures.
    Http,
    /// Raw MACs (`mac()` / `verify_mac()`).
    Mac,
}
