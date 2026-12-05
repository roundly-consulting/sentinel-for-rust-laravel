//! Key-management inputs and results.

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::Serialize;

use crate::enums::Algorithm;
use crate::stores::KeyInfo;

/// Where a generated key goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyDestination {
    /// The ring's database store.
    #[default]
    Database,
    /// Printed as environment lines for a `config` ring.
    Config,
}

/// Generate a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateKey {
    /// The ring.
    pub ring: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The key id (`<ring>-<Ymd>-<6>` otherwise).
    pub key_id: Option<String>,
    /// Where it goes.
    pub destination: KeyDestination,
    /// When it starts signing (now otherwise).
    pub activates_at: Option<Timestamp>,
    /// Whose key it is.
    pub owner: Option<ModelRef>,
    /// A label (at most 191 characters).
    pub label: Option<String>,
}

impl GenerateKey {
    /// A key of `algorithm` for `ring`, stored in the database.
    pub fn new(ring: impl Into<String>, algorithm: Algorithm) -> Self {
        Self {
            ring: ring.into(),
            algorithm,
            key_id: None,
            destination: KeyDestination::Database,
            activates_at: None,
            owner: None,
            label: None,
        }
    }

    /// Uses this key id.
    #[must_use]
    pub fn key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    /// Prints it as environment lines instead of storing it.
    #[must_use]
    pub const fn for_config(mut self) -> Self {
        self.destination = KeyDestination::Config;
        self
    }

    /// Starts signing at `at`.
    #[must_use]
    pub const fn activates_at(mut self, at: Timestamp) -> Self {
        self.activates_at = Some(at);
        self
    }

    /// Belongs to `owner`.
    #[must_use]
    pub fn owner(mut self, owner: ModelRef) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Labels it.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// A generated key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GeneratedKey {
    /// The key.
    pub key: KeyInfo,
    /// The environment lines of a `config` key (they hold the secret: show them once).
    #[serde(skip)]
    pub env: Option<String>,
    /// The public material of an asymmetric key (`base64:`).
    pub public: Option<String>,
}

/// Import a key (a partner's public key, or a shared secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportKey {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// `base64:` material, or a PEM public key.
    pub material: String,
    /// Whether it may sign (private material is refused otherwise).
    pub signing: bool,
    /// When it activates (now otherwise).
    pub activates_at: Option<Timestamp>,
    /// Whose key it is.
    pub owner: Option<ModelRef>,
    /// A label.
    pub label: Option<String>,
    /// Who imported it.
    pub actor: Option<ModelRef>,
}

impl ImportKey {
    /// A verify-only key.
    pub fn new(
        ring: impl Into<String>,
        key_id: impl Into<String>,
        algorithm: Algorithm,
        material: impl Into<String>,
    ) -> Self {
        Self {
            ring: ring.into(),
            key_id: key_id.into(),
            algorithm,
            material: material.into(),
            signing: false,
            activates_at: None,
            owner: None,
            label: None,
            actor: None,
        }
    }

    /// Lets it sign.
    #[must_use]
    pub const fn signing(mut self) -> Self {
        self.signing = true;
        self
    }

    /// Activates it at `at`.
    #[must_use]
    pub const fn activates_at(mut self, at: Timestamp) -> Self {
        self.activates_at = Some(at);
        self
    }

    /// Belongs to `owner`.
    #[must_use]
    pub fn owner(mut self, owner: ModelRef) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Labels it.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Imported by `actor`.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// Rotate a ring to a new signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateKey {
    /// The ring.
    pub ring: String,
    /// The new key's algorithm (the current one's otherwise).
    pub algorithm: Option<Algorithm>,
    /// When the new key starts signing (now otherwise).
    pub activates_at: Option<Timestamp>,
}

impl RotateKey {
    /// Rotates `ring` now.
    pub fn new(ring: impl Into<String>) -> Self {
        Self {
            ring: ring.into(),
            algorithm: None,
            activates_at: None,
        }
    }

    /// With a new algorithm.
    #[must_use]
    pub const fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = Some(algorithm);
        self
    }

    /// From `at`.
    #[must_use]
    pub const fn activates_at(mut self, at: Timestamp) -> Self {
        self.activates_at = Some(at);
        self
    }
}

/// A rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotationResult {
    /// The new signing key.
    pub current: KeyInfo,
    /// The key it replaced.
    pub previous: Option<KeyInfo>,
    /// The environment lines of a `config` ring (they hold the secret: show them once).
    #[serde(skip)]
    pub env: Option<String>,
}

/// Revoke a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeKey {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// Why (required, at most 1000 characters).
    pub reason: String,
    /// Who revoked it.
    pub actor: Option<ModelRef>,
}

impl RevokeKey {
    /// Revokes `key_id` of `ring` for `reason`.
    pub fn new(ring: impl Into<String>, key_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            ring: ring.into(),
            key_id: key_id.into(),
            reason: reason.into(),
            actor: None,
        }
    }

    /// Revoked by `actor`.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}
