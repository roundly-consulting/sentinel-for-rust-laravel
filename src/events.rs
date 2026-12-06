//! The package's events, with the PHP twin's names and payload fields. Sealable models travel as
//! their morph type and key, never as class names. The PHP twin's `ShouldDispatchAfterCommit`
//! events (the key lifecycle, `ModelSealed`, `SealRemoved`, `TamperAcknowledged`,
//! `LedgerCheckpointed`) reach their listeners once the open transaction commits, and never when
//! it rolls back; the others run their listeners at dispatch.

use laravel::event::Event;

use crate::enums::{
    Algorithm, IdempotencyRejection, LedgerFindingKind, SealEvent, SignatureRejection, VerificationContext,
    VerificationStatus,
};

/// A key was generated in a ring's database store.
#[derive(Debug, Clone, Event)]
pub struct KeyGenerated {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
}

/// A key was imported.
#[derive(Debug, Clone, Event)]
pub struct KeyImported {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// Whether it can sign.
    pub signing: bool,
    /// The actor's morph type.
    pub actor_type: Option<String>,
    /// The actor's key.
    pub actor_id: Option<String>,
}

/// A stored key failed its integrity check (its envelope or columns were changed).
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct KeyIntegrityViolated {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The driver.
    pub driver: String,
}

impl KeyIntegrityViolated {
    pub(crate) async fn dispatch_for(ring: &str, key_id: &str) {
        tracing::error!(ring, key_id, "sentinel: a stored key failed its integrity check");
        let event = Self {
            ring: ring.to_owned(),
            key_id: key_id.to_owned(),
            driver: "database".to_owned(),
        };
        if let Err(error) = event.dispatch().await {
            tracing::error!(%error, "sentinel: a KeyIntegrityViolated listener failed");
        }
    }
}

/// A key was retired (verifies history only).
#[derive(Debug, Clone, Event)]
pub struct KeyRetired {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
}

/// A key was revoked.
#[derive(Debug, Clone, Event)]
pub struct KeyRevoked {
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// Why.
    pub reason: String,
    /// The actor's morph type.
    pub actor_type: Option<String>,
    /// The actor's key.
    pub actor_id: Option<String>,
}

/// A ring rotated to a new signing key.
#[derive(Debug, Clone, Event)]
pub struct KeyRotated {
    /// The ring.
    pub ring: String,
    /// The new key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The key it replaced.
    pub previous_key_id: Option<String>,
}

/// A model was sealed (or re-sealed, acknowledged, rotated, baselined).
#[derive(Debug, Clone, Event)]
pub struct ModelSealed {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// The new version.
    pub version: i64,
    /// The key id.
    pub key_id: String,
    /// What happened.
    pub event: SealEvent,
    /// The actor's morph type.
    pub actor_type: Option<String>,
    /// The actor's key.
    pub actor_id: Option<crate::ActorKey>,
}

/// A seal was removed (the row deleted, or unsealed).
#[derive(Debug, Clone, Event)]
pub struct SealRemoved {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// `deleted` or `unsealed`.
    pub event: SealEvent,
    /// The verdict before.
    pub previous_status: Option<VerificationStatus>,
}

/// A model failed verification.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct TamperDetected {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// The verdict.
    pub status: VerificationStatus,
    /// Why.
    pub reason: Option<String>,
    /// The attributes that changed (with field tags).
    pub changed_attributes: Option<Vec<String>>,
    /// Where it was checked.
    pub context: VerificationContext,
    /// The key id of the seal.
    pub key_id: Option<String>,
}

/// An out-of-band change was acknowledged and re-sealed.
#[derive(Debug, Clone, Event)]
pub struct TamperAcknowledged {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// The new version.
    pub version: i64,
    /// The verdict before.
    pub previous_status: VerificationStatus,
    /// The attributes that changed.
    pub changed_attributes: Option<Vec<String>>,
    /// Why.
    pub reason: String,
    /// The actor's morph type.
    pub actor_type: Option<String>,
    /// The actor's key.
    pub actor_id: Option<crate::ActorKey>,
}

/// A checkpoint was written.
#[derive(Debug, Clone, Event)]
pub struct LedgerCheckpointed {
    /// The connection.
    pub connection: String,
    /// The sequence.
    pub seq: i64,
    /// How many entries.
    pub entries: i64,
    /// The root.
    pub root: String,
}

/// Ledger verification found violations.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct LedgerIntegrityViolated {
    /// The connection.
    pub connection: String,
    /// The finding kinds.
    pub findings: Vec<LedgerFindingKind>,
}

/// An anchor didn't take the newest checkpoint.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct AnchorPublishFailed {
    /// The anchor.
    pub anchor: String,
    /// The connection.
    pub connection: String,
    /// The checkpoint sequence.
    pub seq: i64,
    /// What went wrong.
    pub error: String,
}

/// An inbound HTTP message signature was rejected.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct HttpSignatureRejected {
    /// Why.
    pub reason: SignatureRejection,
    /// The key id it named.
    pub key_id: Option<String>,
    /// The method.
    pub method: String,
    /// The path.
    pub path: String,
}

/// An idempotent request was rejected.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct IdempotencyRejected {
    /// The method.
    pub method: String,
    /// The route.
    pub route: String,
    /// The status answered.
    pub status: u16,
    /// Why.
    pub reason: IdempotencyRejection,
}

/// A stored response was replayed.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct IdempotentRequestReplayed {
    /// The method.
    pub method: String,
    /// The route.
    pub route: String,
    /// The status replayed.
    pub status: u16,
}

pub(crate) async fn fire<E: Send + Sync + 'static>(event: E) {
    if let Err(error) = laravel::event::dispatch(event).await {
        tracing::error!(%error, "sentinel: an event listener failed");
    }
}
