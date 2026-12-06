//! The package's API as a contract, so a test can swap in [`SentinelFake`](crate::SentinelFake).

use bytes::Bytes;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::idempotency::JsonCallback;
use crate::actions::seals::SealedWrite;
use crate::data::health::HealthReport;
use crate::data::keys::{GenerateKey, GeneratedKey, ImportKey, RevokeKey, RotateKey, RotationResult};
use crate::data::seals::{
    AcknowledgeTampering, BaselineOptions, PersistOperation, PruneOptions, PruneResult, ResealOptions, ResealReport,
    ResealWhere, ScanOptions, ScanReport, SealRequest, UpdateAndReseal, VerificationReport,
};
use crate::enums::{Algorithm, VerificationContext};
use crate::error::SentinelError;
use crate::http::components::Message;
use crate::http::signatures::{DeferredSignature, SigningOptions, VerifiedSignature};
use crate::idempotency::{IdempotencyDecision, IdempotentCall, IdempotentRequest, IdempotentResult, ResponseSnapshot};
use crate::macs::IssuedMac;
use crate::nonces::IssuedNonce;
use crate::seals::ledger::{CheckpointRecord, CheckpointResult, LedgerRecord, LedgerReport, LedgerVerifyOptions};
use crate::seals::{AcknowledgementResult, SealRecord, SealResult, VerificationResult};
use crate::stores::{KeyInfo, KeyReseal};

/// Everything Sentinel does, behind one object (the PHP `Sentinel` facade).
///
/// Model-scoped calls take a [`ModelRef`]: the model's type must be registered with
/// [`register`](crate::register) (the [`HasSeals`](crate::HasSeals) methods do it for you).
#[async_trait]
pub trait SentinelApi: Send + Sync {
    /// Seals (or re-seals) a model.
    async fn seal(&self, request: SealRequest) -> Result<SealResult, SentinelError>;

    /// Verifies a model's seal (its first one by default); a failure fires `TamperDetected`.
    async fn verify(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError>;

    /// Verifies a model's seal, failing with [`SentinelError::TamperedModel`] unless intact.
    async fn verify_or_fail(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError>;

    /// Verifies every seal of a model.
    async fn verify_all(&self, model: &ModelRef) -> Result<VerificationReport, SentinelError>;

    /// Verifies one seal in a verification context (PHP's `verifyIn`).
    async fn verify_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<VerificationResult, SentinelError>;

    /// Verifies every seal in a verification context (PHP's `verifyManyIn` for one model).
    async fn verify_all_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
    ) -> Result<VerificationReport, SentinelError>;

    /// Verifies a loaded model's `verify_on_retrieve` seals: reports one that isn't intact and
    /// fails with `TamperedModel` under the `throw` reaction.
    async fn retrieved(&self, model: &ModelRef) -> Result<(), SentinelError>;

    /// The canonical value of every field a seal covers (`None`: no such row), for
    /// `sentinel:inspect --show-values`.
    async fn inspect_values(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<Option<Vec<(String, String)>>, SentinelError>;

    /// Checks the installation (`sentinel:check`).
    async fn check(&self) -> Result<HealthReport, SentinelError>;

    /// Verifies one seal of several models.
    async fn verify_many(&self, models: &[ModelRef], seal: Option<&str>) -> Result<VerificationReport, SentinelError>;

    /// Whether every seal of a model is intact.
    async fn is_intact(&self, model: &ModelRef) -> Result<bool, SentinelError>;

    /// Re-seals a row changed outside the application, recording who and why.
    async fn acknowledge(&self, request: AcknowledgeTampering) -> Result<AcknowledgementResult, SentinelError>;

    /// Removes a model's seal on purpose.
    async fn unseal(&self, request: AcknowledgeTampering) -> Result<bool, SentinelError>;

    /// Runs a write of a sealed model with the seals following it, in one transaction. `kind` is
    /// the morph type, `id` the key (`None` for a create); the write returns the written key.
    async fn persist(
        &self,
        kind: &str,
        id: Option<crate::HostKey>,
        operation: PersistOperation,
        write: SealedWrite,
    ) -> Result<Option<crate::HostKey>, SentinelError>;

    /// The newest `limit` (1..=1000) ledger entries of a model's seal.
    async fn ledger_history(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LedgerRecord>, SentinelError>;

    /// A model's stored seal.
    async fn current_seal(&self, model: &ModelRef, seal: Option<&str>) -> Result<Option<SealRecord>, SentinelError>;

    /// Verifies every row of a model type.
    async fn scan(&self, options: ScanOptions) -> Result<ScanReport, SentinelError>;

    /// Re-seals every row of a model type.
    async fn reseal(&self, options: ResealOptions) -> Result<ResealReport, SentinelError>;

    /// Seals every row of a model type that has no seal yet.
    async fn seal_missing(&self, options: BaselineOptions) -> Result<ResealReport, SentinelError>;

    /// Acknowledges every row a filter selects that isn't intact (PHP's `resealWhere`).
    async fn reseal_where(&self, request: ResealWhere) -> Result<ResealReport, SentinelError>;

    /// A verified mass update: every selected row must be intact, then it is updated and
    /// re-sealed (PHP's `updateAndReseal`).
    async fn update_and_reseal(&self, request: UpdateAndReseal) -> Result<ResealReport, SentinelError>;

    /// The registered sealable morph types.
    fn sealables(&self) -> Vec<String>;

    /// Checkpoints the pending ledger entries.
    async fn checkpoint(&self, batch_size: Option<usize>) -> Result<Option<CheckpointResult>, SentinelError>;

    /// Verifies the ledger.
    async fn verify_ledger(&self, options: LedgerVerifyOptions) -> Result<LedgerReport, SentinelError>;

    /// The newest checkpoint.
    async fn ledger_head(&self) -> Result<Option<CheckpointRecord>, SentinelError>;

    /// Generates a key.
    async fn generate_key(&self, request: GenerateKey) -> Result<GeneratedKey, SentinelError>;

    /// Imports a key.
    async fn import_key(&self, request: ImportKey) -> Result<KeyInfo, SentinelError>;

    /// Rotates a ring.
    async fn rotate_key(&self, request: RotateKey) -> Result<RotationResult, SentinelError>;

    /// Revokes a key.
    async fn revoke_key(&self, request: RevokeKey) -> Result<KeyInfo, SentinelError>;

    /// Retires a key (it still verifies history).
    async fn retire_key(&self, ring: &str, key_id: &str) -> Result<KeyInfo, SentinelError>;

    /// Lists the keys of one ring, or of every ring.
    async fn list_keys(&self, ring: Option<&str>) -> Result<Vec<KeyInfo>, SentinelError>;

    /// Re-seals stored key envelopes under the current `APP_KEY`.
    async fn reseal_key_envelopes(&self, ring: Option<&str>, dry_run: bool) -> Result<Vec<KeyReseal>, SentinelError>;

    /// MACs bytes with a ring's signing key.
    async fn mac(&self, ring: &str, message: &[u8]) -> Result<IssuedMac, SentinelError>;

    /// Verifies a MAC made with a ring's key.
    async fn verify_mac(&self, ring: &str, key_id: &str, message: &[u8], mac: &str) -> Result<KeyInfo, SentinelError>;

    /// MACs bytes with a caller-held secret.
    fn sign_with_secret(&self, message: &[u8], secret: &[u8], algorithm: Algorithm) -> Result<Vec<u8>, SentinelError>;

    /// Verifies a MAC against caller-held secrets.
    fn verify_with_secrets(
        &self,
        message: &[u8],
        mac: &[u8],
        secrets: &[&[u8]],
        algorithm: Algorithm,
    ) -> Result<Option<usize>, SentinelError>;

    /// Signs an outgoing request (RFC 9421).
    async fn sign_request(
        &self,
        request: http::Request<Bytes>,
        key_id: &str,
        options: &SigningOptions,
    ) -> Result<http::Request<Bytes>, SentinelError>;

    /// Verifies an incoming request's signature.
    async fn verify_request_signature(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError>;

    /// Verifies an incoming request's signature, leaving its nonce unrecorded until
    /// [`commit_signature_nonce`](Self::commit_signature_nonce).
    async fn verify_request_signature_deferred(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<DeferredSignature, SentinelError>;

    /// Records a deferred signature's nonce, once.
    async fn commit_signature_nonce(&self, deferred: &DeferredSignature) -> Result<VerifiedSignature, SentinelError>;

    /// Verifies a peer's signed response.
    async fn verify_response_signature(
        &self,
        response: &http::Response<Bytes>,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError>;

    /// Claims an idempotency key.
    async fn begin_idempotent_request(&self, request: &IdempotentRequest)
    -> Result<IdempotencyDecision, SentinelError>;

    /// Stores the outcome of a claimed key.
    async fn complete_idempotent_request(
        &self,
        request: &IdempotentRequest,
        snapshot: &ResponseSnapshot,
    ) -> Result<bool, SentinelError>;

    /// Gives a claimed key back.
    async fn release_idempotent_request(&self, request: &IdempotentRequest) -> Result<(), SentinelError>;

    /// Forgets an idempotent run's stored value.
    async fn forget_idempotency_key(&self, key: &str, scope: &str) -> Result<bool, SentinelError>;

    /// Runs a callback at most once per key (the typed form is [`crate::idempotency::run`]).
    async fn run_idempotent(
        &self,
        call: &IdempotentCall,
        callback: JsonCallback,
    ) -> Result<IdempotentResult<serde_json::Value>, SentinelError>;

    /// Issues a nonce.
    async fn issue_nonce(
        &self,
        purpose: &str,
        ttl: Option<i64>,
        subject: Option<&ModelRef>,
    ) -> Result<IssuedNonce, SentinelError>;

    /// Consumes an issued nonce.
    async fn consume_nonce(
        &self,
        purpose: &str,
        nonce: &str,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError>;

    /// Remembers a peer's nonce until `until`; `false` for a replay.
    async fn remember_nonce(&self, purpose: &str, nonce: &str, until: Timestamp) -> Result<bool, SentinelError>;

    /// Prunes expired idempotency keys and nonces.
    async fn prune(&self, options: PruneOptions) -> Result<PruneResult, SentinelError>;
}
