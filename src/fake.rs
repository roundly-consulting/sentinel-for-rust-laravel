//! The fake: it records what the host asked for and still runs it (the PHP `SentinelFake`).

use std::sync::Mutex;

use bytes::Bytes;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::idempotency::JsonCallback;
use crate::actions::seals::SealedWrite;
use crate::contract::SentinelApi;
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
use crate::manager::SentinelManager;
use crate::nonces::IssuedNonce;
use crate::seals::ledger::{CheckpointRecord, CheckpointResult, LedgerRecord, LedgerReport, LedgerVerifyOptions};
use crate::seals::{AcknowledgementResult, SealRecord, SealResult, VerificationResult};
use crate::stores::{KeyInfo, KeyReseal};

/// One recorded call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `seal`.
    Sealed(ModelRef),
    /// `verify`, `verify_or_fail`, `verify_all`.
    Verified(ModelRef),
    /// `acknowledge`.
    Acknowledged(ModelRef),
    /// `unseal`.
    Unsealed(ModelRef),
    /// `persist` (morph type, operation).
    Persisted(String, PersistOperation),
    /// `scan` (morph type).
    Scanned(String),
    /// `reseal` (morph type).
    Resealed(String),
    /// `seal_missing` (morph type).
    Baselined(String),
    /// `reseal_where` (morph type).
    ResealedWhere(String),
    /// `update_and_reseal` (morph type).
    UpdatedAndResealed(String),
    /// `checkpoint`.
    Checkpointed,
    /// `retrieved` (a model loaded through `retrieve`).
    Retrieved(ModelRef),
    /// `check`.
    Checked,
    /// `verify_ledger`.
    LedgerVerified,
    /// `generate_key` (ring).
    KeyGenerated(String),
    /// `import_key` (ring, key id).
    KeyImported(String, String),
    /// `rotate_key` (ring).
    KeyRotated(String),
    /// `revoke_key` (ring, key id).
    KeyRevoked(String, String),
    /// `retire_key` (ring, key id).
    KeyRetired(String, String),
    /// `mac` (ring).
    Maced(String),
    /// `sign_request` (key id).
    RequestSigned(String),
    /// `verify_request_signature_deferred` (profile).
    SignatureVerifiedDeferred(Option<String>),
    /// `commit_signature_nonce` (key id).
    SignatureNonceCommitted(String),
    /// `issue_nonce` (purpose).
    NonceIssued(String),
    /// `prune`.
    Pruned,
}

/// Records every call and forwards it to the real manager, so tests see real rows and can still
/// assert what was asked for.
#[derive(Debug, Default)]
pub struct SentinelFake {
    inner: SentinelManager,
    calls: Mutex<Vec<Call>>,
}

impl SentinelFake {
    /// A fake with nothing recorded.
    pub fn new() -> Self {
        Self::default()
    }

    fn record(&self, call: Call) {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(call);
        }
    }

    /// Every recorded call, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().map_or_default(|calls| calls.clone())
    }

    fn has(&self, wanted: &Call) -> bool {
        self.calls().contains(wanted)
    }

    /// # Panics
    ///
    /// When `model` wasn't sealed.
    #[track_caller]
    pub fn assert_sealed(&self, model: &ModelRef) {
        assert!(
            self.has(&Call::Sealed(model.clone())),
            "expected [{}:{}] to be sealed",
            model.kind,
            model.id
        );
    }

    /// # Panics
    ///
    /// When anything was sealed.
    #[track_caller]
    pub fn assert_nothing_sealed(&self) {
        assert!(
            !self.calls().iter().any(|call| matches!(call, Call::Sealed(_))),
            "expected nothing to be sealed"
        );
    }

    /// # Panics
    ///
    /// When `model` wasn't verified.
    #[track_caller]
    pub fn assert_verified(&self, model: &ModelRef) {
        assert!(
            self.has(&Call::Verified(model.clone())),
            "expected [{}:{}] to be verified",
            model.kind,
            model.id
        );
    }

    /// # Panics
    ///
    /// When `model`'s tampering wasn't acknowledged.
    #[track_caller]
    pub fn assert_acknowledged(&self, model: &ModelRef) {
        assert!(
            self.has(&Call::Acknowledged(model.clone())),
            "expected [{}:{}] to be acknowledged",
            model.kind,
            model.id
        );
    }

    /// # Panics
    ///
    /// When no write of `kind` ran with `operation`.
    #[track_caller]
    pub fn assert_persisted(&self, kind: &str, operation: PersistOperation) {
        assert!(
            self.has(&Call::Persisted(kind.to_owned(), operation)),
            "expected a sealed {operation:?} of [{kind}]"
        );
    }

    /// # Panics
    ///
    /// When no checkpoint was asked for.
    #[track_caller]
    pub fn assert_checkpointed(&self) {
        assert!(self.has(&Call::Checkpointed), "expected a checkpoint");
    }

    /// # Panics
    ///
    /// When `ring` wasn't rotated.
    #[track_caller]
    pub fn assert_rotated(&self, ring: &str) {
        assert!(
            self.has(&Call::KeyRotated(ring.to_owned())),
            "expected ring [{ring}] to be rotated"
        );
    }

    /// # Panics
    ///
    /// When no request was signed with `key_id`.
    #[track_caller]
    pub fn assert_signed_with(&self, key_id: &str) {
        assert!(
            self.has(&Call::RequestSigned(key_id.to_owned())),
            "expected a request signed with [{key_id}]"
        );
    }

    /// Asserts a deferred request verify against `profile` (`None`: the default one).
    ///
    /// # Panics
    ///
    /// When there was none.
    #[track_caller]
    pub fn assert_signature_verified_deferred(&self, profile: Option<&str>) {
        assert!(
            self.has(&Call::SignatureVerifiedDeferred(profile.map(str::to_owned))),
            "expected a deferred signature verify against {profile:?}"
        );
    }
}

#[async_trait]
impl SentinelApi for SentinelFake {
    async fn seal(&self, request: SealRequest) -> Result<SealResult, SentinelError> {
        self.record(Call::Sealed(request.model.clone()));
        self.inner.seal(request).await
    }

    async fn verify(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.verify(model, seal).await
    }

    async fn verify_or_fail(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.verify_or_fail(model, seal).await
    }

    async fn verify_all(&self, model: &ModelRef) -> Result<VerificationReport, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.verify_all(model).await
    }

    async fn verify_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<VerificationResult, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.verify_in(context, model, seal).await
    }

    async fn verify_all_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
    ) -> Result<VerificationReport, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.verify_all_in(context, model).await
    }

    async fn retrieved(&self, model: &ModelRef) -> Result<(), SentinelError> {
        self.record(Call::Retrieved(model.clone()));
        self.inner.retrieved(model).await
    }

    async fn inspect_values(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<Option<Vec<(String, String)>>, SentinelError> {
        self.inner.inspect_values(model, seal).await
    }

    async fn check(&self) -> Result<HealthReport, SentinelError> {
        self.record(Call::Checked);
        self.inner.check().await
    }

    async fn verify_many(&self, models: &[ModelRef], seal: Option<&str>) -> Result<VerificationReport, SentinelError> {
        for model in models {
            self.record(Call::Verified(model.clone()));
        }
        self.inner.verify_many(models, seal).await
    }

    async fn is_intact(&self, model: &ModelRef) -> Result<bool, SentinelError> {
        self.record(Call::Verified(model.clone()));
        self.inner.is_intact(model).await
    }

    async fn acknowledge(&self, request: AcknowledgeTampering) -> Result<AcknowledgementResult, SentinelError> {
        self.record(Call::Acknowledged(request.model.clone()));
        self.inner.acknowledge(request).await
    }

    async fn unseal(&self, request: AcknowledgeTampering) -> Result<bool, SentinelError> {
        self.record(Call::Unsealed(request.model.clone()));
        self.inner.unseal(request).await
    }

    async fn persist(
        &self,
        kind: &str,
        id: Option<crate::HostKey>,
        operation: PersistOperation,
        write: SealedWrite,
    ) -> Result<Option<crate::HostKey>, SentinelError> {
        self.record(Call::Persisted(kind.to_owned(), operation));
        self.inner.persist(kind, id, operation, write).await
    }

    async fn ledger_history(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LedgerRecord>, SentinelError> {
        self.inner.ledger_history(model, seal, limit).await
    }

    async fn current_seal(&self, model: &ModelRef, seal: Option<&str>) -> Result<Option<SealRecord>, SentinelError> {
        self.inner.current_seal(model, seal).await
    }

    async fn scan(&self, options: ScanOptions) -> Result<ScanReport, SentinelError> {
        self.record(Call::Scanned(options.model.clone()));
        self.inner.scan(options).await
    }

    async fn reseal(&self, options: ResealOptions) -> Result<ResealReport, SentinelError> {
        self.record(Call::Resealed(options.model.clone()));
        self.inner.reseal(options).await
    }

    async fn seal_missing(&self, options: BaselineOptions) -> Result<ResealReport, SentinelError> {
        self.record(Call::Baselined(options.model.clone()));
        self.inner.seal_missing(options).await
    }

    async fn reseal_where(&self, request: ResealWhere) -> Result<ResealReport, SentinelError> {
        self.record(Call::ResealedWhere(request.model.clone()));
        self.inner.reseal_where(request).await
    }

    async fn update_and_reseal(&self, request: UpdateAndReseal) -> Result<ResealReport, SentinelError> {
        self.record(Call::UpdatedAndResealed(request.model.clone()));
        self.inner.update_and_reseal(request).await
    }

    fn sealables(&self) -> Vec<String> {
        self.inner.sealables()
    }

    async fn checkpoint(&self, batch_size: Option<usize>) -> Result<Option<CheckpointResult>, SentinelError> {
        self.record(Call::Checkpointed);
        self.inner.checkpoint(batch_size).await
    }

    async fn verify_ledger(&self, options: LedgerVerifyOptions) -> Result<LedgerReport, SentinelError> {
        self.record(Call::LedgerVerified);
        self.inner.verify_ledger(options).await
    }

    async fn ledger_head(&self) -> Result<Option<CheckpointRecord>, SentinelError> {
        self.inner.ledger_head().await
    }

    async fn generate_key(&self, request: GenerateKey) -> Result<GeneratedKey, SentinelError> {
        self.record(Call::KeyGenerated(request.ring.clone()));
        self.inner.generate_key(request).await
    }

    async fn import_key(&self, request: ImportKey) -> Result<KeyInfo, SentinelError> {
        self.record(Call::KeyImported(request.ring.clone(), request.key_id.clone()));
        self.inner.import_key(request).await
    }

    async fn rotate_key(&self, request: RotateKey) -> Result<RotationResult, SentinelError> {
        self.record(Call::KeyRotated(request.ring.clone()));
        self.inner.rotate_key(request).await
    }

    async fn revoke_key(&self, request: RevokeKey) -> Result<KeyInfo, SentinelError> {
        self.record(Call::KeyRevoked(request.ring.clone(), request.key_id.clone()));
        self.inner.revoke_key(request).await
    }

    async fn retire_key(&self, ring: &str, key_id: &str) -> Result<KeyInfo, SentinelError> {
        self.record(Call::KeyRetired(ring.to_owned(), key_id.to_owned()));
        self.inner.retire_key(ring, key_id).await
    }

    async fn list_keys(&self, ring: Option<&str>) -> Result<Vec<KeyInfo>, SentinelError> {
        self.inner.list_keys(ring).await
    }

    async fn reseal_key_envelopes(&self, ring: Option<&str>, dry_run: bool) -> Result<Vec<KeyReseal>, SentinelError> {
        self.inner.reseal_key_envelopes(ring, dry_run).await
    }

    async fn mac(&self, ring: &str, message: &[u8]) -> Result<IssuedMac, SentinelError> {
        self.record(Call::Maced(ring.to_owned()));
        self.inner.mac(ring, message).await
    }

    async fn verify_mac(&self, ring: &str, key_id: &str, message: &[u8], mac: &str) -> Result<KeyInfo, SentinelError> {
        self.inner.verify_mac(ring, key_id, message, mac).await
    }

    fn sign_with_secret(&self, message: &[u8], secret: &[u8], algorithm: Algorithm) -> Result<Vec<u8>, SentinelError> {
        self.inner.sign_with_secret(message, secret, algorithm)
    }

    fn verify_with_secrets(
        &self,
        message: &[u8],
        mac: &[u8],
        secrets: &[&[u8]],
        algorithm: Algorithm,
    ) -> Result<Option<usize>, SentinelError> {
        self.inner.verify_with_secrets(message, mac, secrets, algorithm)
    }

    async fn sign_request(
        &self,
        request: http::Request<Bytes>,
        key_id: &str,
        options: &SigningOptions,
    ) -> Result<http::Request<Bytes>, SentinelError> {
        self.record(Call::RequestSigned(key_id.to_owned()));
        self.inner.sign_request(request, key_id, options).await
    }

    async fn verify_request_signature(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        self.inner.verify_request_signature(message, profile).await
    }

    async fn verify_request_signature_deferred(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<DeferredSignature, SentinelError> {
        self.record(Call::SignatureVerifiedDeferred(profile.map(str::to_owned)));
        self.inner.verify_request_signature_deferred(message, profile).await
    }

    async fn commit_signature_nonce(&self, deferred: &DeferredSignature) -> Result<VerifiedSignature, SentinelError> {
        self.record(Call::SignatureNonceCommitted(deferred.signature.key_id.clone()));
        self.inner.commit_signature_nonce(deferred).await
    }

    async fn verify_response_signature(
        &self,
        response: &http::Response<Bytes>,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        self.inner.verify_response_signature(response, profile).await
    }

    async fn begin_idempotent_request(
        &self,
        request: &IdempotentRequest,
    ) -> Result<IdempotencyDecision, SentinelError> {
        self.inner.begin_idempotent_request(request).await
    }

    async fn complete_idempotent_request(
        &self,
        request: &IdempotentRequest,
        snapshot: &ResponseSnapshot,
    ) -> Result<bool, SentinelError> {
        self.inner.complete_idempotent_request(request, snapshot).await
    }

    async fn release_idempotent_request(&self, request: &IdempotentRequest) -> Result<(), SentinelError> {
        self.inner.release_idempotent_request(request).await
    }

    async fn forget_idempotency_key(&self, key: &str, scope: &str) -> Result<bool, SentinelError> {
        self.inner.forget_idempotency_key(key, scope).await
    }

    async fn run_idempotent(
        &self,
        call: &IdempotentCall,
        callback: JsonCallback,
    ) -> Result<IdempotentResult<serde_json::Value>, SentinelError> {
        self.inner.run_idempotent(call, callback).await
    }

    async fn issue_nonce(
        &self,
        purpose: &str,
        ttl: Option<i64>,
        subject: Option<&ModelRef>,
    ) -> Result<IssuedNonce, SentinelError> {
        self.record(Call::NonceIssued(purpose.to_owned()));
        self.inner.issue_nonce(purpose, ttl, subject).await
    }

    async fn consume_nonce(
        &self,
        purpose: &str,
        nonce: &str,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError> {
        self.inner.consume_nonce(purpose, nonce, subject).await
    }

    async fn remember_nonce(&self, purpose: &str, nonce: &str, until: Timestamp) -> Result<bool, SentinelError> {
        self.inner.remember_nonce(purpose, nonce, until).await
    }

    async fn prune(&self, options: PruneOptions) -> Result<PruneResult, SentinelError> {
        self.record(Call::Pruned);
        self.inner.prune(options).await
    }
}
