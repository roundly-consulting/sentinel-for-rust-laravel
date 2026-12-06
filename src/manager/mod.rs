//! The contract's implementation: thin methods that run an action each (the PHP
//! `SentinelManager`).

pub(crate) mod sealables;

use std::sync::Arc;

use bytes::Bytes;
use laravel::container::Registrar;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::health::CheckInstallation;
use crate::actions::idempotency::{
    BeginIdempotentRequest, CompleteIdempotentRequest, ForgetIdempotencyKey, JsonCallback, ReleaseIdempotentRequest,
    RunIdempotent,
};
use crate::actions::keys::{
    ComputeMac, GenerateKey, ImportKey, ResealKeyEnvelopes, RetireKey, RevokeKey, RotateKey, VerifyMac,
};
use crate::actions::ledger::{CreateCheckpoint, VerifyLedger};
use crate::actions::macs::{SignWithSecret, VerifyWithSecrets};
use crate::actions::nonces::{ConsumeNonce, IssueNonce, RememberNonce};
use crate::actions::prune::Prune;
use crate::actions::seals::SealedWrite;
use crate::actions::signatures::{
    CommitSignatureNonce, SignRequest, VerifyRequestSignature, VerifyRequestSignatureDeferred, VerifyResponseSignature,
};
use crate::config::SentinelConfig;
use crate::contract::SentinelApi;
use crate::data::health::HealthReport;
use crate::data::keys as keys_input;
use crate::data::keys::{GeneratedKey, RotationResult};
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
use crate::seals::ledger::{self, CheckpointRecord, CheckpointResult, LedgerRecord, LedgerReport, LedgerVerifyOptions};
use crate::seals::{AcknowledgementPolicy, AcknowledgementResult, SealRecord, SealResult, VerificationResult};
use crate::stores::{KeyInfo, KeyReseal, KeyStores};
use crate::support::host_key;

/// The package's API.
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelManager;

impl SentinelManager {
    fn stores() -> KeyStores {
        KeyStores::current()
    }

    fn config() -> SentinelConfig {
        SentinelConfig::current()
    }

    async fn policy() -> sealables::Policy {
        package_toolkit_for_rust_laravel::app::resolve::<dyn AcknowledgementPolicy>()
            .await
            .ok()
    }

    fn target(model: &ModelRef) -> Result<(sealables::Ops, crate::HostKey), SentinelError> {
        Ok((sealables::require(&model.kind)?, host_key(model)?))
    }
}

pub(crate) fn register(app: &mut Registrar) {
    app.instance_as(Arc::new(SentinelManager) as Arc<dyn SentinelApi>);
}

#[async_trait]
impl SentinelApi for SentinelManager {
    async fn seal(&self, request: SealRequest) -> Result<SealResult, SentinelError> {
        let (ops, id) = Self::target(&request.model)?;
        (ops.seal)(Self::stores(), id, request).await
    }

    async fn verify(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError> {
        let (ops, id) = Self::target(model)?;
        (ops.verify)(Self::stores(), id, seal.map(str::to_owned), VerificationContext::Api).await
    }

    async fn verify_or_fail(&self, model: &ModelRef, seal: Option<&str>) -> Result<VerificationResult, SentinelError> {
        let result = self.verify(model, seal).await?;
        if result.is_intact() {
            Ok(result)
        } else {
            Err(SentinelError::TamperedModel {
                kind: result.sealable_type,
                id: result.sealable_id,
                status: result.status,
            })
        }
    }

    async fn verify_all(&self, model: &ModelRef) -> Result<VerificationReport, SentinelError> {
        let (ops, id) = Self::target(model)?;
        Ok(VerificationReport {
            results: (ops.verify_all)(Self::stores(), id, VerificationContext::Api).await?,
        })
    }

    async fn verify_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<VerificationResult, SentinelError> {
        let (ops, id) = Self::target(model)?;
        (ops.verify)(Self::stores(), id, seal.map(str::to_owned), context).await
    }

    async fn verify_all_in(
        &self,
        context: VerificationContext,
        model: &ModelRef,
    ) -> Result<VerificationReport, SentinelError> {
        let (ops, id) = Self::target(model)?;
        Ok(VerificationReport {
            results: (ops.verify_all)(Self::stores(), id, context).await?,
        })
    }

    async fn retrieved(&self, model: &ModelRef) -> Result<(), SentinelError> {
        // VerifyRetrievedModel runs through the registered model's operations.
        let (ops, id) = Self::target(model)?;
        (ops.retrieved)(Self::stores(), id).await.map(|_| ())
    }

    async fn inspect_values(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
    ) -> Result<Option<Vec<(String, String)>>, SentinelError> {
        // InspectModel runs through the registered model's operations.
        let (ops, id) = Self::target(model)?;
        (ops.values)(Self::stores(), id, seal.map(str::to_owned)).await
    }

    async fn check(&self) -> Result<HealthReport, SentinelError> {
        Ok(CheckInstallation.execute(&Self::stores()).await)
    }

    async fn verify_many(&self, models: &[ModelRef], seal: Option<&str>) -> Result<VerificationReport, SentinelError> {
        let mut results = Vec::with_capacity(models.len());
        for model in models {
            let (ops, id) = Self::target(model)?;
            results.push(
                (ops.verify)(
                    Self::stores(),
                    id,
                    seal.map(str::to_owned),
                    VerificationContext::Collection,
                )
                .await?,
            );
        }
        Ok(VerificationReport { results })
    }

    async fn is_intact(&self, model: &ModelRef) -> Result<bool, SentinelError> {
        Ok(self.verify_all(model).await?.all_intact())
    }

    async fn acknowledge(&self, request: AcknowledgeTampering) -> Result<AcknowledgementResult, SentinelError> {
        let (ops, id) = Self::target(&request.model)?;
        (ops.acknowledge)(Self::stores(), Self::policy().await, id, request).await
    }

    async fn unseal(&self, request: AcknowledgeTampering) -> Result<bool, SentinelError> {
        let (ops, id) = Self::target(&request.model)?;
        (ops.unseal)(Self::stores(), Self::policy().await, id, request).await
    }

    async fn persist(
        &self,
        kind: &str,
        id: Option<crate::HostKey>,
        operation: PersistOperation,
        write: SealedWrite,
    ) -> Result<Option<crate::HostKey>, SentinelError> {
        let ops = sealables::require(kind)?;
        (ops.persist)(Self::stores(), id, operation, write).await
    }

    async fn ledger_history(
        &self,
        model: &ModelRef,
        seal: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LedgerRecord>, SentinelError> {
        let (ops, id) = Self::target(model)?;
        (ops.history)(Self::stores(), id, seal.map(str::to_owned), limit).await
    }

    async fn current_seal(&self, model: &ModelRef, seal: Option<&str>) -> Result<Option<SealRecord>, SentinelError> {
        let (ops, id) = Self::target(model)?;
        (ops.current)(Self::stores(), id, seal.map(str::to_owned)).await
    }

    async fn scan(&self, options: ScanOptions) -> Result<ScanReport, SentinelError> {
        let ops = sealables::require(&options.model)?;
        (ops.scan)(Self::stores(), options).await
    }

    async fn reseal(&self, options: ResealOptions) -> Result<ResealReport, SentinelError> {
        let ops = sealables::require(&options.model)?;
        (ops.reseal)(Self::stores(), Self::policy().await, options).await
    }

    async fn seal_missing(&self, options: BaselineOptions) -> Result<ResealReport, SentinelError> {
        let ops = sealables::require(&options.model)?;
        (ops.seal_missing)(Self::stores(), options).await
    }

    async fn reseal_where(&self, request: ResealWhere) -> Result<ResealReport, SentinelError> {
        let ops = sealables::require(&request.model)?;
        (ops.reseal_where)(Self::stores(), Self::policy().await, request).await
    }

    async fn update_and_reseal(&self, request: UpdateAndReseal) -> Result<ResealReport, SentinelError> {
        let ops = sealables::require(&request.model)?;
        (ops.update_and_reseal)(Self::stores(), request).await
    }

    fn sealables(&self) -> Vec<String> {
        sealables::all()
    }

    async fn checkpoint(&self, batch_size: Option<usize>) -> Result<Option<CheckpointResult>, SentinelError> {
        CreateCheckpoint.execute(&Self::stores(), batch_size).await
    }

    async fn verify_ledger(&self, options: LedgerVerifyOptions) -> Result<LedgerReport, SentinelError> {
        VerifyLedger.execute(&Self::stores(), &options).await
    }

    async fn ledger_head(&self) -> Result<Option<CheckpointRecord>, SentinelError> {
        ledger::ledger_head().await
    }

    async fn generate_key(&self, request: keys_input::GenerateKey) -> Result<GeneratedKey, SentinelError> {
        GenerateKey.execute(&Self::stores(), request).await
    }

    async fn import_key(&self, request: keys_input::ImportKey) -> Result<KeyInfo, SentinelError> {
        ImportKey.execute(&Self::stores(), request).await
    }

    async fn rotate_key(&self, request: keys_input::RotateKey) -> Result<RotationResult, SentinelError> {
        RotateKey.execute(&Self::stores(), request).await
    }

    async fn revoke_key(&self, request: keys_input::RevokeKey) -> Result<KeyInfo, SentinelError> {
        RevokeKey.execute(&Self::stores(), request).await
    }

    async fn retire_key(&self, ring: &str, key_id: &str) -> Result<KeyInfo, SentinelError> {
        RetireKey.execute(&Self::stores(), ring, key_id).await
    }

    async fn list_keys(&self, ring: Option<&str>) -> Result<Vec<KeyInfo>, SentinelError> {
        Self::stores().all(ring).await
    }

    async fn reseal_key_envelopes(&self, ring: Option<&str>, dry_run: bool) -> Result<Vec<KeyReseal>, SentinelError> {
        ResealKeyEnvelopes.execute(&Self::stores(), ring, dry_run).await
    }

    async fn mac(&self, ring: &str, message: &[u8]) -> Result<IssuedMac, SentinelError> {
        ComputeMac.execute(&Self::stores(), ring, message).await
    }

    async fn verify_mac(&self, ring: &str, key_id: &str, message: &[u8], mac: &str) -> Result<KeyInfo, SentinelError> {
        VerifyMac.execute(&Self::stores(), ring, key_id, message, mac).await
    }

    fn sign_with_secret(&self, message: &[u8], secret: &[u8], algorithm: Algorithm) -> Result<Vec<u8>, SentinelError> {
        SignWithSecret.execute(message, secret, algorithm)
    }

    fn verify_with_secrets(
        &self,
        message: &[u8],
        mac: &[u8],
        secrets: &[&[u8]],
        algorithm: Algorithm,
    ) -> Result<Option<usize>, SentinelError> {
        VerifyWithSecrets.execute(message, mac, secrets, algorithm)
    }

    async fn sign_request(
        &self,
        request: http::Request<Bytes>,
        key_id: &str,
        options: &SigningOptions,
    ) -> Result<http::Request<Bytes>, SentinelError> {
        SignRequest.execute(&Self::stores(), request, key_id, options).await
    }

    async fn verify_request_signature(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        VerifyRequestSignature.execute(&Self::stores(), message, profile).await
    }

    async fn verify_request_signature_deferred(
        &self,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<DeferredSignature, SentinelError> {
        VerifyRequestSignatureDeferred
            .execute(&Self::stores(), message, profile)
            .await
    }

    async fn commit_signature_nonce(&self, deferred: &DeferredSignature) -> Result<VerifiedSignature, SentinelError> {
        CommitSignatureNonce.execute(deferred).await
    }

    async fn verify_response_signature(
        &self,
        response: &http::Response<Bytes>,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        VerifyResponseSignature
            .execute(&Self::stores(), response, profile)
            .await
    }

    async fn begin_idempotent_request(
        &self,
        request: &IdempotentRequest,
    ) -> Result<IdempotencyDecision, SentinelError> {
        BeginIdempotentRequest.execute(&Self::config(), request).await
    }

    async fn complete_idempotent_request(
        &self,
        request: &IdempotentRequest,
        snapshot: &ResponseSnapshot,
    ) -> Result<bool, SentinelError> {
        CompleteIdempotentRequest
            .execute(&Self::config(), request, snapshot)
            .await
    }

    async fn release_idempotent_request(&self, request: &IdempotentRequest) -> Result<(), SentinelError> {
        ReleaseIdempotentRequest.execute(request).await
    }

    async fn forget_idempotency_key(&self, key: &str, scope: &str) -> Result<bool, SentinelError> {
        ForgetIdempotencyKey.execute(key, scope).await
    }

    async fn run_idempotent(
        &self,
        call: &IdempotentCall,
        callback: JsonCallback,
    ) -> Result<IdempotentResult<serde_json::Value>, SentinelError> {
        RunIdempotent.execute(&Self::config(), call, callback).await
    }

    async fn issue_nonce(
        &self,
        purpose: &str,
        ttl: Option<i64>,
        subject: Option<&ModelRef>,
    ) -> Result<IssuedNonce, SentinelError> {
        IssueNonce.execute(&Self::config(), purpose, ttl, subject).await
    }

    async fn consume_nonce(
        &self,
        purpose: &str,
        nonce: &str,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError> {
        ConsumeNonce.execute(purpose, nonce, subject).await
    }

    async fn remember_nonce(&self, purpose: &str, nonce: &str, until: Timestamp) -> Result<bool, SentinelError> {
        RememberNonce.execute(purpose, nonce, until).await
    }

    async fn prune(&self, options: PruneOptions) -> Result<PruneResult, SentinelError> {
        Prune.execute(options).await
    }
}

#[cfg(test)]
mod tests {
    use super::SentinelManager;

    #[tokio::test]
    async fn outside_an_application_there_is_no_acknowledgement_policy() {
        // `laravel::resolve` panics without an application; the toolkit's resolve errors instead.
        assert!(SentinelManager::policy().await.is_none());
    }
}
