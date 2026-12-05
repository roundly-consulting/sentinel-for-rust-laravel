//! Idempotency: claim a key, store the outcome, release or forget it, and run a callback once.

use std::future::Future;
use std::pin::Pin;

use crate::config::SentinelConfig;
use crate::error::SentinelError;
use crate::idempotency::{
    self, IdempotencyDecision, IdempotentCall, IdempotentRequest, IdempotentResult, ResponseSnapshot, key_digest,
};

/// A callback whose JSON value an idempotent run stores (the typed wrapper is
/// [`crate::idempotency::run`]).
pub type JsonCallback =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = Result<serde_json::Value, SentinelError>> + Send>> + Send>;

/// Claims an idempotency key, or says to replay, wait or reject.
#[derive(Debug, Clone, Default)]
pub struct BeginIdempotentRequest;

impl BeginIdempotentRequest {
    /// Begins `request`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(
        &self,
        config: &SentinelConfig,
        request: &IdempotentRequest,
    ) -> Result<IdempotencyDecision, SentinelError> {
        idempotency::begin(config, request).await
    }
}

/// Stores the outcome of a claimed key.
#[derive(Debug, Clone, Default)]
pub struct CompleteIdempotentRequest;

impl CompleteIdempotentRequest {
    /// Completes `request` with `snapshot`; `false` when the claim was lost.
    ///
    /// # Errors
    ///
    /// No `APP_KEY` to seal the snapshot with, or a database failure.
    pub async fn execute(
        &self,
        config: &SentinelConfig,
        request: &IdempotentRequest,
        snapshot: &ResponseSnapshot,
    ) -> Result<bool, SentinelError> {
        idempotency::complete(config, request, snapshot).await
    }
}

/// Gives a claimed key back (the request failed and may be retried).
#[derive(Debug, Clone, Default)]
pub struct ReleaseIdempotentRequest;

impl ReleaseIdempotentRequest {
    /// Releases `request`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self, request: &IdempotentRequest) -> Result<(), SentinelError> {
        idempotency::release(request).await
    }
}

/// Forgets the stored outcome of an idempotent run.
#[derive(Debug, Clone, Default)]
pub struct ForgetIdempotencyKey;

impl ForgetIdempotencyKey {
    /// Forgets `key` of `scope`; `false` when nothing was stored.
    ///
    /// # Errors
    ///
    /// An invalid key or scope, or a database failure.
    pub async fn execute(&self, key: &str, scope: &str) -> Result<bool, SentinelError> {
        IdempotentCall::new(key, scope).check()?;
        idempotency::forget(&key_digest(scope, "run", key.as_bytes())).await
    }
}

/// Runs a callback at most once per key, replaying its stored value afterwards.
#[derive(Debug, Clone, Default)]
pub struct RunIdempotent;

impl RunIdempotent {
    /// Runs `callback` under `call`.
    ///
    /// # Errors
    ///
    /// An invalid call, a reused or busy key, or the callback's own error.
    pub async fn execute(
        &self,
        config: &SentinelConfig,
        call: &IdempotentCall,
        callback: JsonCallback,
    ) -> Result<IdempotentResult<serde_json::Value>, SentinelError> {
        idempotency::run(config, call, async move || callback().await).await
    }
}
