//! RFC 9421 HTTP message signatures: sign outgoing requests, verify incoming requests and
//! responses.

use bytes::Bytes;

use crate::error::SentinelError;
use crate::events::{HttpSignatureRejected, fire};
use crate::http::components::Message;
use crate::http::signatures::{self, DeferredSignature, SigningOptions, VerifiedSignature};
use crate::stores::KeyStores;
use crate::support::clock;

/// Signs an outgoing request.
#[derive(Debug, Clone, Default)]
pub struct SignRequest;

impl SignRequest {
    /// Signs `request` with the key `key_id`.
    ///
    /// # Errors
    ///
    /// Invalid options, an unknown key, or a key that can't sign.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        request: http::Request<Bytes>,
        key_id: &str,
        options: &SigningOptions,
    ) -> Result<http::Request<Bytes>, SentinelError> {
        signatures::sign(stores, request, key_id, options).await
    }
}

/// Fires [`HttpSignatureRejected`] for a rejection (PHP: every verify action does), then passes
/// the outcome on.
async fn reported<T>(outcome: Result<T, SentinelError>, method: &str, path: &str) -> Result<T, SentinelError> {
    if let Err(SentinelError::SignatureRejected { reason, key_id }) = &outcome {
        fire(HttpSignatureRejected {
            reason: *reason,
            key_id: key_id.clone(),
            method: method.to_owned(),
            path: path.to_owned(),
        })
        .await;
    }
    outcome
}

/// Verifies an incoming request's signature and remembers its nonce.
#[derive(Debug, Clone, Default)]
pub struct VerifyRequestSignature;

impl VerifyRequestSignature {
    /// Verifies `message` against the profile `profile` (the default one otherwise).
    ///
    /// # Errors
    ///
    /// [`SentinelError::SignatureRejected`], an unknown profile, or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        let settings = signatures::profile(stores.config(), profile)?;
        let outcome = signatures::verify(stores, message, settings, clock::seconds(clock::now())).await;
        reported(outcome, &message.method, &message.path).await
    }
}

/// Verifies an incoming request's signature like [`VerifyRequestSignature`], but leaves its
/// nonce for [`CommitSignatureNonce`]: a request the caller then refuses keeps the nonce free for
/// the sender's retry.
#[derive(Debug, Clone, Default)]
pub struct VerifyRequestSignatureDeferred;

impl VerifyRequestSignatureDeferred {
    /// Verifies `message` against the profile `profile` (the default one otherwise).
    ///
    /// # Errors
    ///
    /// [`SentinelError::SignatureRejected`] (with [`HttpSignatureRejected`] fired), an unknown
    /// profile, or a nonce store failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        message: &Message,
        profile: Option<&str>,
    ) -> Result<DeferredSignature, SentinelError> {
        let settings = signatures::profile(stores.config(), profile)?;
        let outcome = signatures::verify_deferred(stores, message, settings, clock::seconds(clock::now())).await;
        reported(outcome, &message.method, &message.path).await
    }
}

/// Records the nonce of a [`DeferredSignature`], once.
#[derive(Debug, Clone, Default)]
pub struct CommitSignatureNonce;

impl CommitSignatureNonce {
    /// Commits `deferred`'s nonce.
    ///
    /// # Errors
    ///
    /// [`SentinelError::SignatureRejected`] (`replayed`, `too_old`, with [`HttpSignatureRejected`]
    /// fired), or a nonce store failure.
    pub async fn execute(&self, deferred: &DeferredSignature) -> Result<VerifiedSignature, SentinelError> {
        let outcome = signatures::commit_nonce(deferred, clock::seconds(clock::now())).await;
        reported(outcome, &deferred.method, &deferred.path).await
    }
}

/// Verifies a signed response from a peer.
#[derive(Debug, Clone, Default)]
pub struct VerifyResponseSignature;

impl VerifyResponseSignature {
    /// Verifies `response` against the profile `profile` (the default one otherwise).
    ///
    /// # Errors
    ///
    /// [`SentinelError::SignatureRejected`], an unknown profile, or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        response: &http::Response<Bytes>,
        profile: Option<&str>,
    ) -> Result<VerifiedSignature, SentinelError> {
        let settings = signatures::profile(stores.config(), profile)?;
        let status = response.status().as_u16();
        let message = Message::response(status, response.headers(), response.body().clone());
        let outcome = signatures::verify(stores, &message, settings, clock::seconds(clock::now())).await;
        reported(outcome, "RESPONSE", &status.to_string()).await
    }
}
