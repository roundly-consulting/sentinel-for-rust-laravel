//! RFC 9421 HTTP message signatures: sign outgoing requests, verify incoming requests and
//! responses.

use bytes::Bytes;

use crate::error::SentinelError;
use crate::http::components::Message;
use crate::http::signatures::{self, SigningOptions, VerifiedSignature};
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
        signatures::verify(stores, message, settings, clock::seconds(clock::now())).await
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
        let message = Message::response(response.status().as_u16(), response.headers(), response.body().clone());
        signatures::verify(stores, &message, settings, clock::seconds(clock::now())).await
    }
}
