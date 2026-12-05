//! MACs with secrets the caller holds (webhook secrets, partner keys).

use crate::enums::Algorithm;
use crate::error::SentinelError;
use crate::macs;

/// MACs a message with a caller-held secret.
#[derive(Debug, Clone, Default)]
pub struct SignWithSecret;

impl SignWithSecret {
    /// The raw HMAC of `message` under `secret`.
    ///
    /// # Errors
    ///
    /// A non-HMAC algorithm, or an empty secret.
    pub fn execute(&self, message: &[u8], secret: &[u8], algorithm: Algorithm) -> Result<Vec<u8>, SentinelError> {
        macs::sign_with_secret(message, secret, algorithm)
    }
}

/// Verifies a MAC against 1–8 caller-held secrets in constant time.
#[derive(Debug, Clone, Default)]
pub struct VerifyWithSecrets;

impl VerifyWithSecrets {
    /// The index of the secret the MAC matches.
    ///
    /// # Errors
    ///
    /// A non-HMAC algorithm, no secrets, more than eight, or an empty one.
    pub fn execute(
        &self,
        message: &[u8],
        mac: &[u8],
        secrets: &[&[u8]],
        algorithm: Algorithm,
    ) -> Result<Option<usize>, SentinelError> {
        macs::verify_with_secrets(message, mac, secrets, algorithm)
    }
}
