//! One-time nonces: issue, consume, and remember a peer's nonce.

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::SentinelConfig;
use crate::error::SentinelError;
use crate::nonces::{self, IssuedNonce};

/// Issues a nonce for a purpose.
#[derive(Debug, Clone, Default)]
pub struct IssueNonce;

impl IssueNonce {
    /// Issues a nonce for `purpose`, living `ttl` seconds (`SENTINEL_NONCE_TTL` otherwise).
    ///
    /// # Errors
    ///
    /// An invalid purpose or TTL, or a database failure.
    pub async fn execute(
        &self,
        config: &SentinelConfig,
        purpose: &str,
        ttl: Option<i64>,
        subject: Option<&ModelRef>,
    ) -> Result<IssuedNonce, SentinelError> {
        nonces::issue(config, purpose, ttl, subject).await
    }
}

/// Consumes an issued nonce.
#[derive(Debug, Clone, Default)]
pub struct ConsumeNonce;

impl ConsumeNonce {
    /// `true` only for the first use before it expires, for the same subject.
    ///
    /// # Errors
    ///
    /// An invalid purpose, or a database failure.
    pub async fn execute(&self, purpose: &str, nonce: &str, subject: Option<&ModelRef>) -> Result<bool, SentinelError> {
        nonces::consume(purpose, nonce, subject).await
    }
}

/// Remembers a nonce a peer sent, so a replay is refused.
#[derive(Debug, Clone, Default)]
pub struct RememberNonce;

impl RememberNonce {
    /// `true` the first time `nonce` is seen for `purpose` before `until`.
    ///
    /// # Errors
    ///
    /// An invalid purpose, or a database failure.
    pub async fn execute(&self, purpose: &str, nonce: &str, until: Timestamp) -> Result<bool, SentinelError> {
        nonces::remember(purpose, nonce, until).await
    }
}
