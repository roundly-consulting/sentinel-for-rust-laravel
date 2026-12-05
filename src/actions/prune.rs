//! Pruning expired idempotency keys and nonces.

use crate::data::seals::{PruneOptions, PruneResult};
use crate::error::SentinelError;
use crate::support::clock;
use crate::{idempotency, nonces};

/// Deletes (or counts) expired idempotency keys and nonces.
#[derive(Debug, Clone, Default)]
pub struct Prune;

impl Prune {
    /// Prunes as `options` say.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self, options: PruneOptions) -> Result<PruneResult, SentinelError> {
        let now = clock::now();
        let idempotency_keys = match (options.idempotency, options.dry_run) {
            (false, _) => 0,
            (true, false) => idempotency::prune(now).await?,
            (true, true) => idempotency::count_expired(now).await?,
        };
        let nonces = match (options.nonces, options.dry_run) {
            (false, _) => 0,
            (true, false) => nonces::prune(now).await?,
            (true, true) => nonces::count_expired(now).await?,
        };
        Ok(PruneResult {
            idempotency_keys,
            nonces,
        })
    }
}
