//! The ledger: checkpoints and verification.

use crate::error::SentinelError;
use crate::seals::ledger::{self, CheckpointResult, LedgerReport, LedgerVerifyOptions};
use crate::stores::KeyStores;

/// Checkpoints the pending ledger entries and publishes the newest checkpoint to the anchors.
#[derive(Debug, Clone, Default)]
pub struct CreateCheckpoint;

impl CreateCheckpoint {
    /// One batch of at most `batch_size` entries (the `ledger_batch_size` setting otherwise, 1000 by default); `None` when
    /// nothing is pending.
    ///
    /// # Errors
    ///
    /// No ledger signing key, a race lost 25 times, or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        batch_size: Option<usize>,
    ) -> Result<Option<CheckpointResult>, SentinelError> {
        ledger::checkpoint(stores, batch_size).await
    }
}

/// Verifies the ledger end to end.
#[derive(Debug, Clone, Default)]
pub struct VerifyLedger;

impl VerifyLedger {
    /// Verifies the ledger with `options`.
    ///
    /// # Errors
    ///
    /// An unknown anchor, or a database failure.
    pub async fn execute(
        &self,
        stores: &KeyStores,
        options: &LedgerVerifyOptions,
    ) -> Result<LedgerReport, SentinelError> {
        ledger::verify(stores, options).await
    }
}
