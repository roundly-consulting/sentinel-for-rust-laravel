//! Inputs and results of the sealed-model operations.

use std::fmt;
use std::sync::Arc;

use laravel::db::{Builder, Expr, IntoExpr};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::Serialize;

use crate::enums::VerificationStatus;
use crate::seals::VerificationResult;

/// Seal one model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRequest {
    /// The model.
    pub model: ModelRef,
    /// The seal (the model's first one otherwise).
    pub seal: Option<String>,
    /// Why (recorded in the ledger).
    pub reason: Option<String>,
    /// Who.
    pub actor: Option<ModelRef>,
}

impl SealRequest {
    /// Seals `model` with its first seal.
    pub const fn new(model: ModelRef) -> Self {
        Self {
            model,
            seal: None,
            reason: None,
            actor: None,
        }
    }

    /// Uses the seal `seal`.
    #[must_use]
    pub fn seal(mut self, seal: impl Into<String>) -> Self {
        self.seal = Some(seal.into());
        self
    }

    /// Records why.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Records who.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// Acknowledge an out-of-band change, or unseal a model: both need a reason and pass the host's
/// [`AcknowledgementPolicy`](crate::seals::AcknowledgementPolicy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcknowledgeTampering {
    /// The model.
    pub model: ModelRef,
    /// Why (required, at most `SENTINEL_REASON_MAX_LENGTH` characters).
    pub reason: String,
    /// The seal (the model's first one otherwise).
    pub seal: Option<String>,
    /// Who.
    pub actor: Option<ModelRef>,
}

impl AcknowledgeTampering {
    /// Acknowledges `model`'s first seal for `reason`.
    pub fn new(model: ModelRef, reason: impl Into<String>) -> Self {
        Self {
            model,
            reason: reason.into(),
            seal: None,
            actor: None,
        }
    }

    /// Uses the seal `seal`.
    #[must_use]
    pub fn seal(mut self, seal: impl Into<String>) -> Self {
        self.seal = Some(seal.into());
        self
    }

    /// Records who.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// What a sealed write does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistOperation {
    /// A new row.
    Create,
    /// An update.
    Update,
    /// A delete.
    Delete,
    /// A soft delete: the write sets the deleted-at column; the seals covering it (or
    /// `updated_at`, or with computed fields) are re-sealed. A restore is an `Update`.
    SoftDelete,
}

type Narrow = dyn Fn(Builder) -> Builder + Send + Sync;

/// Narrows the rows a bulk run walks (PHP's `where` closure): it gets the model's table query and
/// adds conditions. It filters, never orders: the run pages by key and drops any order it adds.
///
/// ```ignore
/// RowFilter::new(|query| query.filter(laravel::db::col("status").eq("draft")))
/// ```
#[derive(Clone)]
pub struct RowFilter(Arc<Narrow>);

impl RowFilter {
    /// A filter from a function over the table query.
    pub fn new<F>(filter: F) -> Self
    where
        F: Fn(Builder) -> Builder + Send + Sync + 'static,
    {
        Self(Arc::new(filter))
    }

    /// Applies the filter to `query`, dropping any order it set.
    pub(crate) fn apply(&self, query: Builder) -> Builder {
        (self.0)(query).unordered()
    }
}

impl fmt::Debug for RowFilter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RowFilter(..)")
    }
}

/// Two filters are equal when they are the same function.
impl PartialEq for RowFilter {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for RowFilter {}

type Report = dyn Fn(u64) + Send + Sync;

/// Called after each chunk of a bulk run with the rows processed so far (PHP's `progress`).
#[derive(Clone)]
pub struct Progress(Arc<Report>);

impl Progress {
    /// A progress callback.
    pub fn new<F>(callback: F) -> Self
    where
        F: Fn(u64) + Send + Sync + 'static,
    {
        Self(Arc::new(callback))
    }

    /// Reports `processed` rows.
    pub(crate) fn report(&self, processed: u64) {
        (self.0)(processed);
    }
}

impl fmt::Debug for Progress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Progress(..)")
    }
}

/// Two callbacks are equal when they are the same function.
impl PartialEq for Progress {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Progress {}

/// Verify every row of a sealable model type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// The morph type.
    pub model: String,
    /// The seal (every seal otherwise).
    pub seal: Option<String>,
    /// The page size (500 by default).
    pub chunk: usize,
    /// Also cross-check the ledger (the default).
    pub check_ledger: bool,
    /// At most this many rows.
    pub limit: Option<usize>,
    /// At most this many findings kept (1000 by default).
    pub max_findings: usize,
    /// Fail before scanning when a sealed column is missing from the table.
    pub check_schema: bool,
    /// Only the rows this filter selects (PHP's `where`).
    pub filter: Option<RowFilter>,
    /// Called after each chunk with the rows processed so far.
    pub progress: Option<Progress>,
}

impl ScanOptions {
    /// Scans every row of the morph type `model`.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            seal: None,
            chunk: 500,
            check_ledger: true,
            limit: None,
            max_findings: 1000,
            check_schema: false,
            filter: None,
            progress: None,
        }
    }

    /// Only the rows `filter` selects.
    #[must_use]
    pub fn filtered(mut self, filter: RowFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Calls `progress` after each chunk.
    #[must_use]
    pub fn on_progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Only the seal `seal`.
    #[must_use]
    pub fn seal(mut self, seal: impl Into<String>) -> Self {
        self.seal = Some(seal.into());
        self
    }

    /// At most `limit` rows.
    #[must_use]
    pub const fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }
}

/// How many verdicts had one status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StatusCount {
    /// The status.
    pub status: VerificationStatus,
    /// How many.
    pub count: u64,
}

/// A scan's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    /// Verdicts made.
    pub scanned: u64,
    /// Verdicts per status.
    pub counts: Vec<StatusCount>,
    /// The failures (at most `max_findings`).
    pub findings: Vec<VerificationResult>,
    /// Whether findings were left out.
    pub truncated: bool,
}

impl ScanReport {
    /// How many verdicts had `status`.
    pub fn count(&self, status: VerificationStatus) -> u64 {
        self.counts
            .iter()
            .find(|count| count.status == status)
            .map_or(0, |count| count.count)
    }

    /// Whether any finding has one of these statuses (any finding when empty).
    pub fn has_findings(&self, fail_on: &[VerificationStatus]) -> bool {
        self.findings
            .iter()
            .any(|finding| fail_on.is_empty() || fail_on.contains(&finding.status))
    }
}

/// Re-seal every row of a sealable model type (after a rotation, or acknowledging changes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResealOptions {
    /// The morph type.
    pub model: String,
    /// The seal (every seal otherwise).
    pub seal: Option<String>,
    /// Only rows sealed with this key id.
    pub from_key_id: Option<String>,
    /// Only `outdated` rows.
    pub only_outdated: bool,
    /// The page size (500 by default).
    pub chunk: usize,
    /// Count without writing.
    pub dry_run: bool,
    /// Acknowledge failing rows for this reason (they are skipped otherwise).
    pub acknowledge_reason: Option<String>,
    /// Who.
    pub actor: Option<ModelRef>,
    /// Only rows of an older canonical format (PHP's `upgradeFormat`; every row has the current
    /// format today, so this re-seals nothing it would rotate).
    pub upgrade_format: bool,
    /// Called after each chunk with the rows processed so far.
    pub progress: Option<Progress>,
}

impl ResealOptions {
    /// Re-seals every row of the morph type `model`.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            seal: None,
            from_key_id: None,
            only_outdated: false,
            chunk: 500,
            dry_run: false,
            acknowledge_reason: None,
            actor: None,
            upgrade_format: false,
            progress: None,
        }
    }

    /// Only rows of an older canonical format.
    #[must_use]
    pub const fn upgrade_format(mut self) -> Self {
        self.upgrade_format = true;
        self
    }

    /// Calls `progress` after each chunk.
    #[must_use]
    pub fn on_progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Only the seal `seal`.
    #[must_use]
    pub fn seal(mut self, seal: impl Into<String>) -> Self {
        self.seal = Some(seal.into());
        self
    }

    /// Only rows sealed with `key_id`.
    #[must_use]
    pub fn from_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.from_key_id = Some(key_id.into());
        self
    }

    /// Only `outdated` rows.
    #[must_use]
    pub const fn only_outdated(mut self) -> Self {
        self.only_outdated = true;
        self
    }

    /// Counts without writing.
    #[must_use]
    pub const fn dry_run(mut self) -> Self {
        self.dry_run = true;
        self
    }

    /// Acknowledges failing rows for `reason`.
    #[must_use]
    pub fn acknowledge(mut self, reason: impl Into<String>) -> Self {
        self.acknowledge_reason = Some(reason.into());
        self
    }
}

/// Seal every row of a model type that has no seal yet (a baseline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineOptions {
    /// The morph type.
    pub model: String,
    /// The seal (every seal otherwise).
    pub seal: Option<String>,
    /// Why (required).
    pub reason: String,
    /// The page size (500 by default).
    pub chunk: usize,
    /// Who.
    pub actor: Option<ModelRef>,
}

impl BaselineOptions {
    /// Baselines the morph type `model` for `reason`.
    pub fn new(model: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            seal: None,
            reason: reason.into(),
            chunk: 500,
            actor: None,
        }
    }
}

/// Acknowledge every row a filter selects (PHP's `resealWhere`): each row that isn't intact is
/// re-sealed with the reason and actor in its ledger entry; intact rows are untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResealWhere {
    /// The morph type.
    pub model: String,
    /// The rows.
    pub filter: RowFilter,
    /// Why (required).
    pub reason: String,
    /// Who.
    pub actor: Option<ModelRef>,
    /// The seal (every seal otherwise).
    pub seal: Option<String>,
    /// The page size (500 by default).
    pub chunk: usize,
}

impl ResealWhere {
    /// Acknowledges the rows of `model` that `filter` selects, for `reason`.
    pub fn new(model: impl Into<String>, filter: RowFilter, reason: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            filter,
            reason: reason.into(),
            actor: None,
            seal: None,
            chunk: 500,
        }
    }

    /// Only the seal `seal`.
    #[must_use]
    pub fn seal(mut self, seal: impl Into<String>) -> Self {
        self.seal = Some(seal.into());
        self
    }

    /// Who.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// A deliberate mass update (PHP's `updateAndReseal`): every selected row must verify intact
/// first (else nothing is written), then the update runs and each row is re-sealed for the reason.
#[derive(Debug, Clone)]
pub struct UpdateAndReseal {
    /// The morph type.
    pub model: String,
    /// The rows.
    pub filter: RowFilter,
    /// The columns to set.
    pub values: Vec<(String, Expr)>,
    /// Why (required).
    pub reason: String,
    /// Who.
    pub actor: Option<ModelRef>,
    /// The page size (500 by default).
    pub chunk: usize,
}

impl UpdateAndReseal {
    /// Updates the rows of `model` that `filter` selects, for `reason`; add values with [`Self::set`].
    pub fn new(model: impl Into<String>, filter: RowFilter, reason: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            filter,
            values: Vec::new(),
            reason: reason.into(),
            actor: None,
            chunk: 500,
        }
    }

    /// Sets `column` to `value`.
    #[must_use]
    pub fn set(mut self, column: impl Into<String>, value: impl IntoExpr) -> Self {
        self.values.push((column.into(), value.into_expr()));
        self
    }

    /// Who.
    #[must_use]
    pub fn actor(mut self, actor: ModelRef) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// A bulk re-seal's outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResealReport {
    /// Rows re-sealed.
    pub resealed: u64,
    /// Rows acknowledged.
    pub acknowledged: u64,
    /// Rows skipped (not intact).
    pub skipped: u64,
    /// Rows that failed.
    pub failed: u64,
    /// The skipped verdicts (at most 1000).
    pub skipped_results: Vec<VerificationResult>,
    /// Whether nothing was written.
    pub dry_run: bool,
}

/// Verdicts of several models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    /// One verdict per model and seal.
    pub results: Vec<VerificationResult>,
}

impl VerificationReport {
    /// Whether every verdict is intact.
    pub fn all_intact(&self) -> bool {
        self.results.iter().all(VerificationResult::is_intact)
    }

    /// The verdicts that aren't intact.
    pub fn failures(&self) -> Vec<&VerificationResult> {
        self.results.iter().filter(|result| !result.is_intact()).collect()
    }

    /// How many verdicts had `status`.
    pub fn count(&self, status: VerificationStatus) -> usize {
        self.results.iter().filter(|result| result.status == status).count()
    }
}

/// What to prune.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneOptions {
    /// Expired idempotency keys (the default).
    pub idempotency: bool,
    /// Expired nonces (the default).
    pub nonces: bool,
    /// Count without deleting.
    pub dry_run: bool,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            idempotency: true,
            nonces: true,
            dry_run: false,
        }
    }
}

/// What was pruned (or would be).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PruneResult {
    /// Idempotency keys.
    pub idempotency_keys: u64,
    /// Nonces.
    pub nonces: u64,
}
