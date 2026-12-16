//! Sealed-model actions: seal, verify, acknowledge, unseal, persist, history, scans and bulk
//! re-seals. Each is generic over the host's [`Sealable`] model and works on its stored row.

use laravel::db;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::HostKey;
use crate::data::seals::{
    AcknowledgeTampering as AcknowledgeInput, BaselineOptions, PersistOperation, ResealOptions, ResealReport,
    ResealWhere as ResealWhereInput, RowFilter, ScanOptions, ScanReport, SealRequest, StatusCount,
    UpdateAndReseal as UpdateAndResealInput,
};
use crate::enums::{Reaction, SealEvent, VerificationContext, VerificationStatus};
use crate::error::SentinelError;
use crate::events::{TamperAcknowledged, fire};
use crate::seals::engine::{self, Operation, SealWrite};
use crate::seals::ledger::{self, LedgerRecord};
use crate::seals::{
    AcknowledgeRequest, AcknowledgementPolicy, AcknowledgementResult, Compiled, SealRecord, SealResult, Sealable,
    VerificationResult, compile, definition,
};
use crate::stores::KeyStores;

/// The most skipped verdicts a bulk run reports.
const MAX_REPORTED: usize = 1000;

/// Runs `callback` in a transaction, retried on deadlocks.
async fn transaction<T, F>(stores: &KeyStores, callback: F) -> Result<T, SentinelError>
where
    F: AsyncFnOnce() -> Result<T, SentinelError> + Clone,
{
    db::transaction_with_attempts(stores.config().transaction_attempts.max(1), async move |_| {
        callback().await.map_err(SentinelError::into_framework)
    })
    .await
    .map_err(SentinelError::lift)
}

/// A trimmed, bounded reason.
fn reason(stores: &KeyStores, reason: &str) -> Result<String, SentinelError> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(SentinelError::AcknowledgementDenied(
            "A reason is required to acknowledge a change.".to_owned(),
        ));
    }
    let maximum = stores.config().reason_max_length;
    if reason.chars().count() > maximum {
        return Err(SentinelError::AcknowledgementDenied(format!(
            "The reason must be at most {maximum} characters."
        )));
    }
    Ok(reason.to_owned())
}

/// Asks the host's policy (everyone may when none is bound).
async fn authorize(
    policy: Option<&dyn AcknowledgementPolicy>,
    request: &AcknowledgeRequest,
) -> Result<(), SentinelError> {
    let Some(policy) = policy else { return Ok(()) };
    match policy.authorize(request).await {
        None => Ok(()),
        Some(code) => {
            let valid = !code.is_empty()
                && code.len() <= 64
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'));
            let shown = if valid { code.as_str() } else { "denied" };
            Err(SentinelError::AcknowledgementDenied(format!(
                "The acknowledgement was not authorized ({shown})."
            )))
        }
    }
}

async fn locked_row<M: Sealable>(id: HostKey) -> Result<M, SentinelError> {
    engine::reload::<M>(id, true)
        .await?
        .ok_or_else(|| SentinelError::RowVanished {
            kind: M::META.morph.to_owned(),
            id,
        })
}

/// Seals (or re-seals) one model: refused when the stored row isn't intact.
#[derive(Debug, Clone, Default)]
pub struct SealModel;

impl SealModel {
    /// Seals the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// An unknown seal, a vanished row, a row that isn't intact, or a key problem.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        request: &SealRequest,
    ) -> Result<SealResult, SentinelError> {
        let seal = definition::<M>(stores.config(), request.seal.as_deref())?;
        let seal = &seal;
        transaction(stores, async || {
            locked_row::<M>(id).await?;
            let verdict = engine::verify(stores, id, seal, VerificationContext::Api, true, true).await?;
            let absent = verdict.status == VerificationStatus::Unsealed
                || (verdict.status == VerificationStatus::Missing && verdict.reason.as_deref() == Some("never_sealed"));
            if !absent && !engine::benign(&verdict) {
                return Err(SentinelError::TamperedModel {
                    kind: M::META.morph.to_owned(),
                    id,
                    status: verdict.status,
                });
            }
            let write = SealWrite {
                event: if absent { SealEvent::Sealed } else { SealEvent::Resealed },
                reason: request.reason.clone(),
                actor: request.actor.as_ref(),
                previous_status: (!verdict.is_intact()).then_some(verdict.status),
                changed: if verdict.only_computed_changed() {
                    verdict.changed_attributes.clone()
                } else {
                    None
                },
            };
            engine::seal(stores, id, seal, write).await
        })
        .await
    }
}

/// Verifies one model's seal; a failure fires `TamperDetected`.
#[derive(Debug, Clone, Default)]
pub struct VerifyModel;

impl VerifyModel {
    /// Verifies the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// An unknown seal, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        seal: Option<&str>,
        context: VerificationContext,
    ) -> Result<VerificationResult, SentinelError> {
        let seal = definition::<M>(stores.config(), seal)?;
        engine::verify(stores, id, &seal, context, false, true).await
    }

    /// Verifies every seal of the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// An invalid definition, or a database failure.
    pub async fn all<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
    ) -> Result<Vec<VerificationResult>, SentinelError> {
        self.all_in::<M>(stores, id, VerificationContext::Api).await
    }

    /// Verifies every seal of the row `id` of `M`, in `context`.
    ///
    /// # Errors
    ///
    /// An invalid definition, or a database failure.
    pub async fn all_in<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        context: VerificationContext,
    ) -> Result<Vec<VerificationResult>, SentinelError> {
        let mut results = Vec::new();
        for seal in compile::<M>(stores.config())? {
            results.push(engine::verify(stores, id, &seal, context, false, true).await?);
        }
        Ok(results)
    }

    /// Verifies the seal `seal` of the row `id` of `M`, in `context`.
    ///
    /// # Errors
    ///
    /// An unknown seal, or a database failure.
    pub async fn in_context<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        seal: Option<&str>,
        context: VerificationContext,
    ) -> Result<VerificationResult, SentinelError> {
        self.execute::<M>(stores, id, seal, context).await
    }
}

/// Verifies a loaded model's `verify_on_retrieve` seals (PHP's `VerifyRetrievedModelAction`):
/// a seal that isn't intact is reported, and fails the load under the `throw` reaction.
#[derive(Debug, Clone, Default)]
pub struct VerifyRetrievedModel;

impl VerifyRetrievedModel {
    /// Verifies the row `id` of `M`; returns the verdicts.
    ///
    /// # Errors
    ///
    /// `TamperedModel` under the `throw` reaction, an invalid definition, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
    ) -> Result<Vec<VerificationResult>, SentinelError> {
        let config = stores.config();
        let check_ledger = config.retrieve_checks_ledger.0 && config.check_ledger.0 && config.ledger.0;
        let default = Reaction::from_value(config.retrieve_reaction.trim()).unwrap_or(Reaction::Throw);
        let mut results = Vec::new();
        for seal in compile::<M>(config)? {
            let crate::seals::Retrieve::On(reaction) = seal.retrieve else {
                continue;
            };
            let result = engine::verify_with(stores, id, &seal, VerificationContext::Retrieve, check_ledger).await?;
            let skipped = result.is_intact()
                || (result.status == VerificationStatus::Unverifiable
                    && result.reason.as_deref() == Some("missing_attribute"));
            if !skipped {
                engine::report(&result).await;
                if reaction.unwrap_or(default) == Reaction::Throw {
                    return Err(SentinelError::TamperedModel {
                        kind: result.sealable_type,
                        id: result.sealable_id,
                        status: result.status,
                    });
                }
            }
            results.push(result);
        }
        Ok(results)
    }
}

/// What `sentinel:inspect` shows of a row: the values a seal covers.
#[derive(Debug, Clone, Default)]
pub struct InspectModel;

impl InspectModel {
    /// The canonical value of every field of `seal` on the row `id` (`None`: no such row).
    ///
    /// # Errors
    ///
    /// An unknown seal, a value that can't be sealed, or a database failure.
    pub async fn values<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        seal: Option<&str>,
    ) -> Result<Option<Vec<(String, String)>>, SentinelError> {
        let seal = definition::<M>(stores.config(), seal)?;
        let Some(model) = engine::reload::<M>(id, false).await? else {
            return Ok(None);
        };
        Ok(Some(engine::values(&model, &seal)?))
    }
}

/// Re-seals a row whose change was made outside the application, recording who and why.
#[derive(Debug, Clone, Default)]
pub struct AcknowledgeTampering;

impl AcknowledgeTampering {
    /// Acknowledges the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// No reason, a refusal by the policy, an unknown seal, or a key problem.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        policy: Option<&dyn AcknowledgementPolicy>,
        id: HostKey,
        input: &AcknowledgeInput,
    ) -> Result<AcknowledgementResult, SentinelError> {
        let seal = definition::<M>(stores.config(), input.seal.as_deref())?;
        let reason = reason(stores, &input.reason)?;
        let request = AcknowledgeRequest {
            sealable_type: M::META.morph.to_owned(),
            sealable_id: id,
            seal: seal.name.clone(),
            reason: reason.clone(),
            actor: input.actor.clone(),
        };
        authorize(policy, &request).await?;
        let (seal, reason) = (&seal, &reason);
        transaction(stores, async || {
            locked_row::<M>(id).await?;
            let before = engine::verify(stores, id, seal, VerificationContext::Api, true, true).await?;
            if before.is_intact() {
                return Ok(AcknowledgementResult {
                    acknowledged: false,
                    before,
                    seal: None,
                });
            }
            let write = SealWrite {
                event: SealEvent::Acknowledged,
                reason: Some(reason.clone()),
                actor: input.actor.as_ref(),
                previous_status: Some(before.status),
                changed: before.changed_attributes.clone(),
            };
            let sealed = engine::seal(stores, id, seal, write).await?;
            let actor_id = input.actor.as_ref().map(crate::support::actor_key).transpose()?;
            fire(TamperAcknowledged {
                sealable_type: sealed.sealable_type.clone(),
                sealable_id: sealed.sealable_id,
                seal: seal.name.clone(),
                version: sealed.version,
                previous_status: before.status,
                changed_attributes: before.changed_attributes.clone(),
                reason: reason.clone(),
                actor_type: input.actor.as_ref().map(|actor| actor.kind.clone()),
                actor_id,
            })
            .await;
            Ok(AcknowledgementResult {
                acknowledged: true,
                before,
                seal: Some(sealed),
            })
        })
        .await
    }
}

/// Removes a model's seal on purpose (recorded as `unsealed` in the ledger).
#[derive(Debug, Clone, Default)]
pub struct UnsealModel;

impl UnsealModel {
    /// Unseals the row `id` of `M`; `false` when it had no seal.
    ///
    /// # Errors
    ///
    /// No reason, a refusal by the policy, an unknown seal, or a vanished row.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        policy: Option<&dyn AcknowledgementPolicy>,
        id: HostKey,
        input: &AcknowledgeInput,
    ) -> Result<bool, SentinelError> {
        let seal = definition::<M>(stores.config(), input.seal.as_deref())?;
        let reason = reason(stores, &input.reason)?;
        let request = AcknowledgeRequest {
            sealable_type: M::META.morph.to_owned(),
            sealable_id: id,
            seal: seal.name.clone(),
            reason: reason.clone(),
            actor: input.actor.clone(),
        };
        authorize(policy, &request).await?;
        let (seal, reason) = (&seal, &reason);
        transaction(stores, async || {
            locked_row::<M>(id).await?;
            let before = engine::verify(stores, id, seal, VerificationContext::Api, true, true).await?;
            let write = SealWrite {
                event: SealEvent::Unsealed,
                reason: Some(reason.clone()),
                actor: input.actor.as_ref(),
                previous_status: Some(before.status),
                changed: None,
            };
            engine::tombstone(stores, id, seal, write).await
        })
        .await
    }
}

/// A write the sealed-persist wrapper runs: it returns the written row's key (`None` when it
/// wrote nothing).
pub type SealedWrite = Box<dyn FnOnce() -> futures_like::BoxFuture<Result<Option<HostKey>, SentinelError>> + Send>;

/// Boxed futures without a `futures` dependency.
pub mod futures_like {
    use std::future::Future;
    use std::pin::Pin;

    /// A boxed, sendable future.
    pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
}

/// Writes a sealed model the way PHP's `Persister` wraps `save()` / `delete()`: the stored row is
/// locked and verified, the write runs, then the seals follow, in one transaction.
#[derive(Debug, Clone, Default)]
pub struct PersistSealedModel;

impl PersistSealedModel {
    /// Runs `write` for the row `id` of `M` (`None` for a create).
    ///
    /// # Errors
    ///
    /// A row that isn't intact under the `refuse` policy, the write's own error, or a key problem.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: Option<HostKey>,
        operation: PersistOperation,
        write: SealedWrite,
    ) -> Result<Option<HostKey>, SentinelError> {
        let operation = match operation {
            PersistOperation::Create => Operation::Create,
            PersistOperation::Update => Operation::Update,
            PersistOperation::Delete => Operation::Delete,
            PersistOperation::SoftDelete => Operation::SoftDelete,
        };
        // One attempt, as PHP's `Persister`: the host's write runs once and can't be re-run, so a
        // deadlock surfaces as the database's own error instead of being retried.
        db::transaction(async move |_| {
            engine::persist::<M, _>(stores, id, operation, async move || write().await)
                .await
                .map_err(SentinelError::into_framework)
        })
        .await
        .map_err(SentinelError::lift)
    }
}

/// Reads a model's ledger history, newest first.
#[derive(Debug, Clone, Default)]
pub struct ReadLedgerHistory;

impl ReadLedgerHistory {
    /// The newest `limit` (1..=1000) entries of the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// An unknown seal, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        seal: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LedgerRecord>, SentinelError> {
        let seal = definition::<M>(stores.config(), seal)?;
        ledger::history(M::META.morph, id, &seal.name, limit).await
    }

    /// The stored seal of the row `id` of `M`.
    ///
    /// # Errors
    ///
    /// An unknown seal, or a database failure.
    pub async fn current<M: Sealable>(
        &self,
        stores: &KeyStores,
        id: HostKey,
        seal: Option<&str>,
    ) -> Result<Option<SealRecord>, SentinelError> {
        let seal = definition::<M>(stores.config(), seal)?;
        Ok(engine::seal_row(M::META.morph, id, &seal.name, false)
            .await?
            .map(|row| SealRecord {
                seal: row.seal,
                version: row.version,
                ring: row.ring,
                key_id: row.key_id,
                algorithm: row.algorithm,
                event: row.event,
                sealed_at: row.sealed_at,
                sealed_by_type: row.sealed_by_type,
                sealed_by_id: row.sealed_by_id,
                reason: row.reason,
            }))
    }
}

fn seals_of<M: Sealable>(stores: &KeyStores, seal: Option<&str>) -> Result<Vec<Compiled<M>>, SentinelError> {
    match seal {
        None => compile::<M>(stores.config()),
        Some(name) => Ok(vec![definition::<M>(stores.config(), Some(name))?]),
    }
}

/// The keys of the rows of `M` after `after`, a page at a time; only the rows `filter` selects.
async fn page<M: Sealable>(
    after: Option<HostKey>,
    chunk: usize,
    filter: Option<&RowFilter>,
) -> Result<Vec<HostKey>, SentinelError> {
    let query = db::table(M::META.table);
    let query = match filter {
        Some(filter) => filter.apply(query),
        None => query,
    };
    let query = match after {
        Some(after) => query.filter(db::col(M::META.key.name()).gt(after)),
        None => query,
    };
    let ids: Vec<HostKey> = query
        .order_by(db::col(M::META.key.name()))
        .limit(u64::try_from(chunk.max(1)).unwrap_or(u64::MAX))
        .pluck(M::META.key.name())
        .await?;
    // A key at or before the cursor means the next page would repeat this one forever: ULIDs bind
    // lower case (PHP's `HasUlids`), so a table that mixes cases doesn't page in time order.
    if let Some(after) = after
        && ids.iter().any(|id| *id <= after)
    {
        return Err(laravel::Error::msg(format!(
            "Paging [{}] stopped: the keys did not move past [{after}]. ULID keys must be stored lower case.",
            M::META.table
        ))
        .into());
    }
    Ok(ids)
}

/// Verifies every row of a model type (the `sentinel:verify` scan).
#[derive(Debug, Clone, Default)]
pub struct ScanSeals;

impl ScanSeals {
    /// Scans the rows of `M`.
    ///
    /// # Errors
    ///
    /// An invalid definition, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        options: &ScanOptions,
    ) -> Result<ScanReport, SentinelError> {
        let seals = seals_of::<M>(stores, options.seal.as_deref())?;
        if options.check_schema {
            for seal in &seals {
                if let Some(column) = crate::support::missing_columns(M::META.table, &seal.columns())
                    .await
                    .first()
                {
                    return Err(SentinelError::InvalidSealDefinition(format!(
                        "Seal [{}] of [{}] covers the column [{column}], which its table does not have.",
                        seal.name,
                        M::META.morph
                    )));
                }
            }
        }
        let mut scanned = 0_u64;
        let mut rows = 0_usize;
        let mut counts: Vec<StatusCount> = Vec::new();
        let mut findings = Vec::new();
        let mut truncated = false;
        let mut after: Option<HostKey> = None;
        let progress = |rows: usize| {
            if let Some(progress) = &options.progress {
                progress.report(u64::try_from(rows).unwrap_or(u64::MAX));
            }
        };
        'pages: loop {
            let ids = page::<M>(after, options.chunk, options.filter.as_ref()).await?;
            let Some(last) = ids.last() else { break };
            after = Some(*last);
            for id in ids {
                if options.limit.is_some_and(|limit| rows >= limit) {
                    progress(rows);
                    break 'pages;
                }
                rows += 1;
                for seal in &seals {
                    let result = match engine::verify_reporting(
                        stores,
                        id,
                        seal,
                        VerificationContext::Command,
                        options.check_ledger,
                        false,
                        true,
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::error!(%error, "sentinel: a scan could not verify a row");
                            let result = engine::unverifiable::<M>(stores, id, seal, "error");
                            engine::report(&result).await;
                            result
                        }
                    };
                    scanned += 1;
                    match counts.iter_mut().find(|count| count.status == result.status) {
                        Some(count) => count.count += 1,
                        None => counts.push(StatusCount {
                            status: result.status,
                            count: 1,
                        }),
                    }
                    if !result.is_intact() {
                        if findings.len() < options.max_findings {
                            findings.push(result);
                        } else {
                            truncated = true;
                        }
                    }
                }
            }
            progress(rows);
        }
        counts.sort_by_key(|count| {
            VerificationStatus::ALL
                .iter()
                .position(|status| *status == count.status)
        });
        Ok(ScanReport {
            scanned,
            counts,
            findings,
            truncated,
        })
    }
}

/// Re-seals every row of a model type: rotates intact rows to the current key, acknowledges
/// failing ones when a reason is given.
#[derive(Debug, Clone, Default)]
pub struct ResealModels;

impl ResealModels {
    /// Re-seals the rows of `M`.
    ///
    /// # Errors
    ///
    /// An invalid definition, no signing key, an empty reason, a policy refusal, or a database
    /// failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        policy: Option<&dyn AcknowledgementPolicy>,
        options: &ResealOptions,
    ) -> Result<ResealReport, SentinelError> {
        let seals = seals_of::<M>(stores, options.seal.as_deref())?;
        let reason = options
            .acknowledge_reason
            .as_deref()
            .map(|text| reason(stores, text))
            .transpose()?;
        let mut current = Vec::new();
        for seal in &seals {
            current.push(stores.signing_key(&seal.ring).await?.key_id.clone());
        }
        let mut report = ResealReport {
            dry_run: options.dry_run,
            ..ResealReport::default()
        };
        let mut after: Option<HostKey> = None;
        let mut processed = 0_u64;
        loop {
            let ids = page::<M>(after, options.chunk, None).await?;
            let Some(last) = ids.last() else { break };
            after = Some(*last);
            for id in ids {
                processed += 1;
                for (seal, current) in seals.iter().zip(&current) {
                    let outcome = self
                        .one(stores, policy, id, seal, options, reason.as_deref(), current)
                        .await?;
                    tally(&mut report, outcome);
                }
            }
            if let Some(progress) = &options.progress {
                progress.report(processed);
            }
        }
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)] // one row of the bulk run, with the run's settings
    async fn one<M: Sealable>(
        &self,
        stores: &KeyStores,
        policy: Option<&dyn AcknowledgementPolicy>,
        id: HostKey,
        seal: &Compiled<M>,
        options: &ResealOptions,
        reason: Option<&str>,
        current: &str,
    ) -> Result<Outcome, SentinelError> {
        let verdict = engine::verify(stores, id, seal, VerificationContext::Command, false, false).await?;
        let other_key = options
            .from_key_id
            .as_ref()
            .is_some_and(|from| verdict.key_id.as_ref() != Some(from));
        if verdict.status == VerificationStatus::Unsealed || other_key {
            return Ok(Outcome::Nothing);
        }
        if rotatable(&verdict) {
            let up_to_date = verdict.status == VerificationStatus::Intact && verdict.key_id.as_deref() == Some(current);
            // `upgrade_format`: only rows of an older canonical format, and every row has the current one.
            if options.upgrade_format
                || up_to_date
                || (options.only_outdated && verdict.status != VerificationStatus::Outdated)
            {
                return Ok(Outcome::Nothing);
            }
            if options.dry_run {
                return Ok(Outcome::Resealed);
            }
            return Ok(rotate(stores, id, seal, options.actor.as_ref()).await);
        }
        let Some(reason) = reason else {
            engine::report(&verdict).await;
            return Ok(Outcome::Skipped(Box::new(verdict)));
        };
        if options.dry_run {
            return Ok(Outcome::Acknowledged);
        }
        let mut input = AcknowledgeInput::new(ModelRef::new(M::META.morph, id), reason).seal(seal.name.clone());
        input.actor.clone_from(&options.actor);
        match AcknowledgeTampering.execute::<M>(stores, policy, id, &input).await {
            Ok(result) if result.acknowledged => Ok(Outcome::Acknowledged),
            Ok(_) => Ok(Outcome::Nothing),
            Err(error @ SentinelError::AcknowledgementDenied(_)) => Err(error),
            Err(_) => Ok(Outcome::Failed),
        }
    }
}

fn rotatable(verdict: &VerificationResult) -> bool {
    matches!(
        verdict.status,
        VerificationStatus::Intact | VerificationStatus::Outdated
    )
}

async fn rotate<M: Sealable>(stores: &KeyStores, id: HostKey, seal: &Compiled<M>, actor: Option<&ModelRef>) -> Outcome {
    let outcome = transaction(stores, async || {
        locked_row::<M>(id).await?;
        let verdict = engine::verify(stores, id, seal, VerificationContext::Command, true, true).await?;
        if !rotatable(&verdict) {
            return Ok(Outcome::Skipped(Box::new(verdict)));
        }
        let write = SealWrite {
            actor,
            previous_status: (verdict.status == VerificationStatus::Outdated).then_some(VerificationStatus::Outdated),
            ..SealWrite::event(SealEvent::Rotated)
        };
        engine::seal(stores, id, seal, write).await?;
        Ok(Outcome::Resealed)
    })
    .await;
    outcome.unwrap_or(Outcome::Failed)
}

enum Outcome {
    Nothing,
    Resealed,
    Acknowledged,
    Failed,
    Skipped(Box<VerificationResult>),
}

fn tally(report: &mut ResealReport, outcome: Outcome) {
    match outcome {
        Outcome::Nothing => {}
        Outcome::Resealed => report.resealed += 1,
        Outcome::Acknowledged => report.acknowledged += 1,
        Outcome::Failed => report.failed += 1,
        Outcome::Skipped(result) => {
            report.skipped += 1;
            if report.skipped_results.len() < MAX_REPORTED {
                report.skipped_results.push(*result);
            }
        }
    }
}

/// Acknowledges every row a filter selects (PHP's `ResealWhereAction`): like
/// [`AcknowledgeTampering`] per row and seal; intact rows are untouched. A policy denial stops the
/// run; any other per-row failure is counted.
#[derive(Debug, Clone, Default)]
pub struct ResealWhere;

impl ResealWhere {
    /// Acknowledges the selected rows of `M`.
    ///
    /// # Errors
    ///
    /// An invalid definition, an empty reason, a policy refusal, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        policy: Option<&dyn AcknowledgementPolicy>,
        request: &ResealWhereInput,
    ) -> Result<ResealReport, SentinelError> {
        let seals = seals_of::<M>(stores, request.seal.as_deref())?;
        let reason = reason(stores, &request.reason)?;
        let mut report = ResealReport::default();
        let mut after: Option<HostKey> = None;
        loop {
            let ids = page::<M>(after, request.chunk, Some(&request.filter)).await?;
            let Some(last) = ids.last() else { break };
            after = Some(*last);
            for id in ids {
                for seal in &seals {
                    let mut input =
                        AcknowledgeInput::new(ModelRef::new(M::META.morph, id), reason.clone()).seal(seal.name.clone());
                    input.actor.clone_from(&request.actor);
                    match AcknowledgeTampering.execute::<M>(stores, policy, id, &input).await {
                        Ok(result) if result.acknowledged => report.acknowledged += 1,
                        Ok(_) => report.skipped += 1,
                        Err(error @ SentinelError::AcknowledgementDenied(_)) => return Err(error),
                        Err(_) => report.failed += 1,
                    }
                }
            }
        }
        Ok(report)
    }
}

/// The deliberate mass update (PHP's `UpdateAndResealAction`): every selected row must verify
/// intact first, or nothing is written. Then, a chunk per transaction: lock the rows, verify them
/// again, run the update and re-seal each row for the reason (event `resealed`).
#[derive(Debug, Clone, Default)]
pub struct UpdateAndReseal;

impl UpdateAndReseal {
    /// Updates and re-seals the selected rows of `M`; returns how many rows.
    ///
    /// # Errors
    ///
    /// A value that names no column, an empty reason, `TamperedModels` when a selected row isn't
    /// intact (nothing written), or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        request: &UpdateAndResealInput,
    ) -> Result<ResealReport, SentinelError> {
        for (column, _) in &request.values {
            if !crate::support::identifiers::is_column(column) {
                let valid = !column.is_empty()
                    && column.len() <= 64
                    && column
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'));
                return Err(SentinelError::InvalidSealDefinition(format!(
                    "[{}] is not a column name a mass update may set.",
                    if valid { column.as_str() } else { "(invalid)" }
                )));
            }
        }
        let seals = compile::<M>(stores.config())?;
        let reason = reason(stores, &request.reason)?;
        let chunk = request.chunk.max(1);
        // Pass 1, read-only: every selected row, all of them intact.
        let mut ids = Vec::new();
        let mut failures = Vec::new();
        let mut after: Option<HostKey> = None;
        loop {
            let page = page::<M>(after, chunk, Some(&request.filter)).await?;
            let Some(last) = page.last() else { break };
            after = Some(*last);
            for id in page {
                ids.push(id);
                for seal in &seals {
                    let verdict = engine::verify(stores, id, seal, VerificationContext::Api, false, true).await?;
                    if !verdict.is_intact() {
                        failures.push(verdict);
                    }
                }
            }
        }
        if !failures.is_empty() {
            return Err(SentinelError::TamperedModels { results: failures });
        }
        let mut updated = 0;
        for batch in ids.chunks(chunk) {
            updated += transaction(stores, async || {
                self.batch::<M>(stores, request, batch, &seals, &reason).await
            })
            .await?;
        }
        Ok(ResealReport {
            resealed: updated,
            ..ResealReport::default()
        })
    }

    async fn batch<M: Sealable>(
        &self,
        stores: &KeyStores,
        request: &UpdateAndResealInput,
        ids: &[HostKey],
        seals: &[Compiled<M>],
        reason: &str,
    ) -> Result<u64, SentinelError> {
        let mut locked = Vec::new();
        let mut failures = Vec::new();
        let mut sealed = Vec::new();
        for id in ids {
            if engine::reload::<M>(*id, true).await?.is_none() {
                continue;
            }
            locked.push(*id);
            for seal in seals {
                let verdict = engine::verify(stores, *id, seal, VerificationContext::Write, true, true).await?;
                if verdict.is_intact() {
                    sealed.push((*id, seal, verdict.status));
                } else {
                    failures.push(verdict);
                }
            }
        }
        if !failures.is_empty() {
            return Err(SentinelError::TamperedModels { results: failures });
        }
        if locked.is_empty() {
            return Ok(0);
        }
        let mut values = db::Values::new();
        for (column, value) in &request.values {
            values = values.set(column, value.clone());
        }
        // An Eloquent update touches `updated_at` too.
        if let Some(stamp) = M::META.updated_at
            && !request.values.iter().any(|(column, _)| column == stamp.name)
        {
            values = values.set(stamp.name, crate::support::clock::now());
        }
        db::table(M::META.table)
            .filter(db::col(M::META.key.name()).is_in(locked.clone()))
            .update(values)
            .await?;
        for (id, seal, status) in sealed {
            // A lenient seal that was never made stays unmade.
            if status == VerificationStatus::Unsealed {
                continue;
            }
            let write = SealWrite {
                reason: Some(reason.to_owned()),
                actor: request.actor.as_ref(),
                previous_status: (status == VerificationStatus::Outdated).then_some(VerificationStatus::Outdated),
                ..SealWrite::event(SealEvent::Resealed)
            };
            engine::seal(stores, id, seal, write).await?;
        }
        Ok(u64::try_from(locked.len()).unwrap_or(u64::MAX))
    }
}

/// Seals every row of a model type that has no seal and no history yet (a baseline).
#[derive(Debug, Clone, Default)]
pub struct SealMissing;

impl SealMissing {
    /// Baselines the rows of `M`.
    ///
    /// # Errors
    ///
    /// An invalid definition, an empty reason, or a database failure.
    pub async fn execute<M: Sealable>(
        &self,
        stores: &KeyStores,
        options: &BaselineOptions,
    ) -> Result<ResealReport, SentinelError> {
        let seals = seals_of::<M>(stores, options.seal.as_deref())?;
        let reason = reason(stores, &options.reason)?;
        let mut report = ResealReport::default();
        for seal in &seals {
            let mut after: Option<HostKey> = None;
            loop {
                let ids = page::<M>(after, options.chunk, None).await?;
                let Some(last) = ids.last() else { break };
                after = Some(*last);
                for id in ids {
                    let outcome = baseline(stores, id, seal, &reason, options.actor.as_ref()).await;
                    tally(&mut report, outcome);
                }
            }
        }
        Ok(report)
    }
}

async fn baseline<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    reason: &str,
    actor: Option<&ModelRef>,
) -> Outcome {
    let outcome = transaction(stores, async || {
        locked_row::<M>(id).await?;
        if engine::seal_row(M::META.morph, id, &seal.name, true).await?.is_some() {
            return Ok(Outcome::Nothing);
        }
        if engine::head(stores.config(), M::META.morph, id, &seal.name)
            .await?
            .is_some()
        {
            let verdict = engine::verify(stores, id, seal, VerificationContext::Command, true, true).await?;
            return Ok(Outcome::Skipped(Box::new(verdict)));
        }
        let write = SealWrite {
            reason: Some(reason.to_owned()),
            actor,
            ..SealWrite::event(SealEvent::Baseline)
        };
        engine::seal(stores, id, seal, write).await?;
        Ok(Outcome::Resealed)
    })
    .await;
    outcome.unwrap_or(Outcome::Failed)
}
