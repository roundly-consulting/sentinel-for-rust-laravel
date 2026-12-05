//! The sealable model types the host registered, by morph type. Model-scoped calls arrive as a
//! [`ModelRef`]; this table turns the morph type back into the typed actions.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{LazyLock, RwLock};

use laravel::container::Inject;

use crate::actions::seals::{
    AcknowledgeTampering, PersistSealedModel, ReadLedgerHistory, ResealModels, ScanSeals, SealMissing, SealModel,
    SealedWrite, UnsealModel, VerifyModel,
};
use crate::config::SentinelConfig;
use crate::data::seals::{
    AcknowledgeTampering as AcknowledgeInput, BaselineOptions, PersistOperation, ResealOptions, ResealReport,
    ScanOptions, ScanReport, SealRequest,
};
use crate::enums::VerificationContext;
use crate::error::SentinelError;
use crate::seals::ledger::LedgerRecord;
use crate::seals::{
    AcknowledgementPolicy, AcknowledgementResult, SealRecord, SealResult, Sealable, VerificationResult,
};
use crate::stores::KeyStores;

pub(crate) type Fut<T> = Pin<Box<dyn Future<Output = Result<T, SentinelError>> + Send>>;
pub(crate) type Policy = Option<Inject<dyn AcknowledgementPolicy>>;

/// The typed operations of one registered model type.
#[derive(Clone, Copy)]
pub(crate) struct Ops {
    pub seal: fn(KeyStores, i64, SealRequest) -> Fut<SealResult>,
    pub verify: fn(KeyStores, i64, Option<String>, VerificationContext) -> Fut<VerificationResult>,
    pub verify_all: fn(KeyStores, i64) -> Fut<Vec<VerificationResult>>,
    pub acknowledge: fn(KeyStores, Policy, i64, AcknowledgeInput) -> Fut<AcknowledgementResult>,
    pub unseal: fn(KeyStores, Policy, i64, AcknowledgeInput) -> Fut<bool>,
    pub persist: fn(KeyStores, Option<i64>, PersistOperation, SealedWrite) -> Fut<Option<i64>>,
    pub history: fn(KeyStores, i64, Option<String>, usize) -> Fut<Vec<LedgerRecord>>,
    pub current: fn(KeyStores, i64, Option<String>) -> Fut<Option<SealRecord>>,
    pub scan: fn(KeyStores, ScanOptions) -> Fut<ScanReport>,
    pub reseal: fn(KeyStores, Policy, ResealOptions) -> Fut<ResealReport>,
    pub seal_missing: fn(KeyStores, BaselineOptions) -> Fut<ResealReport>,
    pub exists: fn(i64) -> Fut<bool>,
    pub rings: fn(&SentinelConfig, &str) -> Option<Vec<String>>,
}

fn ops<M: Sealable>() -> Ops {
    Ops {
        seal: |stores, id, request| Box::pin(async move { SealModel.execute::<M>(&stores, id, &request).await }),
        verify: |stores, id, seal, context| {
            Box::pin(async move { VerifyModel.execute::<M>(&stores, id, seal.as_deref(), context).await })
        },
        verify_all: |stores, id| Box::pin(async move { VerifyModel.all::<M>(&stores, id).await }),
        acknowledge: |stores, policy, id, input| {
            Box::pin(async move {
                AcknowledgeTampering
                    .execute::<M>(&stores, policy.as_deref(), id, &input)
                    .await
            })
        },
        unseal: |stores, policy, id, input| {
            Box::pin(async move { UnsealModel.execute::<M>(&stores, policy.as_deref(), id, &input).await })
        },
        persist: |stores, id, operation, write| {
            Box::pin(async move { PersistSealedModel.execute::<M>(&stores, id, operation, write).await })
        },
        history: |stores, id, seal, limit| {
            Box::pin(async move {
                ReadLedgerHistory
                    .execute::<M>(&stores, id, seal.as_deref(), limit)
                    .await
            })
        },
        current: |stores, id, seal| {
            Box::pin(async move { ReadLedgerHistory.current::<M>(&stores, id, seal.as_deref()).await })
        },
        scan: |stores, options| Box::pin(async move { ScanSeals.execute::<M>(&stores, &options).await }),
        reseal: |stores, policy, options| {
            Box::pin(async move { ResealModels.execute::<M>(&stores, policy.as_deref(), &options).await })
        },
        seal_missing: |stores, options| Box::pin(async move { SealMissing.execute::<M>(&stores, &options).await }),
        exists: |id| Box::pin(async move { Ok(crate::seals::engine::reload::<M>(id, false).await?.is_some()) }),
        rings: |config, seal| {
            crate::seals::definition::<M>(config, Some(seal))
                .ok()
                .map(|seal| seal.rings())
        },
    }
}

static SEALABLES: LazyLock<RwLock<BTreeMap<String, Ops>>> = LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Registers the sealable model `M` under its morph type (idempotent).
///
/// Model-scoped calls, `sentinel:verify` and ledger verification find the model's seals
/// through this table, as PHP finds them through the morph map.
pub fn register<M: Sealable>() {
    let already = SEALABLES
        .read()
        .is_ok_and(|sealables| sealables.contains_key(M::META.morph));
    if already {
        return;
    }
    if let Ok(mut sealables) = SEALABLES.write() {
        sealables.insert(M::META.morph.to_owned(), ops::<M>());
    }
}

/// The operations of the morph type `kind`.
pub(crate) fn find(kind: &str) -> Option<Ops> {
    SEALABLES.read().ok().and_then(|sealables| sealables.get(kind).copied())
}

/// The operations of `kind`, or an error naming it.
pub(crate) fn require(kind: &str) -> Result<Ops, SentinelError> {
    find(kind).ok_or_else(|| {
        SentinelError::InvalidSealDefinition(format!(
            "[{kind}] is not a registered sealable model; call sentinel_for_rust_laravel::register::<Model>() at boot."
        ))
    })
}

/// The registered morph types.
pub(crate) fn all() -> Vec<String> {
    SEALABLES
        .read()
        .map_or_default(|sealables| sealables.keys().cloned().collect())
}
