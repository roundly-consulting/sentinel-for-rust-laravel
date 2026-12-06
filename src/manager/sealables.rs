//! The sealable model types the host registered, by morph type. Model-scoped calls arrive as a
//! [`ModelRef`]; this table turns the morph type back into the typed actions.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{LazyLock, RwLock};

use laravel::container::Inject;

use crate::actions::seals::{
    AcknowledgeTampering, InspectModel, PersistSealedModel, ReadLedgerHistory, ResealModels, ResealWhere, ScanSeals,
    SealMissing, SealModel, SealedWrite, UnsealModel, UpdateAndReseal, VerifyModel, VerifyRetrievedModel,
};
use crate::config::SentinelConfig;
use crate::data::seals::{
    AcknowledgeTampering as AcknowledgeInput, BaselineOptions, PersistOperation, ResealOptions, ResealReport,
    ResealWhere as ResealWhereInput, ScanOptions, ScanReport, SealRequest, UpdateAndReseal as UpdateAndResealInput,
};
use crate::enums::VerificationContext;
use crate::error::SentinelError;
use crate::seals::ledger::LedgerRecord;
use crate::seals::{
    AcknowledgementPolicy, AcknowledgementResult, SealRecord, SealResult, Sealable, VerificationResult,
};
use crate::stores::KeyStores;

/// What the health check and `sentinel:inspect` read off a model type.
pub(crate) struct Inspection {
    pub rings: Vec<String>,
    pub connection: Option<&'static str>,
    /// Per seal: name, ring, algorithms, manifest (`name:tag`).
    pub seals: Vec<InspectedSeal>,
}

/// One seal as `sentinel:inspect` shows it.
pub(crate) struct InspectedSeal {
    pub name: String,
    pub ring: String,
    pub algorithms: Vec<String>,
    pub manifest: Vec<String>,
}

/// Per seal, the sealed columns its table lacks.
pub(crate) type Schema = Vec<(String, Vec<String>)>;

/// `("field (tag)", value)` pairs.
pub(crate) type Values = Vec<(String, String)>;

pub(crate) type Fut<T> = Pin<Box<dyn Future<Output = Result<T, SentinelError>> + Send>>;
pub(crate) type Policy = Option<Inject<dyn AcknowledgementPolicy>>;

/// The typed operations of one registered model type.
#[derive(Clone, Copy)]
pub(crate) struct Ops {
    pub seal: fn(KeyStores, crate::HostKey, SealRequest) -> Fut<SealResult>,
    pub verify: fn(KeyStores, crate::HostKey, Option<String>, VerificationContext) -> Fut<VerificationResult>,
    pub verify_all: fn(KeyStores, crate::HostKey, VerificationContext) -> Fut<Vec<VerificationResult>>,
    pub retrieved: fn(KeyStores, crate::HostKey) -> Fut<Vec<VerificationResult>>,
    pub inspect: fn(&SentinelConfig) -> Result<Inspection, SentinelError>,
    pub values: fn(KeyStores, crate::HostKey, Option<String>) -> Fut<Option<Values>>,
    pub acknowledge: fn(KeyStores, Policy, crate::HostKey, AcknowledgeInput) -> Fut<AcknowledgementResult>,
    pub unseal: fn(KeyStores, Policy, crate::HostKey, AcknowledgeInput) -> Fut<bool>,
    pub persist: fn(KeyStores, Option<crate::HostKey>, PersistOperation, SealedWrite) -> Fut<Option<crate::HostKey>>,
    pub history: fn(KeyStores, crate::HostKey, Option<String>, usize) -> Fut<Vec<LedgerRecord>>,
    pub current: fn(KeyStores, crate::HostKey, Option<String>) -> Fut<Option<SealRecord>>,
    pub scan: fn(KeyStores, ScanOptions) -> Fut<ScanReport>,
    pub reseal: fn(KeyStores, Policy, ResealOptions) -> Fut<ResealReport>,
    pub seal_missing: fn(KeyStores, BaselineOptions) -> Fut<ResealReport>,
    pub reseal_where: fn(KeyStores, Policy, ResealWhereInput) -> Fut<ResealReport>,
    pub update_and_reseal: fn(KeyStores, UpdateAndResealInput) -> Fut<ResealReport>,
    /// Per seal, the sealed columns the table lacks (a probe query per column).
    pub schema: fn(SentinelConfig) -> Fut<Schema>,
    pub exists: fn(crate::HostKey) -> Fut<bool>,
    pub rings: fn(&SentinelConfig, &str) -> Option<Vec<String>>,
}

/// Runs `future` on the model's connection: its seal and ledger rows live next to it (PHP's
/// `Tables::seals($sealable)`), so they commit or roll back with the row.
fn on_model<M: Sealable, T>(future: impl Future<Output = Result<T, SentinelError>> + Send + 'static) -> Fut<T> {
    Box::pin(crate::support::on_connection(M::META.connection, || future))
}

fn ops<M: Sealable>() -> Ops {
    Ops {
        seal: |stores, id, request| {
            on_model::<M, _>(async move { SealModel.execute::<M>(&stores, id, &request).await })
        },
        verify: |stores, id, seal, context| {
            on_model::<M, _>(async move { VerifyModel.execute::<M>(&stores, id, seal.as_deref(), context).await })
        },
        verify_all: |stores, id, context| {
            on_model::<M, _>(async move { VerifyModel.all_in::<M>(&stores, id, context).await })
        },
        retrieved: |stores, id| on_model::<M, _>(async move { VerifyRetrievedModel.execute::<M>(&stores, id).await }),
        inspect: |config| {
            let seals = crate::seals::compile::<M>(config)?;
            let mut inspected = Vec::new();
            for seal in &seals {
                inspected.push(InspectedSeal {
                    name: seal.name.clone(),
                    ring: seal.ring.clone(),
                    algorithms: seal
                        .algorithms
                        .iter()
                        .map(|algorithm| algorithm.as_str().to_owned())
                        .collect(),
                    manifest: seal
                        .manifest()
                        .into_iter()
                        .map(|(name, tag)| format!("{name}:{tag}"))
                        .collect(),
                });
            }
            Ok(Inspection {
                rings: seals.iter().map(|seal| seal.ring.clone()).collect(),
                connection: M::META.connection,
                seals: inspected,
            })
        },
        values: |stores, id, seal| {
            on_model::<M, _>(async move { InspectModel.values::<M>(&stores, id, seal.as_deref()).await })
        },
        acknowledge: |stores, policy, id, input| {
            on_model::<M, _>(async move {
                AcknowledgeTampering
                    .execute::<M>(&stores, policy.as_deref(), id, &input)
                    .await
            })
        },
        unseal: |stores, policy, id, input| {
            on_model::<M, _>(async move { UnsealModel.execute::<M>(&stores, policy.as_deref(), id, &input).await })
        },
        persist: |stores, id, operation, write| {
            on_model::<M, _>(async move { PersistSealedModel.execute::<M>(&stores, id, operation, write).await })
        },
        history: |stores, id, seal, limit| {
            on_model::<M, _>(async move {
                ReadLedgerHistory
                    .execute::<M>(&stores, id, seal.as_deref(), limit)
                    .await
            })
        },
        current: |stores, id, seal| {
            on_model::<M, _>(async move { ReadLedgerHistory.current::<M>(&stores, id, seal.as_deref()).await })
        },
        scan: |stores, options| on_model::<M, _>(async move { ScanSeals.execute::<M>(&stores, &options).await }),
        reseal: |stores, policy, options| {
            on_model::<M, _>(async move { ResealModels.execute::<M>(&stores, policy.as_deref(), &options).await })
        },
        seal_missing: |stores, options| {
            on_model::<M, _>(async move { SealMissing.execute::<M>(&stores, &options).await })
        },
        reseal_where: |stores, policy, request| {
            on_model::<M, _>(async move { ResealWhere.execute::<M>(&stores, policy.as_deref(), &request).await })
        },
        update_and_reseal: |stores, request| {
            on_model::<M, _>(async move { UpdateAndReseal.execute::<M>(&stores, &request).await })
        },
        schema: |config| {
            on_model::<M, _>(async move {
                let mut missing = Vec::new();
                for seal in crate::seals::compile::<M>(&config)? {
                    let lacking = crate::support::missing_columns(M::META.table, &seal.columns()).await;
                    missing.push((seal.name.clone(), lacking));
                }
                Ok(missing)
            })
        },
        exists: |id| on_model::<M, _>(async move { Ok(crate::seals::engine::reload::<M>(id, false).await?.is_some()) }),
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
