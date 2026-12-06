//! `HasSeals`: the sealed-model methods a host model gets, and the sealed writes.

use std::future::Future;

use laravel::container::Inject;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::contract::SentinelApi;
use crate::data::seals::{AcknowledgeTampering, PersistOperation, SealRequest};
use crate::error::SentinelError;
use crate::manager::sealables::register;
use crate::seals::engine::{key_of, not_persisted, reload};
use crate::seals::ledger::LedgerRecord;
use crate::seals::{AcknowledgementResult, SealResult, Sealable, VerificationResult};

/// The resolved API (the PHP `Sentinel` facade).
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside a running
/// application, or when the provider isn't registered.
pub async fn sentinel() -> laravel::Result<Inject<dyn SentinelApi>> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn SentinelApi>().await
}

async fn api() -> Result<Inject<dyn SentinelApi>, SentinelError> {
    sentinel().await.map_err(SentinelError::lift)
}

/// The reference Sentinel stores for `model` (registering its type).
///
/// # Errors
///
/// A model without a bigint key.
pub fn reference<M: Sealable>(model: &M) -> Result<ModelRef, SentinelError> {
    register::<M>();
    Ok(ModelRef::new(M::META.morph, key_of(model)?))
}

/// Methods for a [`Sealable`] host model: `impl HasSeals for Invoice {}`. Each delegates to
/// [`sentinel()`], so a swapped-in fake sees every call.
pub trait HasSeals: Sealable {
    /// Seals (or re-seals) the model with its first seal.
    fn seal_now(&self) -> impl Future<Output = Result<SealResult, SentinelError>> + Send {
        let target = reference(self);
        async move { api().await?.seal(SealRequest::new(target?)).await }
    }

    /// Verifies the model's first seal.
    fn verify_seal(&self) -> impl Future<Output = Result<VerificationResult, SentinelError>> + Send {
        let target = reference(self);
        async move { api().await?.verify(&target?, None).await }
    }

    /// Whether every seal of the model is intact.
    fn is_intact(&self) -> impl Future<Output = Result<bool, SentinelError>> + Send {
        let target = reference(self);
        async move { api().await?.is_intact(&target?).await }
    }

    /// Acknowledges an out-of-band change for `reason`.
    fn acknowledge_tampering(
        &self,
        reason: &str,
    ) -> impl Future<Output = Result<AcknowledgementResult, SentinelError>> + Send {
        let target = reference(self);
        let reason = reason.to_owned();
        async move {
            api()
                .await?
                .acknowledge(AcknowledgeTampering::new(target?, reason))
                .await
        }
    }

    /// Removes the model's first seal on purpose, for `reason`.
    fn unseal(&self, reason: &str) -> impl Future<Output = Result<bool, SentinelError>> + Send {
        let target = reference(self);
        let reason = reason.to_owned();
        async move { api().await?.unseal(AcknowledgeTampering::new(target?, reason)).await }
    }

    /// The newest `limit` ledger entries of the model's first seal.
    fn seal_history(&self, limit: usize) -> impl Future<Output = Result<Vec<LedgerRecord>, SentinelError>> + Send {
        let target = reference(self);
        async move { api().await?.ledger_history(&target?, None, limit).await }
    }
}

/// Creates a sealed model: `write` inserts the row, and every auto seal follows in the same
/// transaction.
///
/// # Errors
///
/// The write's own error, a recreated id under the `refuse` policy, or a key problem.
pub async fn create<M, W, F>(write: W) -> Result<M, SentinelError>
where
    M: Sealable,
    W: FnOnce() -> F + Send + 'static,
    F: Future<Output = Result<M, SentinelError>> + Send + 'static,
{
    register::<M>();
    let id = api()
        .await?
        .persist(
            M::META.morph,
            None,
            PersistOperation::Create,
            Box::new(move || Box::pin(async move { write().await.and_then(|model| key_of(&model)).map(Some) })),
        )
        .await?
        .ok_or_else(|| not_persisted::<M>("sealed"))?;
    reload::<M>(id, false).await?.ok_or(SentinelError::RowVanished {
        kind: M::META.morph.to_owned(),
        id,
    })
}

/// Updates a sealed model: its stored row is verified first (the tampered-write policy
/// applies), `write` runs, then the seals follow, in one transaction. Returns the row as stored.
///
/// # Errors
///
/// A row that isn't intact under `refuse`, the write's own error, or a key problem.
pub async fn save<M, W, F>(model: &M, write: W) -> Result<M, SentinelError>
where
    M: Sealable,
    W: FnOnce() -> F + Send + 'static,
    F: Future<Output = Result<(), SentinelError>> + Send + 'static,
{
    let id = reference(model).and_then(|_| key_of(model))?;
    api()
        .await?
        .persist(
            M::META.morph,
            Some(id),
            PersistOperation::Update,
            Box::new(move || Box::pin(async move { write().await.map(|()| Some(id)) })),
        )
        .await?;
    reload::<M>(id, false).await?.ok_or(SentinelError::RowVanished {
        kind: M::META.morph.to_owned(),
        id,
    })
}

/// Deletes a sealed model: every seal becomes a `deleted` tombstone in the ledger.
///
/// # Errors
///
/// The write's own error, or a key problem.
pub async fn delete<M, W, F>(model: &M, write: W) -> Result<(), SentinelError>
where
    M: Sealable,
    W: FnOnce() -> F + Send + 'static,
    F: Future<Output = Result<(), SentinelError>> + Send + 'static,
{
    let id = reference(model).and_then(|_| key_of(model))?;
    api()
        .await?
        .persist(
            M::META.morph,
            Some(id),
            PersistOperation::Delete,
            Box::new(move || Box::pin(async move { write().await.map(|()| Some(id)) })),
        )
        .await?;
    Ok(())
}

/// Soft-deletes a sealed model (PHP: `delete()` on a model with `SoftDeletes`): `write` sets the
/// deleted-at column ([`Sealable::DELETED_AT`]), and the auto seals that cover it, `updated_at`
/// or a computed field are re-sealed in the same transaction. A row that isn't intact is never
/// re-sealed. Restore with [`save`]. Returns the row as stored.
///
/// # Errors
///
/// The write's own error, or a key problem.
pub async fn trash<M, W, F>(model: &M, write: W) -> Result<M, SentinelError>
where
    M: Sealable,
    W: FnOnce() -> F + Send + 'static,
    F: Future<Output = Result<(), SentinelError>> + Send + 'static,
{
    let id = reference(model).and_then(|_| key_of(model))?;
    api()
        .await?
        .persist(
            M::META.morph,
            Some(id),
            PersistOperation::SoftDelete,
            Box::new(move || Box::pin(async move { write().await.map(|()| Some(id)) })),
        )
        .await?;
    reload::<M>(id, false).await?.ok_or(SentinelError::RowVanished {
        kind: M::META.morph.to_owned(),
        id,
    })
}

/// Loads the row `id` of `M` and verifies its `verify_on_retrieve` seals (PHP verifies on
/// Eloquent's `retrieved` event; Laravel Rust has no such event, so load sealed models that need
/// it through here, e.g. from a `RouteModel::find`). A seal that isn't intact is reported and,
/// under the `throw` reaction, fails the load. `None`: no such row.
///
/// # Errors
///
/// `TamperedModel` under the `throw` reaction, or a database failure.
pub async fn retrieve<M: Sealable>(id: crate::HostKey) -> Result<Option<M>, SentinelError> {
    register::<M>();
    let Some(model) = reload::<M>(id, false).await? else {
        return Ok(None);
    };
    api().await?.retrieved(&reference(&model)?).await?;
    Ok(Some(model))
}
