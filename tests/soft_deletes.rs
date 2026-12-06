//! Soft deletes (PHP's `Persister::afterDelete`): `trash` re-seals the seals that cover the
//! deleted-at column, `updated_at` or a computed field; a restore is an update; a delete
//! tombstones. Pinned by the PHP `soft-deletes.json` golden.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::db::{self, values};
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use sentinel_for_rust_laravel::canonical::{Raw, SealType};
use sentinel_for_rust_laravel::data::seals::PersistOperation;
use sentinel_for_rust_laravel::enums::VerificationStatus;
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals, SentinelError, SentinelFake, register, sentinel};

/// A soft-deleting sealable, as the PHP golden's eval'd model.
#[allow(missing_docs)] // a test fixture
#[model(table = "trashables", morph = "trashable")]
pub struct Trashable {
    pub id: i64,
    pub number: String,
    pub deleted_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

fn one(_: &Trashable) -> Raw {
    Raw::Int(1)
}

impl Sealable for Trashable {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("covers").string(&["number"]).datetime(&["deleted_at"]);
        seals.seal("plain").string(&["number"]);
        seals
            .seal("computed")
            .string(&["number"])
            .computed("one", one, Some(SealType::Integer));
    }
}

impl HasSeals for Trashable {}

/// Without timestamps: only `deleted_at` is written by a soft delete.
#[allow(missing_docs)] // a test fixture
#[model(table = "notes", morph = "untimed")]
pub struct Untimed {
    pub id: i64,
    pub body: String,
}

impl Sealable for Untimed {
    const DELETED_AT: &'static str = "body";

    fn seals(seals: &mut Seals<Self>) {
        seals.seal("default").string(&["body"]);
    }
}

#[derive(Debug, Clone, db::FromRow)]
struct Entry {
    seal: String,
    version: i64,
    event: String,
    previous_status: Option<String>,
}

async fn ledger(id: i64) -> laravel::Result<serde_json::Value> {
    let entries: Vec<Entry> = db::table("sentinel_ledger")
        .filter(db::col("sealable_id").eq(id))
        .order_by(db::col("seal").asc())
        .order_by(db::col("version").asc())
        .get()
        .await?;
    Ok(serde_json::Value::Array(
        entries
            .into_iter()
            .map(|entry| {
                serde_json::json!({
                    "seal": entry.seal,
                    "version": entry.version,
                    "event": entry.event,
                    "previous_status": entry.previous_status,
                })
            })
            .collect(),
    ))
}

async fn trashable(number: &'static str) -> Result<Trashable, SentinelError> {
    sentinel_for_rust_laravel::create(move || async move { Ok(create!(Trashable { number: number }).await?) }).await
}

async fn set_deleted(id: i64, at: Option<Timestamp>) -> Result<(), SentinelError> {
    db::table("trashables")
        .filter(db::col("id").eq(id))
        .update(values! { deleted_at: at, updated_at: laravel::now().timestamp() })
        .await?;
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn soft_delete_restore_and_force_delete_write_the_golden_ledger() -> laravel::Result<()> {
    register::<Trashable>();
    let golden = common::golden("soft-deletes.json");
    let model = trashable("SD-1").await?;
    let id = model.id;
    let mut steps = vec![serde_json::json!({"op": "create", "ledger": ledger(id).await?})];

    let trashed =
        sentinel_for_rust_laravel::trash(&model, move || set_deleted(id, Some(laravel::now().timestamp()))).await?;
    assert!(trashed.deleted_at.is_some());
    steps.push(serde_json::json!({"op": "soft_delete", "ledger": ledger(id).await?}));
    assert!(
        trashed.is_intact().await?,
        "every covering seal follows the soft delete"
    );

    let restored = sentinel_for_rust_laravel::save(&trashed, move || set_deleted(id, None)).await?;
    steps.push(serde_json::json!({"op": "restore", "ledger": ledger(id).await?}));

    sentinel_for_rust_laravel::delete(&restored, move || async move {
        db::table("trashables").filter(db::col("id").eq(id)).delete().await?;
        Ok(())
    })
    .await?;
    steps.push(serde_json::json!({"op": "force_delete", "ledger": ledger(id).await?}));

    assert_eq!(serde_json::Value::Array(steps), golden["steps"]);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_soft_delete_of_a_tampered_row_reseals_nothing() -> laravel::Result<()> {
    register::<Trashable>();
    let model = trashable("SD-2").await?;
    let id = model.id;
    db::table("trashables")
        .filter(db::col("id").eq(id))
        .update(values! { number: "SD-X" })
        .await?;
    sentinel_for_rust_laravel::trash(&model, move || set_deleted(id, Some(laravel::now().timestamp()))).await?;
    let entries = ledger(id).await?;
    assert!(
        entries
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["event"] == "sealed"),
        "{entries}"
    );
    let verdict = sentinel()
        .await?
        .verify(&sentinel_for_rust_laravel::reference(&model)?, Some("plain"))
        .await?;
    assert_eq!(verdict.status, VerificationStatus::Tampered);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_model_without_updated_at_reseals_only_what_covers_its_deleted_at_column() -> laravel::Result<()> {
    register::<Untimed>();
    let model = sentinel_for_rust_laravel::create(|| async { Ok(create!(Untimed { body: "a" }).await?) }).await?;
    let id = model.id;
    sentinel_for_rust_laravel::trash(&model, move || async move {
        db::table("notes")
            .filter(db::col("id").eq(id))
            .update(values! { body: "b" })
            .await?;
        Ok(())
    })
    .await?;
    let entries = ledger(id).await?;
    assert_eq!(entries.as_array().unwrap().len(), 2, "{entries}");
    assert_eq!(entries[1]["event"], "resealed");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn the_fake_records_a_soft_delete(app: Application) -> laravel::Result<()> {
    register::<Trashable>();
    let fake = std::sync::Arc::new(SentinelFake::new());
    app.swap_as(std::sync::Arc::clone(&fake) as std::sync::Arc<dyn sentinel_for_rust_laravel::SentinelApi>);
    let model = trashable("SD-3").await?;
    let id = model.id;
    sentinel_for_rust_laravel::trash(&model, move || set_deleted(id, Some(laravel::now().timestamp()))).await?;
    fake.assert_persisted("trashable", PersistOperation::SoftDelete);
    Ok(())
}

fn unsealed() -> Application {
    common::sealing_with(|config| config.auto_seal = sentinel_for_rust_laravel::Flag(false))
}

#[laravel::test(app = unsealed)]
async fn auto_sealing_off_leaves_writes_unsealed() -> laravel::Result<()> {
    register::<Trashable>();
    let model = trashable("SD-4").await?;
    assert_eq!(ledger(model.id).await?, serde_json::json!([]));
    Ok(())
}
