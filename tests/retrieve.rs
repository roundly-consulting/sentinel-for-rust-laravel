//! Verify-on-retrieve, custom key stores, and the `sentinel:inspect`, `sentinel:install` and
//! `sentinel:checkpoint --connection` commands.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use std::sync::Arc;

use laravel::db::{self, values};
use laravel::event;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::drivers::KeyStore;
use sentinel_for_rust_laravel::enums::{Algorithm, KeyStatus, Reaction, VerificationStatus};
use sentinel_for_rust_laravel::events::TamperDetected;
use sentinel_for_rust_laravel::keys::{KeyMaterial, SealingKey};
use sentinel_for_rust_laravel::{
    Drivers, HasSeals, RingConfig, Sealable, Seals, SentinelError, register, retrieve, sentinel,
};

/// Verified on every load, failing it.
#[allow(missing_docs)] // a test fixture
#[model(table = "invoices", morph = "guarded_invoice")]
pub struct Guarded {
    pub id: i64,
    pub number: String,
    pub amount: i64,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Sealable for Guarded {
    fn seals(seals: &mut Seals<Self>) {
        seals
            .seal("financial")
            .string(&["number"])
            .integer(&["amount"])
            .verify_on_retrieve(None);
        seals.seal("loose").string(&["number"]);
    }
}

impl HasSeals for Guarded {}

/// Verified on every load, only reporting it.
#[allow(missing_docs)] // a test fixture
#[model(table = "invoices", morph = "watched_invoice")]
pub struct Watched {
    pub id: i64,
    pub number: String,
    pub amount: i64,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Sealable for Watched {
    fn seals(seals: &mut Seals<Self>) {
        seals
            .seal("financial")
            .string(&["number"])
            .integer(&["amount"])
            .verify_on_retrieve(Some(Reaction::Report));
    }
}

/// A seal over a column the table lacks.
#[allow(missing_docs)] // a test fixture
#[model(table = "notes", morph = "broken_note")]
pub struct Broken {
    pub id: i64,
    pub body: String,
}

impl Sealable for Broken {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("default").string(&["body", "ghost"]);
    }
}

/// Everything a command printed: `line` goes to stdout, `info`/`warn`/`error` to stderr.
fn printed(run: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", run.output(), run.error_output())
}

async fn guarded() -> Result<Guarded, SentinelError> {
    sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Guarded {
            number: "R-1",
            amount: 5_i64
        })
        .await?)
    })
    .await
}

async fn tamper(id: i64) -> laravel::Result<()> {
    db::table("invoices")
        .filter(db::col("id").eq(id))
        .update(values! { amount: 77_i64 })
        .await?;
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_retrieved_model_is_verified_and_a_tampered_one_refused() -> laravel::Result<()> {
    register::<Guarded>();
    let model = guarded().await?;
    let loaded = retrieve::<Guarded>(model.id).await?.unwrap();
    assert_eq!(loaded.number, "R-1");
    assert!(retrieve::<Guarded>(999_999).await?.is_none());
    let events = event::fake();
    tamper(model.id).await?;
    let error = retrieve::<Guarded>(model.id).await.unwrap_err();
    assert!(
        matches!(
            error,
            SentinelError::TamperedModel {
                status: VerificationStatus::Tampered,
                ..
            }
        ),
        "{error:?}"
    );
    events.assert_dispatched::<TamperDetected>();
    // A reference to a row that is gone is not intact either.
    let gone = sentinel()
        .await?
        .retrieved(&ModelRef::new("guarded_invoice", 999_999))
        .await
        .unwrap_err();
    assert!(matches!(
        gone,
        SentinelError::TamperedModel {
            status: VerificationStatus::Missing,
            ..
        }
    ));
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn the_report_reaction_loads_a_tampered_model() -> laravel::Result<()> {
    register::<Watched>();
    let model = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Watched {
            number: "R-2",
            amount: 5_i64
        })
        .await?)
    })
    .await?;
    tamper(model.id).await?;
    let events = event::fake();
    let loaded = retrieve::<Watched>(model.id).await?.unwrap();
    assert_eq!(loaded.amount, 77);
    events.assert_dispatched::<TamperDetected>();
    Ok(())
}

fn reporting() -> Application {
    common::sealing_with(|config| config.retrieve_reaction = "report".to_owned())
}

#[laravel::test(app = reporting)]
async fn the_configured_reaction_applies_without_an_override() -> laravel::Result<()> {
    register::<Guarded>();
    let model = guarded().await?;
    tamper(model.id).await?;
    assert!(retrieve::<Guarded>(model.id).await?.is_some());
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn inspect_prints_one_rows_seals(app: Application) -> laravel::Result<()> {
    register::<Guarded>();
    let model = guarded().await?;
    let shown = app
        .command(&format!("sentinel:inspect guarded_invoice {} --check-schema", model.id))
        .await;
    shown.assert_successful();
    let output = printed(&shown);
    for line in [
        "Seal [financial] of [guarded_invoice:",
        "Schema  every sealed column exists",
        "Status  intact",
        "Changed attributes  unknown",
        "Stored seal  v1 · default:k1 · hmac-sha256 · ",
        "Manifest  a:amount:int, a:number:str",
        "Values  redacted (--show-values prints them)",
        "  v1  sealed  ",
        "Seal [loose]",
    ] {
        assert!(output.contains(line), "{line}\n{output}");
    }
    let values = app
        .command(&format!(
            "sentinel:inspect guarded_invoice {} --seal=financial --show-values",
            model.id
        ))
        .await;
    values.assert_successful();
    assert!(printed(&values).contains("a:amount (int)  5"), "{}", printed(&values));
    assert!(!printed(&values).contains("Seal [loose]"));
    tamper(model.id).await?;
    let tampered = app
        .command(&format!(
            "sentinel:inspect guarded_invoice {} --seal=financial",
            model.id
        ))
        .await;
    tampered.assert_exit_code(1);
    assert!(
        printed(&tampered).contains("Changed attributes  a:amount"),
        "{}",
        printed(&tampered)
    );
    app.command("sentinel:inspect guarded_invoice 999999")
        .await
        .assert_exit_code(1);
    app.command("sentinel:inspect guarded_invoice abc")
        .await
        .assert_exit_code(1);
    app.command(&format!("sentinel:inspect guarded_invoice {} --seal=nope", model.id))
        .await
        .assert_exit_code(2);
    app.command("sentinel:inspect ghost 1").await.assert_exit_code(2);
    Ok(())
}

/// The model's columns are known at compile time: a seal over one it lacks never compiles, so
/// `sentinel:check` and `sentinel:inspect` name it.
#[laravel::test(app = common::sealing)]
async fn a_seal_over_an_unknown_column_shows(app: Application) -> laravel::Result<()> {
    register::<Broken>();
    let report = sentinel().await?.check().await?;
    let models = report.checks.iter().find(|check| check.name == "models").unwrap();
    assert_eq!(models.status, sentinel_for_rust_laravel::enums::HealthStatus::Failure);
    assert!(models.message.contains("unknown column [ghost]"), "{}", models.message);
    let shown = app.command("sentinel:inspect broken_note 1 --check-schema").await;
    shown.assert_exit_code(2);
    assert!(
        printed(&shown).contains("unknown column [ghost]"),
        "{}",
        printed(&shown)
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn install_generates_the_default_rings_key(app: Application) -> laravel::Result<()> {
    let run = app.command("sentinel:install").await;
    run.assert_successful();
    let output = printed(&run);
    for line in [
        "key_type (sealed models)  bigint",
        "A key for the default ring [default]",
        "SENTINEL_KEY=",
        "laravel migrate",
        "seals.seal(\"financial\")",
        "laravel sentinel:check",
    ] {
        assert!(output.contains(line), "{line}\n{output}");
    }
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn install_keeps_an_existing_key(app: Application) -> laravel::Result<()> {
    let run = app.command("sentinel:install").await;
    run.assert_successful();
    assert!(printed(&run).contains("already has a signing key"), "{}", printed(&run));
    Ok(())
}

fn database_default() -> Application {
    common::create_with(|config| config.rings.0.get_mut("default").unwrap().driver = "database".to_owned())
}

#[laravel::test(app = database_default)]
async fn install_points_a_database_ring_at_key_generate(app: Application) -> laravel::Result<()> {
    let run = app.command("sentinel:install").await;
    run.assert_successful();
    assert!(
        printed(&run).contains("sentinel:key:generate --database"),
        "{}",
        printed(&run)
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn checkpoint_takes_its_connections(app: Application) -> laravel::Result<()> {
    register::<Guarded>();
    guarded().await?;
    let default = std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned());
    app.command(&format!("sentinel:checkpoint --connection={default}"))
        .await
        .assert_successful()
        .assert_error_output_contains("checkpoint #");
    let elsewhere = app.command("sentinel:checkpoint --connection=missing-db").await;
    assert_ne!(elsewhere.exit_code(), 0, "{}", elsewhere.output());
    Ok(())
}

/// A host key store: one fixed HMAC key.
struct Vault(SealingKey);

#[async_trait]
impl KeyStore for Vault {
    async fn signing_key(&self) -> Result<Option<SealingKey>, SentinelError> {
        Ok(Some(self.0.clone()))
    }

    async fn find(&self, key_id: &str) -> Result<Option<SealingKey>, SentinelError> {
        Ok((self.0.key_id == key_id).then(|| self.0.clone()))
    }

    async fn all(&self) -> Result<Vec<SealingKey>, SentinelError> {
        Ok(vec![self.0.clone()])
    }
}

fn vaulted() -> Application {
    common::create_with(|config| {
        config.drivers = Drivers::new().key_store("vault", |ring, _| {
            let material = KeyMaterial::from_encoded(Algorithm::HmacSha256, Some(common::SEAL_KEY), None)?;
            Ok(Arc::new(Vault(SealingKey::new(ring, "vault-1", material, KeyStatus::Active))) as Arc<dyn KeyStore>)
        });
        config.rings.0.insert("default".to_owned(), RingConfig::new("vault"));
        config.revoked = "default:vault-2".to_owned();
    })
}

#[laravel::test(app = vaulted)]
async fn a_registered_key_store_seals_and_verifies() -> laravel::Result<()> {
    register::<Guarded>();
    let model = guarded().await?;
    let result = model.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Intact);
    assert_eq!(result.key_id.as_deref(), Some("vault-1"));
    let keys = sentinel().await?.list_keys(Some("default")).await?;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_id, "vault-1");
    Ok(())
}

fn unknown_driver() -> Application {
    common::create_with(|config| {
        config.rings.0.insert("default".to_owned(), RingConfig::new("kms"));
    })
}

#[laravel::test]
async fn an_unregistered_driver_is_refused_at_boot() {
    let error = unknown_driver().boot().await.unwrap_err().to_string();
    assert!(error.contains("unknown key driver [kms]"), "{error}");
}

static KEPT: std::sync::Mutex<Option<sentinel_for_rust_laravel::seals::ledger::AnchorPayload>> =
    std::sync::Mutex::new(None);

/// A host anchor that keeps the newest checkpoint in memory.
struct Kept;

#[async_trait]
impl sentinel_for_rust_laravel::drivers::Anchor for Kept {
    async fn publish(
        &self,
        payload: &sentinel_for_rust_laravel::seals::ledger::AnchorPayload,
    ) -> Result<(), SentinelError> {
        *KEPT.lock().unwrap() = Some(payload.clone());
        Ok(())
    }

    async fn latest(
        &self,
        _: &str,
    ) -> Result<Option<sentinel_for_rust_laravel::seals::ledger::AnchorPayload>, SentinelError> {
        Ok(KEPT.lock().unwrap().clone())
    }
}

fn anchored() -> Application {
    common::sealing_with(|config| {
        config.drivers = Drivers::new().anchor("kept", |_| {
            Ok(Arc::new(Kept) as Arc<dyn sentinel_for_rust_laravel::drivers::Anchor>)
        });
        config.anchors = "kept".to_owned();
    })
}

#[laravel::test(app = anchored)]
async fn a_registered_anchor_takes_and_proves_checkpoints() -> laravel::Result<()> {
    register::<Guarded>();
    guarded().await?;
    let api = sentinel().await?;
    let checkpoint = api.checkpoint(None).await?.unwrap();
    let kept = KEPT.lock().unwrap().clone().unwrap();
    assert_eq!(kept.seq, checkpoint.seq);
    let report = api
        .verify_ledger(sentinel_for_rust_laravel::seals::ledger::LedgerVerifyOptions::default())
        .await?;
    assert!(report.clean(), "{report:?}");
    assert_eq!(report.anchors_checked, 1);
    let health = api.check().await?;
    let anchors = health.checks.iter().find(|check| check.name == "anchors").unwrap();
    assert_eq!(anchors.message, "kept");
    Ok(())
}

#[laravel::test(app = vaulted)]
async fn a_custom_drivers_key_is_never_rotated_or_printed() -> laravel::Result<()> {
    let events = laravel::event::fake();
    let rotated = sentinel()
        .await?
        .rotate_key(sentinel_for_rust_laravel::data::keys::RotateKey::new("default"))
        .await;
    let error = rotated.expect_err("a custom driver's key must not rotate");
    assert!(error.to_string().contains("custom driver [vault]"), "{error}");
    events.assert_not_dispatched::<sentinel_for_rust_laravel::events::KeyRotated>();
    Ok(())
}
