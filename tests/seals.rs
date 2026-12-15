//! Sealed models: sealing, every verdict, the tampered-write policy, acknowledgements, unseals,
//! tombstones, recreated ids, history, bulk scans, re-seals and baselines.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use common::{Invoice, Note};
use laravel::db::{self, values};
use laravel::event;
use laravel::model::create;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::canonical::Raw;
use sentinel_for_rust_laravel::data::seals::{
    AcknowledgeTampering, BaselineOptions, PersistOperation, ResealOptions, ScanOptions, SealRequest,
};
use sentinel_for_rust_laravel::enums::{SealEvent, TamperedWritePolicy, VerificationStatus};
use sentinel_for_rust_laravel::events::{ModelSealed, SealRemoved, TamperAcknowledged, TamperDetected};
use sentinel_for_rust_laravel::seals::AcknowledgementPolicy;
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals, SentinelError, register, sentinel};

async fn invoice(number: &str, amount: i64) -> Result<Invoice, SentinelError> {
    let number = number.to_owned();
    sentinel_for_rust_laravel::create(move || async move {
        Ok(create!(Invoice {
            number: number,
            amount: amount,
        })
        .await?)
    })
    .await
}

async fn tamper(id: i64, amount: i64) -> laravel::Result<()> {
    db::table("invoices")
        .filter(db::col("id").eq(id))
        .update(values! { amount: amount })
        .await?;
    Ok(())
}

/// A create that reuses a key (SQLite's `table.id()` never does on its own).
async fn reuse(id: i64, number: &'static str) -> Result<Invoice, SentinelError> {
    sentinel_for_rust_laravel::create(move || async move {
        db::table("invoices")
            .insert(values! { id: id, number: number, amount: 1_i64 })
            .await?;
        let row: Option<Invoice> = db::table("invoices").filter(db::col("id").eq(id)).first().await?;
        Ok(row.unwrap())
    })
    .await
}

fn of(invoice: &Invoice) -> ModelRef {
    ModelRef::new("invoice", invoice.id)
}

#[laravel::test(app = common::sealing)]
async fn a_created_model_is_sealed_and_verifies_intact() -> laravel::Result<()> {
    let events = event::fake();
    let invoice = invoice("INV-1", 1250).await?;
    events.assert_dispatched_times::<ModelSealed>(1);
    let result = invoice.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Intact);
    assert_eq!(result.version, Some(1));
    assert_eq!(result.key_id.as_deref(), Some("k1"));
    assert!(invoice.is_intact().await?);
    let api = sentinel().await?;
    let record = api.current_seal(&of(&invoice), None).await?.unwrap();
    assert_eq!(
        (record.seal.as_str(), record.version, record.event),
        ("financial", 1, SealEvent::Sealed)
    );
    let history = invoice.seal_history(10).await?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].event, Some(SealEvent::Sealed));
    // The manual "notes" seal was not written, and it is lenient.
    let notes = api.verify(&of(&invoice), Some("notes")).await?;
    assert_eq!(notes.status, VerificationStatus::Unsealed);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn an_out_of_band_change_is_tampered_with_the_changed_fields() -> laravel::Result<()> {
    let invoice = invoice("INV-2", 100).await?;
    tamper(invoice.id, 999).await?;
    let events = event::fake();
    let result = invoice.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Tampered);
    assert_eq!(result.reason.as_deref(), Some("mac"));
    assert_eq!(
        result.changed_attributes,
        Some(vec!["a:amount".to_owned(), "c:doubled".to_owned()])
    );
    assert_eq!(result.changed_columns(), vec!["amount".to_owned()]);
    events.assert_dispatched::<TamperDetected>();
    let error = sentinel().await?.verify_or_fail(&of(&invoice), None).await.unwrap_err();
    assert!(matches!(
        error,
        SentinelError::TamperedModel {
            status: VerificationStatus::Tampered,
            ..
        }
    ));
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_write_to_a_tampered_row_is_refused_by_default() -> laravel::Result<()> {
    let invoice = invoice("INV-3", 100).await?;
    tamper(invoice.id, 5).await?;
    let id = invoice.id;
    let error = sentinel_for_rust_laravel::save(&invoice, move || async move {
        tamper(id, 6).await?;
        Ok(())
    })
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::TamperedModel { .. }));
    // The refused write rolled back.
    let stored: Option<i64> = db::table("invoices")
        .filter(db::col("id").eq(id))
        .value("amount")
        .await?;
    assert_eq!(stored, Some(5));
    Ok(())
}

fn resealing() -> Application {
    common::sealing_with(|config| config.on_tampered_write = "reseal".to_owned())
}

#[laravel::test(app = resealing)]
async fn the_reseal_policy_writes_and_reseals_recording_the_verdict() -> laravel::Result<()> {
    let invoice = invoice("INV-4", 100).await?;
    tamper(invoice.id, 5).await?;
    let id = invoice.id;
    let saved = sentinel_for_rust_laravel::save(&invoice, move || async move {
        tamper(id, 7).await?;
        Ok(())
    })
    .await?;
    assert_eq!(saved.amount, 7);
    let result = saved.verify_seal().await?;
    assert_eq!((result.status, result.version), (VerificationStatus::Intact, Some(2)));
    let history = saved.seal_history(10).await?;
    assert_eq!(history[0].event, Some(SealEvent::Resealed));
    assert_eq!(history[0].previous_status, Some(VerificationStatus::Tampered));
    Ok(())
}

fn skipping() -> Application {
    common::sealing_with(|config| config.on_tampered_write = "skip".to_owned())
}

#[laravel::test(app = skipping)]
async fn the_skip_policy_writes_and_leaves_the_seal() -> laravel::Result<()> {
    let invoice = invoice("INV-5", 100).await?;
    tamper(invoice.id, 5).await?;
    let id = invoice.id;
    sentinel_for_rust_laravel::save(&invoice, move || async move {
        tamper(id, 8).await?;
        Ok(())
    })
    .await?;
    let result = invoice.verify_seal().await?;
    assert_eq!((result.status, result.version), (VerificationStatus::Tampered, Some(1)));
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn an_intact_update_reseals_with_a_new_version() -> laravel::Result<()> {
    let invoice = invoice("INV-6", 100).await?;
    let id = invoice.id;
    let saved = sentinel_for_rust_laravel::save(&invoice, move || async move {
        tamper(id, 200).await?;
        Ok(())
    })
    .await?;
    let result = saved.verify_seal().await?;
    assert_eq!((result.status, result.version), (VerificationStatus::Intact, Some(2)));
    let history = saved.seal_history(10).await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].previous_status, None);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn acknowledging_reseals_and_records_why() -> laravel::Result<()> {
    let invoice = invoice("INV-7", 100).await?;
    let unchanged = invoice.acknowledge_tampering("nothing changed").await?;
    assert!(!unchanged.acknowledged);
    tamper(invoice.id, 3).await?;
    let events = event::fake();
    let result = invoice.acknowledge_tampering("  fixed by support  ").await?;
    assert!(result.acknowledged);
    assert_eq!(result.before.status, VerificationStatus::Tampered);
    events.assert_dispatched_where::<TamperAcknowledged>(|event| event.reason == "fixed by support");
    assert!(invoice.is_intact().await?);
    let error = invoice.acknowledge_tampering("   ").await.unwrap_err();
    assert!(matches!(error, SentinelError::AcknowledgementDenied(_)));
    Ok(())
}

struct Deny;

#[package_toolkit_for_rust_laravel::async_trait]
impl AcknowledgementPolicy for Deny {
    async fn authorize(&self, _request: &sentinel_for_rust_laravel::seals::AcknowledgeRequest) -> Option<String> {
        Some("not<allowed>".to_owned())
    }
}

#[laravel::test(app = common::sealing)]
async fn a_bound_policy_can_refuse_an_acknowledgement(app: Application) -> laravel::Result<()> {
    app.swap_as(std::sync::Arc::new(Deny) as std::sync::Arc<dyn AcknowledgementPolicy>);
    let invoice = invoice("INV-8", 100).await?;
    let error = invoice.unseal("cleanup").await.unwrap_err();
    assert_eq!(error.to_string(), "The acknowledgement was not authorized (denied).");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn unsealing_leaves_a_tombstone_and_a_strict_seal_reports_it() -> laravel::Result<()> {
    let invoice = invoice("INV-9", 100).await?;
    let events = event::fake();
    assert!(invoice.unseal("migrated away").await?);
    events.assert_dispatched::<SealRemoved>();
    let result = invoice.verify_seal().await?;
    assert_eq!(
        (result.status, result.reason.as_deref()),
        (VerificationStatus::Missing, Some("unsealed"))
    );
    assert!(!invoice.unseal("again").await?);
    // A strict seal is not re-sealed silently after an unseal (as PHP's SealModel): it takes
    // an acknowledgement.
    let error = invoice.seal_now().await.unwrap_err();
    assert!(matches!(
        error,
        SentinelError::TamperedModel {
            status: VerificationStatus::Missing,
            ..
        }
    ));
    let acknowledged = invoice.acknowledge_tampering("sealed again").await?;
    assert!(acknowledged.acknowledged);
    assert!(invoice.is_intact().await?);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_deleted_seal_row_is_missing_and_a_strict_unsealed_row_never_sealed() -> laravel::Result<()> {
    let invoice = invoice("INV-10", 100).await?;
    db::table("sentinel_seals").delete().await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(
        (result.status, result.reason.as_deref()),
        (VerificationStatus::Missing, Some("seal_deleted"))
    );
    let raw = create!(Invoice {
        number: "RAW",
        amount: 1_i64
    })
    .await?;
    let result = raw.verify_seal().await?;
    assert_eq!(
        (result.status, result.reason.as_deref()),
        (VerificationStatus::Missing, Some("never_sealed"))
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_rolled_back_seal_row_is_stale() -> laravel::Result<()> {
    let invoice = invoice("INV-11", 100).await?;
    let old: (String, i64) = {
        let row = sentinel().await?.current_seal(&of(&invoice), None).await?.unwrap();
        (row.key_id, row.version)
    };
    let mac: Option<String> = db::table("sentinel_seals").value("mac").await?;
    let id = invoice.id;
    sentinel_for_rust_laravel::save(&invoice, move || async move {
        tamper(id, 150).await?;
        Ok(())
    })
    .await?;
    // Restore the first seal and the first amount: a database rollback.
    tamper(invoice.id, 100).await?;
    db::table("sentinel_seals")
        .update(values! { version: old.1, mac: mac.unwrap() })
        .await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Tampered);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn deleting_tombstones_and_a_recreated_id_is_stale() -> laravel::Result<()> {
    let first = invoice("INV-12", 100).await?;
    let id = first.id;
    sentinel_for_rust_laravel::delete(&first, move || async move {
        db::table("invoices").filter(db::col("id").eq(id)).delete().await?;
        Ok(())
    })
    .await?;
    let history = sentinel().await?.ledger_history(&of(&first), None, 10).await?;
    assert_eq!(history[0].event, Some(SealEvent::Deleted));
    // A new row under the same id after a verified tombstone seals normally.
    let again = reuse(id, "INV-12b").await?;
    assert_eq!(again.id, id);
    assert!(again.is_intact().await?);
    // A row that reappears without a tombstone is refused.
    db::table("invoices").filter(db::col("id").eq(id)).delete().await?;
    let error = reuse(id, "INV-12c").await.unwrap_err();
    assert!(matches!(
        error,
        SentinelError::TamperedModel {
            status: VerificationStatus::Stale,
            ..
        }
    ));
    Ok(())
}

fn without_ledger() -> Application {
    common::sealing_with(|config| config.ledger = sentinel_for_rust_laravel::Flag(false))
}

#[laravel::test(app = without_ledger)]
async fn only_computed_drift_is_reported_as_computed() -> laravel::Result<()> {
    let invoice = invoice("INV-13", 100).await?;
    // The attributes MAC still verifies while the full MAC fails: only the computed part moved.
    let attributes: Option<String> = db::table("sentinel_seals").value("attributes_mac").await?;
    assert!(attributes.is_some());
    db::table("sentinel_seals").update(values! { mac: "AAAA" }).await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(
        (result.status, result.reason.as_deref()),
        (VerificationStatus::Tampered, Some("computed"))
    );
    assert!(result.only_computed_changed());
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn malformed_and_unknown_key_rows_are_reported() -> laravel::Result<()> {
    let invoice = invoice("INV-14", 100).await?;
    db::table("sentinel_seals").update(values! { format: 2_i64 }).await?;
    assert_eq!(invoice.verify_seal().await?.status, VerificationStatus::Malformed);
    db::table("sentinel_seals")
        .update(values! { format: 1_i64, key_id: "gone" })
        .await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(
        (result.status, result.reason.as_deref()),
        (VerificationStatus::UnknownKey, Some("not_found"))
    );
    db::table("sentinel_seals")
        .update(values! { key_id: "k1", ring: "http" })
        .await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(result.reason.as_deref(), Some("ring_not_accepted"));
    db::table("sentinel_seals")
        .update(values! { ring: "default", algorithm: "hmac-sha512" })
        .await?;
    assert_eq!(
        invoice.verify_seal().await?.status,
        VerificationStatus::AlgorithmMismatch
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn bulk_scans_reseals_and_baselines() -> laravel::Result<()> {
    register::<Invoice>();
    register::<Note>();
    let api = sentinel().await?;
    let good = invoice("INV-15", 1).await?;
    let bad = invoice("INV-16", 2).await?;
    tamper(bad.id, 3).await?;
    let report = api.scan(ScanOptions::new("invoice")).await?;
    assert_eq!(report.scanned, 4);
    assert_eq!(report.count(VerificationStatus::Intact), 1);
    assert_eq!(report.count(VerificationStatus::Tampered), 1);
    assert_eq!(report.count(VerificationStatus::Unsealed), 2);
    assert!(report.has_findings(&[VerificationStatus::Tampered]));
    let skipped = api.reseal(ResealOptions::new("invoice").seal("financial")).await?;
    assert_eq!((skipped.resealed, skipped.skipped), (0, 1));
    let dry = api
        .reseal(
            ResealOptions::new("invoice")
                .seal("financial")
                .acknowledge("audited")
                .dry_run(),
        )
        .await?;
    assert_eq!(dry.acknowledged, 1);
    let acknowledged = api
        .reseal(ResealOptions::new("invoice").seal("financial").acknowledge("audited"))
        .await?;
    assert_eq!(acknowledged.acknowledged, 1);
    assert!(bad.is_intact().await?);
    assert!(good.is_intact().await?);
    // Rows written straight to the table get a baseline seal.
    let raw = create!(Note { body: "raw" }).await?;
    let baseline = api.seal_missing(BaselineOptions::new("note", "imported")).await?;
    assert_eq!(baseline.resealed, 1);
    assert_eq!(raw.verify_seal().await?.status, VerificationStatus::Intact);
    let again = api.seal_missing(BaselineOptions::new("note", "imported")).await?;
    assert_eq!(again.resealed, 0);
    let verified = api.verify_many(&[of(&good), of(&bad)], None).await?;
    assert!(verified.all_intact());
    assert_eq!(verified.count(VerificationStatus::Intact), 2);
    let all = api.verify_all(&of(&good)).await?;
    assert_eq!(all.results.len(), 2);
    assert_eq!(all.failures().len(), 0);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn an_explicit_seal_request_records_reason_and_actor() -> laravel::Result<()> {
    let raw = create!(Invoice {
        number: "RAW",
        amount: 4_i64
    })
    .await?;
    register::<Invoice>();
    let actor = ModelRef::new("user", 7_i64);
    let sealed = sentinel()
        .await?
        .seal(SealRequest::new(of(&raw)).reason("first seal").actor(actor))
        .await?;
    assert_eq!(sealed.event, SealEvent::Sealed);
    let record = sentinel().await?.current_seal(&of(&raw), None).await?.unwrap();
    assert_eq!(record.reason.as_deref(), Some("first seal"));
    assert_eq!(
        (record.sealed_by_type.as_deref(), record.sealed_by_id),
        (Some("user"), Some(7))
    );
    tamper(raw.id, 5).await?;
    let error = sentinel().await?.seal(SealRequest::new(of(&raw))).await.unwrap_err();
    assert!(matches!(error, SentinelError::TamperedModel { .. }));
    let acknowledged = sentinel()
        .await?
        .acknowledge(AcknowledgeTampering::new(of(&raw), "ok").seal("financial"))
        .await?;
    assert!(acknowledged.acknowledged);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn persisting_an_unregistered_type_fails_with_a_clear_error() -> laravel::Result<()> {
    let error = sentinel()
        .await?
        .verify(&ModelRef::new("unknown", 1_i64), None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not a registered sealable model"));
    let error = sentinel()
        .await?
        .persist(
            "unknown",
            None,
            PersistOperation::Create,
            Box::new(|| Box::pin(async { Ok(None) })),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::InvalidSealDefinition(_)));
    Ok(())
}

#[laravel::model::model(table = "notes", morph = "broken_note")]
struct Broken {
    id: i64,
    body: String,
}

impl Sealable for Broken {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("Bad Name").string(&["body"]);
        seals.seal("keyed").integer(&["id"]);
        seals.seal("ghost").string(&["missing"]);
        seals.seal("ring").string(&["body"]).ring("nope");
        seals.seal("http").string(&["body"]).ring("http");
        seals.seal("empty");
        seals
            .seal("algorithms")
            .string(&["body"])
            .algorithms(&[sentinel_for_rust_laravel::enums::Algorithm::Ed25519])
            .accept_rings(&["default", "nope"]);
        seals.seal("scaled").float("body", 31);
        seals.seal("twice").attributes(&["body", "body"]);
        seals.seal("twice");
        seals
            .seal("computed")
            .computed("x", |_| Raw::Int(1), None)
            .computed("x", |_| Raw::Int(2), None)
            .accept_rings(&["http"]);
    }
}

impl HasSeals for Broken {}

#[laravel::test(app = common::sealing)]
async fn invalid_definitions_list_every_problem() -> laravel::Result<()> {
    let note = create!(Note { body: "x" }).await?;
    let broken: Broken = db::table("notes")
        .filter(db::col("id").eq(note.id))
        .first()
        .await?
        .unwrap();
    let error = broken.verify_seal().await.unwrap_err().to_string();
    for problem in [
        "the seal name [Bad Name] is invalid",
        "lists the primary key [id]",
        "lists the unknown column [missing]",
        "uses the unknown ring [nope]",
        "which HTTP message signatures use",
        "seal [empty] has no fields",
        "lists its own ring [default] in accept_rings()",
        "accepts the unknown ring [nope]",
        "with scale 31",
        "lists the field [a:body] twice",
        "the seal [twice] is declared twice",
        "declares the computed field [c:x] twice",
        "accepts the ring [http], which HTTP message signatures use",
    ] {
        assert!(error.contains(problem), "{problem} missing from {error}");
    }
    let _ = TamperedWritePolicy::Refuse;
    // The registry is per process: don't depend on another test registering `note` first.
    register::<common::Note>();
    let unknown = common::Note::query().first().await?.unwrap();
    let error = sentinel()
        .await?
        .verify(&ModelRef::new("note", unknown.id), Some("nope"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("declares no seal [nope]"), "{error}");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn every_declared_type_seals_and_field_tags_name_the_change() -> laravel::Result<()> {
    use common::Document;
    let document = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Document {
            tenant_id: 4_i64,
            title: "Lease",
            price: "10.5",
            ratio: 0.125_f64,
            issued_at: Some("2026-10-02T18:30:00Z".parse::<laravel::time::Timestamp>().unwrap()),
            due_on: Some("2026-11-01".to_owned()),
            meta: Some(serde_json::json!({"b": 1, "a": [1.0, 2]})),
            blob: Some(vec![0_u8, 255]),
        })
        .await?)
    })
    .await?;
    assert!(document.is_intact().await?);
    db::table("documents")
        .filter(db::col("id").eq(document.id))
        .update(values! { price: "10.50", ratio: 0.1251_f64 })
        .await?;
    // "10.50" is the same decimal; the ratio rounds to the same three places.
    assert!(document.is_intact().await?);
    db::table("documents")
        .filter(db::col("id").eq(document.id))
        .update(values! { title: "Sale" })
        .await?;
    let result = document.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Tampered);
    assert_eq!(result.changed_attributes, Some(vec!["a:title".to_owned()]));
    // The scope is bound: another tenant's id makes it a different document.
    db::table("documents")
        .filter(db::col("id").eq(document.id))
        .update(values! { title: "Lease", tenant_id: 5_i64 })
        .await?;
    assert_eq!(document.verify_seal().await?.status, VerificationStatus::Tampered);
    // The reseal policy writes and re-seals.
    let id = document.id;
    let saved = sentinel_for_rust_laravel::save(&document, move || async move {
        db::table("documents")
            .filter(db::col("id").eq(id))
            .update(values! { title: "Rent" })
            .await?;
        Ok(())
    })
    .await?;
    assert!(saved.is_intact().await?);
    Ok(())
}

/// The PHP twin's `ShouldDispatchAfterCommit` events wait for the commit: a seal written in a
/// transaction that rolls back never reaches a listener.
#[laravel::test(app = common::sealing)]
async fn seal_events_wait_for_the_commit() -> laravel::Result<()> {
    let events = event::fake();
    let rolled_back = db::transaction(async |_| {
        invoice("INV-R", 1).await?;
        Err::<(), laravel::Error>(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(rolled_back.is_err());
    events.assert_not_dispatched::<ModelSealed>();
    invoice("INV-C", 2).await?;
    events.assert_dispatched_times::<ModelSealed>(1);
    Ok(())
}

/// `ScanOptions::check_ledger = false` skips the ledger cross-check (PHP's `ScanSealsAction`:
/// `$options->checkLedger && Settings::checkLedger()`).
#[laravel::test(app = common::sealing)]
async fn a_scan_without_the_ledger_check_ignores_a_ledger_mismatch() -> laravel::Result<()> {
    register::<Invoice>();
    let api = sentinel().await?;
    invoice("INV-41", 5).await?;
    db::table("sentinel_ledger")
        .update(values! { seal_mac: "AAAA" })
        .await?;
    let mut checked = ScanOptions::new("invoice").seal("financial");
    assert_eq!(api.scan(checked.clone()).await?.count(VerificationStatus::Intact), 0);
    checked.check_ledger = false;
    let report = api.scan(checked).await?;
    assert_eq!(report.count(VerificationStatus::Intact), 1, "{report:?}");
    Ok(())
}
