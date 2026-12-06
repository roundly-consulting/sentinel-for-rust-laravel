//! Bulk work over selected rows: `reseal_where` and `update_and_reseal` (pinned by the PHP
//! `bulk-reseals.json` golden), the scan's filter, progress and schema check, `--upgrade-format`
//! and `sentinel:verify --fail-on`.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use laravel::db::{self, values};
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use sentinel_for_rust_laravel::data::seals::{
    Progress, ResealOptions, ResealReport, ResealWhere, RowFilter, ScanOptions, UpdateAndReseal,
};
use sentinel_for_rust_laravel::{
    Call, HasSeals, Sealable, Seals, SentinelApi, SentinelError, SentinelFake, register, sentinel,
};

#[allow(missing_docs)] // a test fixture
#[model(table = "invoices", morph = "bulk_invoice")]
pub struct BulkInvoice {
    pub id: i64,
    pub number: String,
    pub amount: i64,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Sealable for BulkInvoice {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("main").string(&["number"]).integer(&["amount"]);
        seals.seal("label").string(&["number"]);
    }
}

impl HasSeals for BulkInvoice {}

/// A model whose struct has a column its table lacks.
#[allow(missing_docs)] // a test fixture
#[model(table = "notes", morph = "ghostly_note")]
pub struct Ghostly {
    pub id: i64,
    pub body: String,
    pub ghost: Option<String>,
}

impl Sealable for Ghostly {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("default").string(&["body", "ghost"]);
    }
}

#[derive(Debug, Clone, db::FromRow)]
struct Entry {
    sealable_id: i64,
    seal: String,
    version: i64,
    event: String,
    previous_status: Option<String>,
    reason: Option<String>,
    changed: Option<serde_json::Value>,
}

async fn rows() -> Result<Vec<(String, i64)>, SentinelError> {
    let mut ids = Vec::new();
    for number in ["B-1", "B-2", "B-3"] {
        let model = sentinel_for_rust_laravel::create(move || async move {
            Ok(create!(BulkInvoice {
                number: number,
                amount: 1_i64
            })
            .await?)
        })
        .await?;
        ids.push((number.to_owned(), model.id));
    }
    Ok(ids)
}

async fn ledger(ids: &[(String, i64)]) -> laravel::Result<serde_json::Value> {
    let keys: Vec<i64> = ids.iter().map(|(_, id)| *id).collect();
    let entries: Vec<Entry> = db::table("sentinel_ledger")
        .filter(db::col("sealable_id").is_in(keys))
        .order_by(db::col("sealable_id").asc())
        .order_by(db::col("seal").asc())
        .order_by(db::col("version").asc())
        .get()
        .await?;
    Ok(serde_json::Value::Array(
        entries
            .into_iter()
            .map(|entry| {
                let row = ids.iter().find(|(_, id)| *id == entry.sealable_id).unwrap().0.clone();
                serde_json::json!({
                    "row": row,
                    "seal": entry.seal,
                    "version": entry.version,
                    "event": entry.event,
                    "previous_status": entry.previous_status,
                    "reason": entry.reason,
                    "changed": entry.changed,
                })
            })
            .collect(),
    ))
}

fn counts(report: &ResealReport) -> serde_json::Value {
    serde_json::json!({
        "resealed": report.resealed,
        "acknowledged": report.acknowledged,
        "skipped": report.skipped,
        "failed": report.failed,
    })
}

fn numbers(numbers: &'static [&'static str]) -> RowFilter {
    RowFilter::new(move |query| {
        query
            .filter(db::col("number").is_in(numbers.iter().map(|number| (*number).to_owned()).collect::<Vec<_>>()))
            .order_by(db::col("number").desc())
    })
}

async fn set_amount(id: i64, amount: i64) -> laravel::Result<()> {
    db::table("invoices")
        .filter(db::col("id").eq(id))
        .update(values! { amount: amount })
        .await?;
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn bulk_reseals_write_phps_ledger() -> laravel::Result<()> {
    register::<BulkInvoice>();
    let golden = common::golden("bulk-reseals.json");
    let steps = golden["steps"].as_array().unwrap();
    let ids = rows().await?;
    let api = sentinel().await?;

    set_amount(ids[1].1, 2).await?;
    let report = api
        .reseal_where(ResealWhere::new("bulk_invoice", numbers(&["B-1", "B-2"]), "bulk fix"))
        .await?;
    assert_eq!(counts(&report), steps[0]["report"]);
    assert_eq!(ledger(&ids).await?, steps[0]["ledger"]);

    let report = api
        .update_and_reseal(
            UpdateAndReseal::new("bulk_invoice", numbers(&["B-1", "B-3"]), "repricing").set("amount", 9_i64),
        )
        .await?;
    assert_eq!(counts(&report), steps[1]["report"]);
    assert_eq!(ledger(&ids).await?, steps[1]["ledger"]);

    set_amount(ids[2].1, 3).await?;
    let refused = api
        .update_and_reseal(
            UpdateAndReseal::new("bulk_invoice", numbers(&["B-2", "B-3"]), "refused").set("amount", 7_i64),
        )
        .await
        .unwrap_err();
    assert!(steps[2]["refused"].as_bool().unwrap());
    assert!(
        matches!(&refused, SentinelError::TamperedModels { results } if results.len() == 1),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        "1 sealed model(s) are not intact; nothing was written."
    );
    let amounts: Vec<i64> = db::table("invoices")
        .filter(db::col("id").is_in(ids.iter().map(|(_, id)| *id).collect::<Vec<_>>()))
        .order_by(db::col("id"))
        .pluck("amount")
        .await?;
    let shown: Vec<String> = amounts.iter().map(ToString::to_string).collect();
    assert_eq!(serde_json::json!(shown), steps[2]["amounts"]);
    assert_eq!(ledger(&ids).await?, steps[2]["ledger"]);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn bulk_requests_are_validated_and_recorded(app: Application) -> laravel::Result<()> {
    register::<BulkInvoice>();
    let fake = Arc::new(SentinelFake::new());
    app.swap_as(Arc::clone(&fake) as Arc<dyn SentinelApi>);
    let api = sentinel().await?;
    let bad = api
        .update_and_reseal(UpdateAndReseal::new("bulk_invoice", numbers(&["B-1"]), "x").set("bad column", 1_i64))
        .await
        .unwrap_err();
    assert_eq!(
        bad.to_string(),
        "[(invalid)] is not a column name a mass update may set."
    );
    let empty = api
        .reseal_where(ResealWhere::new("bulk_invoice", numbers(&["B-1"]), "  ").seal("main"))
        .await
        .unwrap_err();
    assert!(matches!(empty, SentinelError::AcknowledgementDenied(_)));
    let none = api
        .update_and_reseal(UpdateAndReseal::new("bulk_invoice", numbers(&["nope"]), "none").set("amount", 1_i64))
        .await?;
    assert_eq!(none.resealed, 0);
    let calls = fake.calls();
    assert!(calls.contains(&Call::ResealedWhere("bulk_invoice".to_owned())));
    assert!(calls.contains(&Call::UpdatedAndResealed("bulk_invoice".to_owned())));
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_scan_takes_a_filter_and_reports_progress() -> laravel::Result<()> {
    register::<BulkInvoice>();
    rows().await?;
    let seen = Arc::new(AtomicU64::new(0));
    let sink = Arc::clone(&seen);
    let mut options = ScanOptions::new("bulk_invoice")
        .filtered(numbers(&["B-1", "B-3"]))
        .on_progress(Progress::new(move |rows| sink.store(rows, Ordering::SeqCst)));
    options.chunk = 1;
    options.check_schema = true;
    let report = sentinel().await?.scan(options.clone()).await?;
    assert_eq!(report.scanned, 4, "two rows, two seals");
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    options.limit = Some(1);
    let limited = sentinel().await?.scan(options).await?;
    assert_eq!(limited.scanned, 2);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(format!("{:?}", numbers(&[])), "RowFilter(..)");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_scan_checks_the_schema_first(app: Application) -> laravel::Result<()> {
    register::<Ghostly>();
    let mut options = ScanOptions::new("ghostly_note");
    options.check_schema = true;
    let error = sentinel().await?.scan(options).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Seal [default] of [ghostly_note] covers the column [ghost], which its table does not have."
    );
    let report = sentinel().await?.check().await?;
    let models = report.checks.iter().find(|check| check.name == "models").unwrap();
    assert!(
        models
            .message
            .contains("[ghostly_note] seals columns its table lacks: ghost"),
        "{}",
        models.message
    );
    db::table("notes").insert(values! { body: "x" }).await?;
    let id: i64 = db::table("notes").max("id").await?.unwrap();
    let shown = app
        .command(&format!("sentinel:inspect ghostly_note {id} --check-schema"))
        .await;
    shown.assert_exit_code(2);
    assert!(shown.output().contains("Schema  MISSING: ghost"), "{}", shown.output());
    let verify = app.command("sentinel:verify ghostly_note --check-schema").await;
    assert_eq!(verify.exit_code(), 1);
    assert!(
        verify.error_output().contains("covers the column [ghost]"),
        "{}",
        verify.error_output()
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn upgrade_format_reseals_nothing_today(app: Application) -> laravel::Result<()> {
    register::<BulkInvoice>();
    rows().await?;
    let report = sentinel()
        .await?
        .reseal(ResealOptions::new("bulk_invoice").upgrade_format())
        .await?;
    assert_eq!((report.resealed, report.skipped), (0, 0));
    app.command("sentinel:reseal bulk_invoice --upgrade-format")
        .await
        .assert_successful()
        .assert_error_output_contains("0 re-sealed");
    let seen = Arc::new(AtomicU64::new(0));
    let sink = Arc::clone(&seen);
    sentinel()
        .await?
        .reseal(
            ResealOptions::new("bulk_invoice")
                .on_progress(Progress::new(move |rows| sink.store(rows, Ordering::SeqCst))),
        )
        .await?;
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    Ok(())
}

fn backlogged() -> Application {
    common::sealing_with(|config| config.backlog_warning_seconds = 60)
}

#[laravel::test(app = backlogged)]
async fn verify_fails_on_what_fail_on_names(app: Application) -> laravel::Result<()> {
    register::<BulkInvoice>();
    let ids = rows().await?;
    set_amount(ids[0].1, 5).await?;
    let command = |extra: &str| format!("sentinel:verify bulk_invoice {extra}");
    app.command(&command("")).await.assert_exit_code(1);
    app.command(&command("--fail-on=missing")).await.assert_successful();
    app.command(&command("--fail-on=missing,tampered"))
        .await
        .assert_exit_code(1);
    app.command(&command("--fail-on=tampered --fail-on=unsealed"))
        .await
        .assert_exit_code(1);
    let unknown = app.command(&command("--fail-on=bogus")).await;
    unknown.assert_exit_code(2);
    assert!(
        unknown
            .error_output()
            .contains("The option [--fail-on] names an unknown status or ledger finding [bogus]."),
        "{}",
        unknown.error_output()
    );
    app.command(&command("--fail-on=b@d")).await.assert_exit_code(2);
    // A backlog is a warning, unless --fail-on names it.
    set_amount(ids[0].1, 1).await?;
    app.travel_to(Timestamp::now() + 2.hours());
    app.command(&command("--ledger")).await.assert_successful();
    app.command(&command("--ledger --fail-on=backlog"))
        .await
        .assert_exit_code(1);
    Ok(())
}
