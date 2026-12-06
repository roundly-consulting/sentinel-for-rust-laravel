//! The ledger: entries, checkpoints, anchors (cache, filesystem, log) and their verification.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use common::Invoice;
use laravel::db::{self, values};
use laravel::event;
use laravel::model::create;
use laravel::storage;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::enums::{LedgerFindingKind, SealEvent, VerificationStatus};
use sentinel_for_rust_laravel::events::LedgerCheckpointed;
use sentinel_for_rust_laravel::seals::ledger::{AnchorPayload, LedgerReport, LedgerVerifyOptions};
use sentinel_for_rust_laravel::{HasSeals, SentinelError, sentinel};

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

fn kinds(report: &LedgerReport) -> Vec<LedgerFindingKind> {
    report.findings.iter().map(|finding| finding.kind).collect()
}

async fn verify() -> Result<LedgerReport, SentinelError> {
    sentinel().await?.verify_ledger(LedgerVerifyOptions::default()).await
}

#[laravel::test(app = common::sealing)]
async fn checkpoints_chain_the_pending_entries() -> laravel::Result<()> {
    let api = sentinel().await?;
    assert!(api.checkpoint(None).await?.is_none());
    assert!(api.ledger_head().await?.is_none());
    for number in ["A", "B", "C"] {
        invoice(number, 10).await?;
    }
    let events = event::fake();
    let first = api.checkpoint(Some(2)).await?.unwrap();
    assert_eq!((first.seq, first.entries), (1, 2));
    let second = api.checkpoint(Some(2)).await?.unwrap();
    assert_eq!((second.seq, second.entries), (2, 1));
    assert!(api.checkpoint(None).await?.is_none());
    events.assert_dispatched_times::<LedgerCheckpointed>(2);
    let head = api.ledger_head().await?.unwrap();
    assert_eq!((head.seq, head.root.as_str()), (2, second.root.as_str()));
    let report = verify().await?;
    assert!(report.clean(), "{:?}", report.findings);
    assert_eq!((report.checkpoints, report.entries), (2, 3));
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn an_edited_entry_breaks_its_checkpoint() -> laravel::Result<()> {
    invoice("A", 1).await?;
    invoice("B", 2).await?;
    sentinel().await?.checkpoint(None).await?;
    let first: Option<i64> = db::table("sentinel_ledger")
        .order_by(db::col("id").asc())
        .value("id")
        .await?;
    db::table("sentinel_ledger")
        .filter(db::col("id").eq(first.unwrap()))
        .update(values! { reason: "rewritten" })
        .await?;
    let report = verify().await?;
    let found = kinds(&report);
    assert!(found.contains(&LedgerFindingKind::EntryInvalid), "{found:?}");
    assert!(found.contains(&LedgerFindingKind::CheckpointMismatch), "{found:?}");
    assert!(!report.clean());
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_missing_checkpoint_is_a_gap_and_a_dangling_claim_an_orphan() -> laravel::Result<()> {
    let api = sentinel().await?;
    for number in ["A", "B", "C"] {
        invoice(number, 1).await?;
        api.checkpoint(None).await?;
    }
    db::table("sentinel_checkpoints")
        .filter(db::col("seq").eq(3_i64))
        .update(values! { seq: 4_i64 })
        .await?;
    let found = kinds(&verify().await?);
    assert!(found.contains(&LedgerFindingKind::CheckpointGap), "{found:?}");
    if common::on_sqlite() {
        // Only reachable with the foreign key off (a restored partial dump).
        db::query!("PRAGMA foreign_keys = OFF").statement().await?;
        db::table("sentinel_checkpoints")
            .filter(db::col("seq").eq(4_i64))
            .delete()
            .await?;
        let found = kinds(&verify().await?);
        assert!(found.contains(&LedgerFindingKind::OrphanEntry), "{found:?}");
    }
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn heads_are_checked_against_rows_and_seals() -> laravel::Result<()> {
    let gone = invoice("A", 1).await?;
    let unsealed = invoice("B", 1).await?;
    sentinel().await?.checkpoint(None).await?;
    db::table("invoices").filter(db::col("id").eq(gone.id)).delete().await?;
    db::table("sentinel_seals")
        .filter(db::col("sealable_id").eq(unsealed.id))
        .delete()
        .await?;
    let report = verify().await?;
    let found = kinds(&report);
    assert!(found.contains(&LedgerFindingKind::EntityDeleted), "{found:?}");
    assert!(found.contains(&LedgerFindingKind::SealMissing), "{found:?}");
    // Without the entity pass, neither is looked for.
    let options = LedgerVerifyOptions {
        entities: false,
        ..LedgerVerifyOptions::default()
    };
    assert!(sentinel().await?.verify_ledger(options).await?.clean());
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_rolled_back_seal_row_is_found_by_the_ledger() -> laravel::Result<()> {
    let model = invoice("A", 1).await?;
    let id = model.id;
    sentinel_for_rust_laravel::save(&model, move || async move {
        db::table("invoices")
            .filter(db::col("id").eq(id))
            .update(values! { amount: 2_i64 })
            .await?;
        Ok(())
    })
    .await?;
    db::table("sentinel_seals").update(values! { version: 1_i64 }).await?;
    let found = kinds(&verify().await?);
    assert!(found.contains(&LedgerFindingKind::SealRolledBack), "{found:?}");
    let verdict = model.verify_seal().await?;
    assert_ne!(verdict.status, VerificationStatus::Intact);
    let history = sentinel()
        .await?
        .ledger_history(&ModelRef::new("invoice", model.id), Some("financial"), 5)
        .await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].event, Some(SealEvent::Sealed));
    Ok(())
}

fn cache_anchor() -> Application {
    common::sealing_with(|config| config.anchors = "cache".to_owned())
}

#[laravel::test(app = cache_anchor)]
async fn the_cache_anchor_takes_each_checkpoint_and_is_compared() -> laravel::Result<()> {
    invoice("A", 1).await?;
    let result = sentinel().await?.checkpoint(None).await?.unwrap();
    assert_eq!(result.anchors.len(), 1);
    assert!(result.anchors[0].published, "{:?}", result.anchors);
    let report = verify().await?;
    assert_eq!(report.anchors_checked, 1);
    assert!(report.clean(), "{:?}", report.findings);
    let key = format!("sentinel:ledger:anchor:{}", result.connection);
    let held: String = laravel::cache::get(&key).await?.unwrap();
    let mut ahead = AnchorPayload::decode(&held)?;
    ahead.seq = 9;
    laravel::cache::put(&key, ahead.encode()?, std::time::Duration::from_secs(60)).await?;
    assert!(kinds(&verify().await?).contains(&LedgerFindingKind::AnchorAhead));
    let mut other = AnchorPayload::decode(&held)?;
    other.root = "AAAA".to_owned();
    laravel::cache::put(&key, other.encode()?, std::time::Duration::from_secs(60)).await?;
    assert!(kinds(&verify().await?).contains(&LedgerFindingKind::AnchorMismatch));
    laravel::cache::put(&key, "{not json".to_owned(), std::time::Duration::from_secs(60)).await?;
    assert!(kinds(&verify().await?).contains(&LedgerFindingKind::AnchorInvalid));
    Ok(())
}

fn filesystem_anchor() -> Application {
    common::sealing_with(|config| config.anchors = "filesystem,log".to_owned())
}

#[laravel::test(app = filesystem_anchor)]
async fn the_filesystem_anchor_writes_the_latest_checkpoint() -> laravel::Result<()> {
    let disk = storage::fake("local")?;
    invoice("A", 1).await?;
    let result = sentinel().await?.checkpoint(None).await?.unwrap();
    assert!(
        result.anchors.iter().all(|publication| publication.published),
        "{:?}",
        result.anchors
    );
    let file = format!("sentinel/anchors/{}/latest.json", result.connection);
    let held = String::from_utf8(disk.get(&file).await?.to_vec()).unwrap();
    let payload = AnchorPayload::decode(&held)?;
    assert_eq!((payload.seq, payload.root.as_str()), (1, result.root.as_str()));
    let report = verify().await?;
    assert!(report.clean(), "{:?}", report.findings);
    // A write-only (log) anchor the operator kept is compared on request.
    let mut kept = payload.clone();
    kept.root = "BBBB".to_owned();
    let options = LedgerVerifyOptions {
        manual_anchor: Some(kept),
        ..LedgerVerifyOptions::default()
    };
    let found = kinds(&sentinel().await?.verify_ledger(options).await?);
    assert!(found.contains(&LedgerFindingKind::AnchorMismatch), "{found:?}");
    Ok(())
}

#[test]
fn anchor_payloads_round_trip_the_php_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("goldens/contract/format-v1.json")).unwrap();
    for case in vectors["anchor"].as_array().unwrap() {
        let bytes = case["bytes"].as_str().unwrap();
        let payload = AnchorPayload::decode(bytes).unwrap();
        assert_eq!(payload.connection, case["conn"].as_str().unwrap());
        assert_eq!(payload.encode().unwrap(), bytes);
    }
}

#[test]
fn malformed_anchor_payloads_are_refused() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("goldens/contract/format-v1.json")).unwrap();
    let good: serde_json::Value = serde_json::from_str(vectors["anchor"][0]["bytes"].as_str().unwrap()).unwrap();
    let mut cases = vec!["[]".to_owned(), "nope".to_owned()];
    for (member, value) in [
        ("v", "sentinel.anchor/2"),
        ("seq", "0"),
        ("seq", "01"),
        ("alg", "md5"),
        ("at", "2026-10-02 18:30:00"),
        ("root", ""),
    ] {
        let mut bad = good.clone();
        bad[member] = serde_json::Value::String(value.to_owned());
        cases.push(bad.to_string());
    }
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("mac");
    cases.push(missing.to_string());
    for case in cases {
        assert!(
            matches!(AnchorPayload::decode(&case), Err(SentinelError::CorruptRecord(_))),
            "{case}"
        );
    }
}

#[laravel::test(app = common::sealing)]
async fn the_ledger_backs_each_seal_verdict() -> laravel::Result<()> {
    let model = invoice("L-1", 1).await?;
    // The newest entry's MAC no longer verifies.
    db::table("sentinel_ledger")
        .update(values! { reason: "edited" })
        .await?;
    let verdict = model.verify_seal().await?;
    assert_eq!(
        (verdict.status, verdict.reason.as_deref()),
        (VerificationStatus::Tampered, Some("ledger_entry"))
    );
    // A damaged row (an unknown event) is still chained by its raw columns, and reported.
    sentinel().await?.checkpoint(None).await?;
    db::table("sentinel_ledger").update(values! { event: "bogus" }).await?;
    let found = kinds(&verify().await?);
    assert!(found.contains(&LedgerFindingKind::EntryInvalid), "{found:?}");
    // No entry at all.
    db::table("sentinel_seals")
        .update(values! { ledger_entry_id: None::<i64> })
        .await?;
    db::table("sentinel_ledger").delete().await?;
    let verdict = model.verify_seal().await?;
    assert_eq!(
        (verdict.status, verdict.reason.as_deref()),
        (VerificationStatus::Stale, Some("not_in_ledger"))
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn a_seal_row_behind_the_ledger_is_stale() -> laravel::Result<()> {
    let model = invoice("L-2", 1).await?;
    let id = model.id;
    sentinel_for_rust_laravel::save(&model, move || async move {
        db::table("invoices")
            .filter(db::col("id").eq(id))
            .update(values! { amount: 2_i64 })
            .await?;
        Ok(())
    })
    .await?;
    db::table("sentinel_ledger")
        .filter(db::col("version").eq(2_i64))
        .update(values! { version: 3_i64 })
        .await?;
    let verdict = model.verify_seal().await?;
    assert_eq!(
        (verdict.status, verdict.reason.as_deref()),
        (VerificationStatus::Stale, Some("newer_version"))
    );
    Ok(())
}

#[laravel::test(app = cache_anchor)]
async fn an_anchor_ahead_of_the_database_refuses_the_checkpoint() -> laravel::Result<()> {
    invoice("G-1", 1).await?;
    let result = sentinel().await?.checkpoint(None).await?.unwrap();
    let key = format!("sentinel:ledger:anchor:{}", result.connection);
    let held: String = laravel::cache::get(&key).await?.unwrap();
    let mut ahead = AnchorPayload::decode(&held)?;
    ahead.seq = 7;
    laravel::cache::put(&key, ahead.encode()?, std::time::Duration::from_secs(60)).await?;
    invoice("G-2", 1).await?;
    let events = event::fake();
    let next = sentinel().await?.checkpoint(None).await?.unwrap();
    assert!(!next.anchors[0].published);
    assert!(
        next.anchors[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("holds seq 7"),
        "{:?}",
        next.anchors
    );
    events.assert_dispatched::<sentinel_for_rust_laravel::events::AnchorPublishFailed>();
    let mut forked = AnchorPayload::decode(&held)?;
    forked.root = "CCCC".to_owned();
    laravel::cache::put(&key, forked.encode()?, std::time::Duration::from_secs(60)).await?;
    invoice("G-3", 1).await?;
    let again = sentinel().await?.checkpoint(None).await?.unwrap();
    assert!(
        again.anchors[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("another root"),
        "{:?}",
        again.anchors
    );
    Ok(())
}
