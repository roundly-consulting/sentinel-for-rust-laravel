//! `sentinel:check` (PHP's `CheckInstallationAction`): the checks, their verdicts and the JSON
//! report, pinned by the PHP `health-report.json` golden.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use std::sync::Arc;

use common::Invoice;
use laravel::db::{self, values};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use package_toolkit_for_rust_laravel::async_trait;
use sentinel_for_rust_laravel::actions::health::CHECKS;
use sentinel_for_rust_laravel::data::health::{HealthCheck, HealthReport};
use sentinel_for_rust_laravel::drivers::Anchor;
use sentinel_for_rust_laravel::enums::HealthStatus;
use sentinel_for_rust_laravel::seals::ledger::AnchorPayload;
use sentinel_for_rust_laravel::{Drivers, Flag, RingConfig, SentinelConfig, SentinelError, register, sentinel};

fn status(name: &str) -> HealthStatus {
    match name {
        "ok" => HealthStatus::Ok,
        "warning" => HealthStatus::Warning,
        _ => HealthStatus::Failure,
    }
}

#[test]
fn the_report_encodes_as_php_does() {
    let golden = common::golden("health-report.json");
    let names: Vec<&str> = golden["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert_eq!(names, CHECKS);
    for name in golden["statuses"].as_array().unwrap() {
        assert_eq!(status(name.as_str().unwrap()).as_str(), name.as_str().unwrap());
    }
    let warnings = vec![
        HealthCheck::new("configuration", HealthStatus::Ok, "config/sentinel.php is valid"),
        HealthCheck::new(
            "anchors",
            HealthStatus::Warning,
            "none configured: a rollback of the whole database is undetectable (set SENTINEL_ANCHORS)",
        ),
        HealthCheck::new(
            "key_envelopes",
            HealthStatus::Warning,
            "1 database key(s) use the legacy envelope (sentinel.key/1) \u{2014} run \"sentinel:key:reseal\"",
        ),
    ];
    let mut failing = warnings.clone();
    failing.push(HealthCheck::new(
        "tables",
        HealthStatus::Failure,
        "missing: sentinel_keys on [sqlite]",
    ));
    for output in golden["outputs"].as_array().unwrap() {
        let checks = if output["report"] == "failing" {
            failing.clone()
        } else {
            warnings.clone()
        };
        let report = HealthReport { checks };
        let strict = output["strict"].as_bool().unwrap();
        assert_eq!(report.to_json(strict), output["json"].as_str().unwrap());
    }
}

fn find(report: &HealthReport, name: &str) -> HealthCheck {
    report.checks.iter().find(|check| check.name == name).cloned().unwrap()
}

#[laravel::test(app = common::sealing)]
async fn a_working_installation_only_warns_about_anchors() -> laravel::Result<()> {
    let report = sentinel().await?.check().await?;
    assert_eq!(report.checks.len(), CHECKS.len());
    assert!(!report.failed(), "{}", report.to_json(false));
    for name in [
        "configuration",
        "signing_keys",
        "app_key",
        "tables",
        "checkpoints",
        "schedule",
        "retired_keys",
        "stores",
        "key_envelopes",
    ] {
        assert_eq!(
            find(&report, name).status,
            HealthStatus::Ok,
            "{name}: {}",
            report.to_json(false)
        );
    }
    assert_eq!(find(&report, "anchors").status, HealthStatus::Warning);
    assert!(report.to_json(true).starts_with("{\n    \"failed\": true"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_ring_without_a_key_fails() -> laravel::Result<()> {
    let report = sentinel().await?.check().await?;
    let keys = find(&report, "signing_keys");
    assert_eq!(keys.status, HealthStatus::Failure);
    assert!(keys.message.contains("default"), "{}", keys.message);
    assert!(report.failed());
    Ok(())
}

fn verify_only() -> Application {
    common::create_with(|config| config.auto_seal = Flag(false))
}

#[laravel::test(app = verify_only)]
async fn a_verify_only_node_only_warns_about_keys() -> laravel::Result<()> {
    let keys = find(&sentinel().await?.check().await?, "signing_keys");
    assert_eq!(keys.status, HealthStatus::Warning);
    assert!(keys.message.contains("verify-only"));
    Ok(())
}

fn legacy() -> Application {
    common::sealing_with(|config| {
        config.rings.0.insert("logs".to_owned(), RingConfig::new("database"));
        config.schedule = Flag(false);
        config.backlog_warning_seconds = 60;
    })
}

#[laravel::test(app = legacy)]
async fn legacy_envelopes_backlogs_and_retired_keys_warn() -> laravel::Result<()> {
    register::<Invoice>();
    let golden = common::golden("legacy-key-v1.json");
    let row = &golden["row"];
    db::table("sentinel_keys")
        .insert(values! {
            ring: "logs",
            kid: "billing-legacy",
            algorithm: "hmac-sha256",
            status: "verify_only",
            envelope: row["envelope"].as_str().unwrap().to_owned(),
            activates_at: "2026-10-01T00:00:00Z".parse::<Timestamp>()?,
            label: "billing service",
            owner_type: row["owner_type"].as_str().unwrap().to_owned(),
            owner_id: 1_i64,
        })
        .await?;
    let invoice = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "H-1",
            amount: 1_i64
        })
        .await?)
    })
    .await?;
    db::table("sentinel_ledger")
        .update(values! { occurred_at: Timestamp::now() - 2.hours() })
        .await?;
    db::table("sentinel_seals")
        .filter(db::col("sealable_id").eq(invoice.id))
        .update(values! { key_id: "gone" })
        .await?;
    let report = sentinel().await?.check().await?;
    let envelopes = find(&report, "key_envelopes");
    assert_eq!(envelopes.status, HealthStatus::Warning);
    assert!(
        envelopes
            .message
            .starts_with("1 database key(s) use the legacy envelope (sentinel.key/1)")
    );
    assert!(!envelopes.message.contains("billing-legacy"), "never a key id");
    let backlog = find(&report, "checkpoints");
    assert_eq!(backlog.status, HealthStatus::Warning);
    assert!(backlog.message.starts_with("1 ledger entries"), "{}", backlog.message);
    assert_eq!(find(&report, "schedule").status, HealthStatus::Warning);
    let retired = find(&report, "retired_keys");
    assert_eq!(retired.status, HealthStatus::Warning);
    assert!(
        retired.message.contains("unknown keys in ring [default]"),
        "{}",
        retired.message
    );
    Ok(())
}

fn strict_labels() -> Application {
    common::sealing_with(|config| {
        config.rings.0.insert("logs".to_owned(), RingConfig::new("database"));
        config.require_bound_label = Flag(true);
        config.ledger = Flag(false);
    })
}

#[laravel::test(app = strict_labels)]
async fn legacy_envelopes_fail_under_bound_labels() -> laravel::Result<()> {
    let golden = common::golden("legacy-key-v1.json");
    db::table("sentinel_keys")
        .insert(values! {
            ring: "logs",
            kid: "billing-legacy",
            algorithm: "hmac-sha256",
            status: "verify_only",
            envelope: golden["row"]["envelope"].as_str().unwrap().to_owned(),
            activates_at: "2026-10-01T00:00:00Z".parse::<Timestamp>()?,
            label: "billing service",
            owner_type: golden["row"]["owner_type"].as_str().unwrap().to_owned(),
            owner_id: 1_i64,
        })
        .await?;
    let report = sentinel().await?.check().await?;
    assert_eq!(find(&report, "key_envelopes").status, HealthStatus::Failure);
    assert_eq!(find(&report, "checkpoints").message, "the ledger is off");
    assert_eq!(find(&report, "tables").message, "4 tables present");
    Ok(())
}

fn keyless() -> Application {
    common::configure()
        .with_config(|config, _| {
            config.app.key = None;
            let sentinel = config.section_mut::<SentinelConfig>();
            sentinel.rings.0.get_mut("default").unwrap().driver = "database".to_owned();
        })
        .create()
}

#[laravel::test(app = keyless)]
async fn a_database_ring_needs_the_app_key() -> laravel::Result<()> {
    let check = find(&sentinel().await?.check().await?, "app_key");
    assert_eq!(check.status, HealthStatus::Failure);
    assert!(check.message.contains("default"), "{}", check.message);
    Ok(())
}

fn memory_anchor() -> Application {
    common::sealing_with(|config| config.anchors = "cache".to_owned())
}

#[laravel::test(app = memory_anchor)]
async fn a_cache_anchor_in_process_memory_fails() -> laravel::Result<()> {
    let check = find(&sentinel().await?.check().await?, "anchors");
    assert_eq!(check.status, HealthStatus::Failure);
    assert!(check.message.contains("process memory"), "{}", check.message);
    Ok(())
}

struct Down;

#[async_trait]
impl Anchor for Down {
    async fn publish(&self, _: &AnchorPayload) -> Result<(), SentinelError> {
        Err(SentinelError::CorruptRecord("down".to_owned()))
    }

    async fn latest(&self, _: &str) -> Result<Option<AnchorPayload>, SentinelError> {
        Err(SentinelError::CorruptRecord("down".to_owned()))
    }
}

fn down_anchor() -> Application {
    common::sealing_with(|config| {
        config.drivers = Drivers::new()
            .anchor("down", |_| Ok(Arc::new(Down) as Arc<dyn Anchor>))
            .nonce_store("broken", |_| Err(SentinelError::CorruptRecord("broken".to_owned())));
        config.anchors = "down".to_owned();
        config.nonce_store = "broken".to_owned();
    })
}

#[laravel::test(app = down_anchor)]
async fn an_unreachable_anchor_and_a_broken_store_fail() -> laravel::Result<()> {
    let report = sentinel().await?.check().await?;
    let anchors = find(&report, "anchors");
    assert_eq!(anchors.status, HealthStatus::Failure);
    assert!(
        anchors.message.starts_with("unreachable: [down]"),
        "{}",
        anchors.message
    );
    let stores = find(&report, "stores");
    assert_eq!(stores.status, HealthStatus::Failure);
    assert!(stores.message.contains("nonce store"), "{}", stores.message);
    Ok(())
}

fn elsewhere() -> Application {
    common::sealing_with(|config| config.ledger_connections = vec![None, Some("missing-db".to_owned())])
}

#[laravel::test(app = elsewhere)]
async fn every_ledger_connection_is_checked() -> laravel::Result<()> {
    let report = sentinel().await?.check().await?;
    let tables = find(&report, "tables");
    assert_eq!(tables.status, HealthStatus::Failure);
    assert!(
        tables
            .message
            .starts_with("missing: sentinel_seals on [missing-db], sentinel_ledger on [missing-db]"),
        "{}",
        tables.message
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn the_check_command_prints_and_exits_as_php(app: Application) -> laravel::Result<()> {
    let text = app.command("sentinel:check").await;
    text.assert_successful();
    assert!(text.output().contains("! anchors"), "{}", text.output());
    assert!(text.output().contains("✔ configuration"), "{}", text.output());
    let strict = app.command("sentinel:check --strict").await;
    strict.assert_exit_code(1);
    let json = app.command("sentinel:check --json").await;
    json.assert_successful();
    let parsed: serde_json::Value = serde_json::from_str(json.output().trim()).unwrap();
    assert_eq!(parsed["failed"], false);
    assert_eq!(parsed["checks"].as_array().unwrap().len(), CHECKS.len());
    app.command("sentinel:check --json --strict").await.assert_exit_code(1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_check_command_fails_without_keys(app: Application) -> laravel::Result<()> {
    let failed = app.command("sentinel:check").await;
    failed.assert_exit_code(1);
    assert!(failed.output().contains("✘ signing_keys"), "{}", failed.output());
    Ok(())
}
