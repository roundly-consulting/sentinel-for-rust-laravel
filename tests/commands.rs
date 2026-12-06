//! The `sentinel:*` commands and the upkeep schedule.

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
use laravel::model::create;
use laravel::testing::prelude::*;
use sentinel_for_rust_laravel::{SentinelError, register, sentinel};

async fn invoice(number: &str) -> Result<Invoice, SentinelError> {
    let number = number.to_owned();
    sentinel_for_rust_laravel::create(move || async move {
        Ok(create!(Invoice {
            number: number,
            amount: 1_i64
        })
        .await?)
    })
    .await
}

fn database_ring() -> Application {
    common::sealing_with(|config| {
        config.rings.0.get_mut("http").unwrap().driver = "database".to_owned();
    })
}

#[laravel::test(app = common::sealing)]
async fn checkpoint_and_verify_report_the_ledger(app: Application) -> laravel::Result<()> {
    app.command("sentinel:checkpoint")
        .await
        .assert_successful()
        .assert_error_output_contains("nothing to checkpoint");
    register::<Invoice>();
    let tampered = invoice("C-1").await?;
    invoice("C-2").await?;
    app.command("sentinel:checkpoint --batch=1")
        .await
        .assert_successful()
        .assert_error_output_contains("checkpoint #2");
    app.command("sentinel:verify --ledger").await.assert_successful();
    db::table("invoices")
        .filter(db::col("id").eq(tampered.id))
        .update(values! { amount: 9_i64 })
        .await?;
    let failed = app.command("sentinel:verify invoice --max-findings=5").await;
    failed.assert_exit_code(1);
    assert!(failed.output().contains("tampered"), "{}", failed.output());
    let json = app.command("sentinel:verify invoice --json --ledger").await;
    json.assert_exit_code(1);
    let report: serde_json::Value = serde_json::from_str(json.output().trim()).unwrap();
    assert_eq!(report["models"][0]["model"], "invoice");
    app.command("sentinel:verify ghost").await.assert_exit_code(1);
    app.command("sentinel:verify --anchor=nope").await.assert_exit_code(1);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn reseal_and_seal_missing_need_their_inputs(app: Application) -> laravel::Result<()> {
    register::<Invoice>();
    let tampered = invoice("R-1").await?;
    create!(Invoice {
        number: "raw",
        amount: 1_i64
    })
    .await?;
    db::table("invoices")
        .filter(db::col("id").eq(tampered.id))
        .update(values! { amount: 9_i64 })
        .await?;
    app.command("sentinel:seal-missing invoice").await.assert_exit_code(1);
    app.command("sentinel:seal-missing invoice --reason=imported --seal=financial")
        .await
        .assert_successful()
        .assert_error_output_contains("1 sealed");
    app.command("sentinel:reseal invoice --seal=financial --dry-run")
        .await
        .assert_successful()
        .assert_error_output_contains("(dry run)");
    app.command("sentinel:reseal invoice --seal=financial --acknowledge=audited")
        .await
        .assert_successful()
        .assert_error_output_contains("1 acknowledged");
    assert!(sentinel_for_rust_laravel::HasSeals::is_intact(&tampered).await?);
    app.command("sentinel:reseal ghost").await.assert_exit_code(1);
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn key_commands_manage_the_ring(app: Application) -> laravel::Result<()> {
    app.command("sentinel:key:generate --algorithm=md5")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:generate --activate-at=soon")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:generate")
        .await
        .assert_successful()
        .assert_output_contains("SENTINEL_KEY=");
    app.command("sentinel:key:generate --ring=http --algorithm=ed25519 --kid=http-a --database --label=one --owner-type=partner --owner-id=4")
        .await
        .assert_successful()
        .assert_output_contains("Public key:");
    app.command("sentinel:key:list")
        .await
        .assert_successful()
        .assert_output_contains("http:http-a");
    app.command("sentinel:key:rotate --ring=http --algorithm=nope")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:rotate --ring=http")
        .await
        .assert_successful()
        .assert_output_contains("Previous key [http-a] is now verify-only.");
    app.command("sentinel:key:revoke http-a --ring=http")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:revoke http-a --ring=http --reason=leaked")
        .await
        .assert_successful();
    let current = sentinel().await?.list_keys(Some("http")).await?;
    let active = current
        .iter()
        .find(|key| key.key_id != "http-a")
        .unwrap()
        .key_id
        .clone();
    app.command(format!("sentinel:key:retire {active} --ring=http").as_str())
        .await
        .assert_successful();
    app.command("sentinel:key:retire k1").await.assert_exit_code(1);
    app.command("sentinel:key:reseal --dry-run").await.assert_successful();
    app.command("sentinel:key:reseal --ring=http").await.assert_successful();
    app.command("sentinel:prune --dry-run")
        .await
        .assert_successful()
        .assert_error_output_contains("Would prune");
    app.command("sentinel:prune --nonces").await.assert_successful();
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn key_import_reads_a_bounded_file(app: Application) -> laravel::Result<()> {
    app.command("sentinel:key:import partner-1 --ring=http")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:import partner-1 --ring=http --algorithm=hmac-sha256")
        .await
        .assert_exit_code(1);
    app.command("sentinel:key:import partner-1 --ring=http --algorithm=hmac-sha256 --file=/nonexistent")
        .await
        .assert_exit_code(1);
    let file = std::env::temp_dir().join(format!("sentinel-partner-{}.key", std::process::id()));
    std::fs::write(&file, format!("{}\n", common::SEAL_KEY))?;
    app.command(
        format!(
            "sentinel:key:import partner-1 --ring=http --algorithm=hmac-sha256 --file={}",
            file.display()
        )
        .as_str(),
    )
    .await
    .assert_successful()
    .assert_error_output_contains("Imported key [http:partner-1]");
    std::fs::remove_file(&file)?;
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn the_scheduler_runs_the_upkeep(app: Application) -> laravel::Result<()> {
    let listed = app.command("schedule:list -v").await;
    for command in [
        "sentinel:checkpoint",
        "sentinel:verify '--allow-empty' '--ledger'",
        "sentinel:prune",
    ] {
        assert!(listed.output().contains(command), "{command} in {}", listed.output());
    }
    Ok(())
}

fn quiet() -> Application {
    common::configure()
        .with_envs([
            ("SENTINEL_LEDGER", "false"),
            ("SENTINEL_SCHEDULE_PRUNE", "off"),
            ("SENTINEL_SCHEDULE_VERIFY", "hourly"),
        ])
        .create()
}

#[laravel::test(app = quiet)]
async fn the_schedule_follows_the_settings(app: Application) -> laravel::Result<()> {
    let output = app.command("schedule:list -v").await.output().to_owned();
    assert!(!output.contains("sentinel:checkpoint"), "{output}");
    assert!(!output.contains("sentinel:prune"), "{output}");
    assert!(
        output.contains("sentinel:verify '--allow-empty'  0 * * * *"),
        "{output}"
    );
    Ok(())
}

#[test]
fn every_scheduler_frequency_registers() {
    for frequency in [
        "everyMinute",
        "everyTwoMinutes",
        "everyFiveMinutes",
        "everyTenMinutes",
        "everyFifteenMinutes",
        "everyThirtyMinutes",
        "hourly",
        "everyTwoHours",
        "everyThreeHours",
        "everyFourHours",
        "everySixHours",
        "daily",
        "weekly",
    ] {
        let _ = common::configure()
            .with_env("SENTINEL_SCHEDULE_VERIFY", frequency)
            .create();
    }
    let _ = common::configure().with_env("SENTINEL_SCHEDULE", "false").create();
}

#[laravel::test(app = database_ring)]
async fn a_damaged_key_envelope_fails_the_reseal(app: Application) -> laravel::Result<()> {
    app.command("sentinel:key:generate --ring=http --kid=http-a --database")
        .await
        .assert_successful();
    db::table("sentinel_keys")
        .update(values! { envelope: "sentinel:aes-256-gcm:AAAA" })
        .await?;
    app.command("sentinel:key:reseal --ring=http")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("fail their integrity check");
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn a_key_in_use_is_not_retired_without_force(app: Application) -> laravel::Result<()> {
    app.command("sentinel:key:generate --ring=http --kid=http-a --database")
        .await
        .assert_successful();
    // Typed binds: the factory writes the jsonb manifest, the test only points it at the key.
    sentinel_for_rust_laravel::models::Seal::factory().create().await?;
    db::table("sentinel_seals")
        .update(values! { ring: "http", key_id: "http-a" })
        .await?;
    app.command("sentinel:key:retire http-a --ring=http")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("still use key");
    Ok(())
}

/// PHP's `intOption`: `--batch` and `--chunk` take 1–100000, `--max-findings` 0–1000000 and
/// `--limit` 1 or more, as plain digits; anything else is refused with exit 2 before any work.
#[laravel::test(app = common::sealing)]
async fn integer_options_are_range_checked(app: Application) -> laravel::Result<()> {
    register::<Invoice>();
    for (command, option) in [
        ("sentinel:checkpoint --batch=0", "batch"),
        ("sentinel:checkpoint --batch=100001", "batch"),
        ("sentinel:checkpoint --batch=abc", "batch"),
        ("sentinel:checkpoint --batch=+5", "batch"),
        ("sentinel:verify --chunk=0", "chunk"),
        ("sentinel:verify --chunk=100001", "chunk"),
        ("sentinel:verify --limit=0", "limit"),
        ("sentinel:verify --max-findings=1000001", "max-findings"),
        ("sentinel:reseal invoice --chunk=0", "chunk"),
        (
            "sentinel:seal-missing invoice --reason=baseline --chunk=100001",
            "chunk",
        ),
    ] {
        app.command(command)
            .await
            .assert_exit_code(2)
            .assert_error_output_contains(&format!("The option [--{option}] must be an integer between"));
    }
    app.command("sentinel:checkpoint --batch=100000")
        .await
        .assert_successful();
    app.command("sentinel:verify --chunk=100000 --max-findings=0 --allow-empty")
        .await
        .assert_successful();
    Ok(())
}

/// The action refuses a batch size outside 1–100000 itself (PHP's `CreateCheckpointAction`).
#[laravel::test(app = common::sealing)]
async fn the_checkpoint_refuses_a_batch_outside_the_range(_app: Application) -> laravel::Result<()> {
    for size in [0, 100_001] {
        let error = sentinel().await?.checkpoint(Some(size)).await.err();
        assert_eq!(
            error.map(|error| error.to_string()).as_deref(),
            Some("Configuration value [sentinel.ledger.batch_size] must be between 1 and 100000.")
        );
    }
    Ok(())
}
