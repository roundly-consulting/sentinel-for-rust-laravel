//! Single-use nonces under real concurrency: of racing consumers on separate pool connections,
//! exactly one wins. Runs on PostgreSQL (`DB_CONNECTION=pgsql`) without the test transaction,
//! which would put every query on one connection; SQLite's in-memory database is per connection,
//! so the race only means something on a server.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::db;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::data::keys::RotateKey;
use sentinel_for_rust_laravel::http::verified::{consume_single_use_url, single_use_url};
use sentinel_for_rust_laravel::{RingConfig, SentinelConfig, SentinelError, sentinel};

async fn download() -> &'static str {
    "downloaded"
}

fn pooled() -> Application {
    pooled_builder().create()
}

/// Every test here keys its rows by its own ring, and deletes them, so the persistent PostgreSQL
/// database stays as the other suites expect it.
fn pooled_ring() -> Application {
    pooled_builder()
        .with_config(|config, _| {
            let config = config.section_mut::<SentinelConfig>();
            config.rings.0.insert("race".to_owned(), RingConfig::new("database"));
            let ring = config.rings.0.get_mut("default").unwrap();
            ring.key_id = Some("k1".to_owned());
            ring.key = Some(Secret::new(common::SEAL_KEY));
        })
        .create()
}

fn pooled_builder() -> laravel::foundation::ApplicationBuilder {
    testing_for_rust_laravel::app::configure(common::DIR, sentinel_for_rust_laravel::SentinelServiceProvider)
        .with_envs([
            (
                "DB_CONNECTION",
                std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
            ),
            (
                "DATABASE_URL",
                std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
            ),
            ("APP_KEY", common::APP_KEY.to_owned()),
        ])
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/race/{file}", download).middleware(consume_single_use_url);
            });
        })
}

const RACERS: usize = 16;

/// The tests here share one server database and run at once: migrate it once.
static MIGRATED: tokio::sync::Mutex<bool> = tokio::sync::Mutex::const_new(false);

async fn migrate(app: &Application) {
    let mut migrated = MIGRATED.lock().await;
    if !*migrated {
        app.command("migrate --force").await.assert_successful();
        *migrated = true;
    }
}

#[laravel::test(app = pooled)]
async fn racing_consumers_win_exactly_once(app: Application) -> laravel::Result<()> {
    if common::on_sqlite() {
        return Ok(());
    }
    migrate(&app).await;
    let api = sentinel().await?;
    for round in 0..5 {
        let nonce = api.issue_nonce("race", Some(60), None).await?;
        let mut racers = Vec::new();
        for _ in 0..RACERS {
            let value = nonce.value.clone();
            racers.push(laravel::task::spawn(async move {
                sentinel()
                    .await?
                    .consume_nonce("race", &value, None)
                    .await
                    .map_err(laravel::Error::from)
            }));
        }
        let mut won = 0;
        for racer in racers {
            if racer.await.map_err(|error| laravel::Error::msg(error.to_string()))?? {
                won += 1;
            }
        }
        assert_eq!(won, 1, "round {round}");
    }
    // The same through the URL: one 200, every other request a 403.
    let url = single_use_url(download, vec![("file".to_owned(), "report".to_owned())], Some(60)).await?;
    let path = url[url.find("/race/").unwrap()..].to_owned();
    let mut requests = Vec::new();
    for _ in 0..RACERS {
        let request = app.get(&path);
        requests.push(laravel::task::spawn(async move { request.await.status().as_u16() }));
    }
    let mut statuses = Vec::new();
    for request in requests {
        statuses.push(request.await.map_err(|error| laravel::Error::msg(error.to_string()))?);
    }
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|status| **status == 403).count(), RACERS - 1);
    Ok(())
}

async fn race_keys() -> laravel::Result<()> {
    db::table("sentinel_keys")
        .filter(db::col("ring").eq("race"))
        .delete()
        .await?;
    Ok(())
}

/// Racing rotations of one database ring take turns under the ring lock: every one succeeds, and
/// afterwards exactly one key signs (the PHP `RingLock`).
#[laravel::test(app = pooled_ring)]
async fn racing_rotations_leave_one_signer(app: Application) -> laravel::Result<()> {
    if common::on_sqlite() {
        return Ok(());
    }
    migrate(&app).await;
    race_keys().await?;
    let outcome = async {
        for round in 0..3 {
            let mut racers = Vec::new();
            for _ in 0..8 {
                racers.push(laravel::task::spawn(async move {
                    sentinel()
                        .await?
                        .rotate_key(RotateKey::new("race"))
                        .await
                        .map_err(laravel::Error::from)
                }));
            }
            for racer in racers {
                racer.await.map_err(|error| laravel::Error::msg(error.to_string()))??;
            }
            let signers = db::table("sentinel_keys")
                .filter(db::col("ring").eq("race"))
                .filter(db::col("status").eq("active"))
                .filter(db::col("signs_until").is_null())
                .count()
                .await?;
            assert_eq!(signers, 1, "round {round}");
        }
        Ok::<(), laravel::Error>(())
    }
    .await;
    race_keys().await?;
    outcome
}

/// A deadlock in a sealed write surfaces as the database's own error: the write ran once and
/// can't be re-run, so it is never retried into a misleading "ran out of attempts" error.
#[laravel::test(app = pooled_ring)]
async fn a_deadlocked_sealed_write_reports_the_deadlock(app: Application) -> laravel::Result<()> {
    if common::on_sqlite() {
        return Ok(());
    }
    migrate(&app).await;
    let outcome = sentinel_for_rust_laravel::create(|| async {
        db::query!("DO $$ BEGIN RAISE EXCEPTION 'conflict' USING ERRCODE = '40001'; END $$")
            .statement()
            .await?;
        Err::<common::Invoice, SentinelError>(SentinelError::CorruptRecord("not reached".to_owned()))
    })
    .await;
    let error = outcome.expect_err("the write fails").to_string();
    assert!(!error.contains("ran out of attempts"), "{error}");
    assert!(error.contains("conflict"), "{error}");
    Ok(())
}

fn pooled_logs() -> Application {
    pooled_builder()
        .with_config(|config, _| {
            let config = config.section_mut::<SentinelConfig>();
            config.rings.0.insert("logs".to_owned(), RingConfig::new("database"));
        })
        .create()
}

async fn logs_keys() -> laravel::Result<()> {
    db::table("sentinel_keys")
        .filter(db::col("ring").eq("logs"))
        .delete()
        .await?;
    Ok(())
}

/// A re-seal racing a key change waits for the row lock and seals the changed key, instead of
/// overwriting the change with an envelope sealed from the row it read before (PHP's
/// `DatabaseKeyStore::reseal` runs under `lockForUpdate`).
#[laravel::test(app = pooled_logs)]
async fn a_reseal_racing_a_key_change_keeps_the_change(app: Application) -> laravel::Result<()> {
    if common::on_sqlite() {
        return Ok(());
    }
    migrate(&app).await;
    logs_keys().await?;
    let outcome = async {
        let golden = common::golden("legacy-key-v1.json");
        let row = &golden["row"];
        let at: laravel::time::Timestamp = "2026-10-01T00:00:00Z".parse()?;
        db::table("sentinel_keys")
            .insert(db::values! {
                ring: "logs",
                kid: "billing-legacy",
                algorithm: "hmac-sha256",
                status: "verify_only",
                envelope: row["envelope"].as_str().unwrap().to_owned(),
                activates_at: at,
                label: "billing service",
                owner_type: row["owner_type"].as_str().unwrap().to_owned(),
                owner_id: 1_i64,
            })
            .await?;
        let (locked, held) = tokio::sync::oneshot::channel::<()>();
        let holder = laravel::task::spawn(async move {
            db::transaction(async move |_| {
                sentinel()
                    .await?
                    .retire_key("logs", "billing-legacy")
                    .await
                    .map_err(laravel::Error::from)?;
                let _ = locked.send(());
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                Ok::<(), laravel::Error>(())
            })
            .await
        });
        held.await.map_err(|error| laravel::Error::msg(error.to_string()))?;
        sentinel().await?.reseal_key_envelopes(Some("logs"), false).await?;
        holder.await.map_err(|error| laravel::Error::msg(error.to_string()))??;
        let keys = sentinel().await?.list_keys(Some("logs")).await?;
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert_eq!(keys[0].status.as_str(), "retired");
        Ok::<(), laravel::Error>(())
    }
    .await;
    logs_keys().await?;
    outcome
}
