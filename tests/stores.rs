//! The idempotency and nonce stores: `cache` (PHP's `CacheIdempotencyStore` /
//! `CacheNonceStore`), stores a host registers, and the tables' connection.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::enums::IdempotencyOutcome;
use sentinel_for_rust_laravel::idempotency::{
    self, CacheIdempotencyStore, IdempotencyStore, IdempotentCall, IdempotentRequest, ResponseSnapshot,
};
use sentinel_for_rust_laravel::nonces::{self, CacheNonceStore, DatabaseNonceStore, NonceStore};
use sentinel_for_rust_laravel::{Drivers, SentinelConfig, SentinelError, sentinel};

fn vault_request() -> IdempotentRequest {
    IdempotentRequest {
        key_digest: "digest-1".to_owned(),
        scope: "user:web:7".to_owned(),
        fingerprint: String::new(),
        ttl: 86_400,
        owner_token: None,
        lease: None,
    }
}

#[tokio::test]
async fn cache_vaults_and_keys_match_php() {
    let golden = common::golden("stores.json");
    assert_eq!(golden["app_key"], common::APP_KEY);
    common::create()
        .scope(async move || {
            let request = vault_request();
            for snapshot in golden["snapshots"].as_array().unwrap() {
                let parsed = ResponseSnapshot::from_json(snapshot["json"].as_str().unwrap())?;
                let vault = snapshot["vault"].as_str().unwrap();
                assert_eq!(
                    idempotency::open_in("cache", vault, &request, true),
                    Some(parsed.clone())
                );
                // Bound to the store: a cache record never opens as a database one.
                assert_eq!(idempotency::open(vault, &request, true), None);
                let sealed = idempotency::seal_in("cache", &parsed, &request, true)?;
                assert_eq!(idempotency::open_in("cache", &sealed, &request, true), Some(parsed));
            }
            for key in golden["keys"].as_array().unwrap() {
                let text = |name: &str| key[name].as_str().unwrap().to_owned();
                let actual = if text("store") == "idempotency" {
                    CacheIdempotencyStore::key(&text("digest"))
                } else {
                    CacheNonceStore::key(&text("purpose"), &text("digest"), &text("suffix"))
                };
                assert_eq!(actual, text("key"));
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

fn cached() -> Application {
    common::sealing_with(|config| {
        config.idempotency_store = "cache".to_owned();
        config.nonce_store = "cache".to_owned();
    })
}

fn claim(lease: Option<i64>) -> IdempotentRequest {
    IdempotentRequest {
        key_digest: "c".repeat(43),
        scope: "ip:1".to_owned(),
        fingerprint: "f".repeat(43),
        ttl: 60,
        owner_token: None,
        lease,
    }
}

async fn rewrite(field: &str, value: serde_json::Value) -> laravel::Result<()> {
    let key = CacheIdempotencyStore::key(&"c".repeat(43));
    let mut record: serde_json::Value = laravel::cache::get(&key).await?.unwrap();
    record[field] = value;
    laravel::cache::put(&key, record, std::time::Duration::from_secs(600)).await
}

#[laravel::test(app = cached)]
async fn the_cache_idempotency_store_runs_phps_state_machine() -> laravel::Result<()> {
    let api = sentinel().await?;
    let first = api.begin_idempotent_request(&claim(Some(30))).await?;
    assert_eq!(first.outcome, IdempotencyOutcome::Proceed);
    assert_eq!(laravel::db::table("sentinel_idempotency_keys").count().await?, 0);
    let busy = api.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(busy.outcome, IdempotencyOutcome::InProgress);
    assert!(busy.retry_after.is_some_and(|seconds| (1..=30).contains(&seconds)));
    let reused = api
        .begin_idempotent_request(&IdempotentRequest {
            fingerprint: "g".repeat(43),
            ..claim(None)
        })
        .await?;
    assert_eq!(reused.outcome, IdempotencyOutcome::Reused);
    let stranger = IdempotentRequest {
        owner_token: Some("not-the-owner".to_owned()),
        ..claim(None)
    };
    assert!(
        !api.complete_idempotent_request(&stranger, &ResponseSnapshot::for_value(&1)?)
            .await?
    );
    // The lease ran out: the key is taken over.
    rewrite("locked_until", serde_json::json!(Timestamp::now() - 1.minute())).await?;
    let taken = api.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(taken.outcome, IdempotencyOutcome::Proceed);
    let owned = IdempotentRequest {
        owner_token: taken.owner_token.clone(),
        ..claim(None)
    };
    assert!(
        api.complete_idempotent_request(&owned, &ResponseSnapshot::for_value(&7)?)
            .await?
    );
    let replay = api.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(replay.outcome, IdempotencyOutcome::Replay);
    assert_eq!(replay.replay.unwrap().body, b"7");
    // Expired and completed: it starts over, then a release gives it back.
    rewrite("expires_at", serde_json::json!(Timestamp::now() - 1.minute())).await?;
    let again = api.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(again.outcome, IdempotencyOutcome::Proceed);
    api.release_idempotent_request(&IdempotentRequest {
        owner_token: again.owner_token,
        ..claim(None)
    })
    .await?;
    assert!(!laravel::cache::has(&CacheIdempotencyStore::key(&"c".repeat(43))).await?);
    // An edited entry fails closed.
    laravel::cache::put(
        &CacheIdempotencyStore::key(&"c".repeat(43)),
        "garbage",
        std::time::Duration::from_secs(60),
    )
    .await?;
    let corrupt = api.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(corrupt.outcome, IdempotencyOutcome::Unavailable);
    Ok(())
}

#[laravel::test(app = cached)]
async fn a_held_cache_lock_answers_in_progress() -> laravel::Result<()> {
    let key = format!("{}:lock", CacheIdempotencyStore::key(&"c".repeat(43)));
    let lock = laravel::cache::lock(&key, std::time::Duration::from_secs(30))?;
    assert!(lock.acquire().await?);
    let decision = sentinel().await?.begin_idempotent_request(&claim(None)).await?;
    assert_eq!(decision.outcome, IdempotencyOutcome::InProgress);
    assert_eq!(decision.retry_after, Some(1));
    lock.release().await?;
    Ok(())
}

#[laravel::test(app = cached)]
async fn runs_forget_and_prune_through_the_cache_store() -> laravel::Result<()> {
    let api = sentinel().await?;
    let call = IdempotentCall::new("charge-1", "billing");
    let first = api
        .run_idempotent(&call, Box::new(|| Box::pin(async { Ok(serde_json::json!(5)) })))
        .await?;
    let again = api
        .run_idempotent(&call, Box::new(|| Box::pin(async { Ok(serde_json::json!(6)) })))
        .await?;
    assert!(!first.replayed && again.replayed);
    assert_eq!(again.value, serde_json::json!(5));
    assert!(api.forget_idempotency_key("charge-1", "billing").await?);
    assert!(!api.forget_idempotency_key("charge-1", "billing").await?);
    let pruned = api
        .prune(sentinel_for_rust_laravel::data::seals::PruneOptions::default())
        .await?;
    assert_eq!((pruned.idempotency_keys, pruned.nonces), (0, 0));
    Ok(())
}

#[laravel::test(app = cached)]
async fn the_cache_nonce_store_consumes_once_per_subject() -> laravel::Result<()> {
    let api = sentinel().await?;
    let subject = ModelRef::new("user", 5_i64);
    let nonce = api.issue_nonce("reset", Some(600), Some(&subject)).await?;
    assert_eq!(laravel::db::table("sentinel_nonces").count().await?, 0);
    assert!(!api.consume_nonce("reset", &nonce.value, None).await?);
    assert!(
        !api.consume_nonce("reset", &nonce.value, Some(&ModelRef::new("user", 6_i64)))
            .await?
    );
    assert!(api.consume_nonce("reset", &nonce.value, Some(&subject)).await?);
    assert!(!api.consume_nonce("reset", &nonce.value, Some(&subject)).await?);
    assert!(!api.consume_nonce("reset", "never-issued", None).await?);
    let until = Timestamp::now() + 5.minutes();
    assert!(!nonces::seen("peer", "abcdef0123456789").await?);
    assert!(api.remember_nonce("peer", "abcdef0123456789", until).await?);
    assert!(!api.remember_nonce("peer", "abcdef0123456789", until).await?);
    assert!(nonces::seen("peer", "abcdef0123456789").await?);
    // An expired issue is refused.
    let short = api.issue_nonce("reset", Some(1), None).await?;
    let entry = CacheNonceStore::key("reset", &nonces::digest(&short.value), "issued");
    let mut stored: serde_json::Value = laravel::cache::get(&entry).await?.unwrap();
    stored["expires"] = serde_json::json!(Timestamp::now().as_second() - 10);
    laravel::cache::put(&entry, stored, std::time::Duration::from_secs(60)).await?;
    assert!(!api.consume_nonce("reset", &short.value, None).await?);
    Ok(())
}

fn discarding() -> Application {
    common::sealing_with(|config| {
        config.nonce_store = "cache".to_owned();
        config.nonce_cache_store = Some("discard".to_owned());
    })
}

#[laravel::test]
async fn a_cache_store_without_locks_is_refused_at_boot() {
    let error = discarding().boot().await.unwrap_err().to_string();
    assert!(
        error.contains("nonces.cache_store") && error.contains("atomic locks"),
        "{error}"
    );
    let error = common::sealing_with(|config| config.idempotency_store = "nope".to_owned())
        .boot()
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("idempotency.store"), "{error}");
}

static NONCE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// A host's own nonce store: the database one, counted.
struct Counted(DatabaseNonceStore);

#[package_toolkit_for_rust_laravel::async_trait]
impl NonceStore for Counted {
    async fn issue(
        &self,
        purpose: &str,
        digest: &str,
        expires_at: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<(), SentinelError> {
        NONCE_CALLS.fetch_add(1, Ordering::SeqCst);
        self.0.issue(purpose, digest, expires_at, subject).await
    }

    async fn consume(
        &self,
        purpose: &str,
        digest: &str,
        now: Timestamp,
        subject: Option<&ModelRef>,
    ) -> Result<bool, SentinelError> {
        NONCE_CALLS.fetch_add(1, Ordering::SeqCst);
        self.0.consume(purpose, digest, now, subject).await
    }

    async fn remember(
        &self,
        purpose: &str,
        digest: &str,
        until: Timestamp,
        now: Timestamp,
    ) -> Result<bool, SentinelError> {
        self.0.remember(purpose, digest, until, now).await
    }

    async fn seen(&self, purpose: &str, digest: &str, now: Timestamp) -> Result<bool, SentinelError> {
        self.0.seen(purpose, digest, now).await
    }

    async fn prune(&self, now: Timestamp) -> Result<u64, SentinelError> {
        self.0.prune(now).await
    }
}

static IDEMPOTENCY_CALLS: AtomicUsize = AtomicUsize::new(0);

struct Refusing;

#[package_toolkit_for_rust_laravel::async_trait]
impl IdempotencyStore for Refusing {
    async fn begin(
        &self,
        _: &IdempotentRequest,
    ) -> Result<sentinel_for_rust_laravel::idempotency::IdempotencyDecision, SentinelError> {
        IDEMPOTENCY_CALLS.fetch_add(1, Ordering::SeqCst);
        Err(SentinelError::CorruptRecord("refused".to_owned()))
    }

    async fn complete(&self, _: &IdempotentRequest, _: &ResponseSnapshot) -> Result<bool, SentinelError> {
        Ok(false)
    }

    async fn release(&self, _: &IdempotentRequest) -> Result<(), SentinelError> {
        Ok(())
    }

    async fn forget(&self, _: &str) -> Result<bool, SentinelError> {
        Ok(false)
    }

    async fn prune(&self, _: Timestamp) -> Result<u64, SentinelError> {
        Ok(0)
    }
}

fn hosted() -> Application {
    common::sealing_with(|config| {
        config.drivers = Drivers::new()
            .nonce_store("counted", |config: &SentinelConfig| {
                Ok(Arc::new(Counted(DatabaseNonceStore::new(config))) as Arc<dyn NonceStore>)
            })
            .idempotency_store("refusing", |_: &SentinelConfig| {
                Ok(Arc::new(Refusing) as Arc<dyn IdempotencyStore>)
            })
            // Built-in names can't be replaced.
            .nonce_store("database", |_: &SentinelConfig| Err(SentinelError::NonceRejected));
        config.nonce_store = "counted".to_owned();
        config.idempotency_store = "refusing".to_owned();
    })
}

#[laravel::test(app = hosted)]
async fn stores_a_host_registers_are_used() -> laravel::Result<()> {
    let api = sentinel().await?;
    let nonce = api.issue_nonce("reset", None, None).await?;
    assert!(api.consume_nonce("reset", &nonce.value, None).await?);
    assert_eq!(NONCE_CALLS.load(Ordering::SeqCst), 2);
    assert_eq!(laravel::db::table("sentinel_nonces").count().await?, 1);
    let refused = api.begin_idempotent_request(&claim(None)).await.unwrap_err();
    assert!(matches!(refused, SentinelError::CorruptRecord(_)));
    assert_eq!(IDEMPOTENCY_CALLS.load(Ordering::SeqCst), 1);
    let config = SentinelConfig::current();
    assert!(nonces::store(&config).is_ok());
    assert!(config.drivers.has_nonce_store("database") && !config.drivers.has_nonce_store("other"));
    Ok(())
}

/// No test transaction: it would run every query on itself, whatever the connection.
fn elsewhere() -> Application {
    testing_for_rust_laravel::app::configure(common::DIR, sentinel_for_rust_laravel::SentinelServiceProvider)
        .with_envs([
            ("DB_CONNECTION", "sqlite".to_owned()),
            ("DATABASE_URL", "sqlite::memory:".to_owned()),
            ("APP_KEY", common::APP_KEY.to_owned()),
            ("SENTINEL_DB_CONNECTION", "sentinel-elsewhere".to_owned()),
        ])
        .with_config(|config, _| {
            let sentinel = config.section_mut::<SentinelConfig>();
            sentinel.rings.0.get_mut("default").unwrap().driver = "database".to_owned();
            sentinel.ledger_connections = vec![Some("ledger-elsewhere".to_owned())];
        })
        .create()
}

#[laravel::test(app = elsewhere)]
async fn the_tables_follow_their_connection() -> laravel::Result<()> {
    // The connection isn't registered: each error proves the query went there.
    let elsewhere = |error: SentinelError| {
        let text = error.to_string();
        assert!(text.contains("sentinel-elsewhere"), "{text}");
    };
    let api = sentinel().await?;
    elsewhere(api.issue_nonce("reset", None, None).await.unwrap_err());
    elsewhere(api.begin_idempotent_request(&claim(None)).await.unwrap_err());
    let mut request = sentinel_for_rust_laravel::data::keys::GenerateKey::new(
        "default",
        sentinel_for_rust_laravel::enums::Algorithm::HmacSha256,
    );
    request.key_id = Some("db-1".to_owned());
    elsewhere(api.generate_key(request).await.unwrap_err());
    // The ledger is read on each of `ledger_connections`.
    let options = sentinel_for_rust_laravel::seals::ledger::LedgerVerifyOptions::default();
    let text = api.verify_ledger(options).await.unwrap_err().to_string();
    assert!(text.contains("ledger-elsewhere"), "{text}");
    Ok(())
}
