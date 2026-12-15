//! The public surface: every action reachable from the manager, the fake, no class names in what
//! leaves the crate, and the boot checks.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use std::sync::Arc;

use common::{DIR, Invoice};
use laravel::model::create;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::data::keys::RotateKey;
use sentinel_for_rust_laravel::data::seals::{PersistOperation, PruneOptions, ScanOptions};
use sentinel_for_rust_laravel::seals::ledger::LedgerVerifyOptions;
use sentinel_for_rust_laravel::{Call, HasSeals, SentinelApi, SentinelFake, register, sentinel};

#[test]
fn the_manager_reaches_every_action() {
    testing_for_rust_laravel::api::assert_manager_reaches_every_action(DIR, 40);
}

#[laravel::test]
async fn the_test_application_boots() {
    common::sealing().boot().await.unwrap_or_else(|error| panic!("{error}"));
}

#[laravel::test]
async fn an_invalid_setting_stops_the_boot() {
    for (key, value) in [
        ("SENTINEL_ON_TAMPERED_WRITE", "explode"),
        ("SENTINEL_ANCHORS", "carrier-pigeon"),
        ("SENTINEL_SCHEDULE_PRUNE", "fortnightly"),
        // A string Gate ability can't be checked in Laravel Rust: never ignored silently.
        ("SENTINEL_ACKNOWLEDGE_ABILITY", "acknowledge-tampering"),
        // An unknown algorithm is never silently replaced by hmac-sha256 (PHP's Settings::ring).
        ("SENTINEL_ALGORITHM", "ED25519"),
        ("SENTINEL_HTTP_ALGORITHM", "rsa"),
    ] {
        let booted = common::configure().with_env(key, value).create().boot().await;
        assert!(booted.is_err(), "{key}={value} booted");
    }
    let error = common::configure()
        .with_env("SENTINEL_ALGORITHM", "ED25519")
        .create()
        .boot()
        .await
        .expect_err("an unknown algorithm stops the boot")
        .to_string();
    assert!(
        error.contains("keys.rings.default.algorithm") && error.contains("must be a supported algorithm name"),
        "{error}"
    );
}

#[laravel::test]
async fn a_blank_acknowledge_ability_still_boots() {
    let booted = common::configure()
        .with_env("SENTINEL_ACKNOWLEDGE_ABILITY", " ")
        .create()
        .boot()
        .await;
    booted.unwrap_or_else(|error| panic!("{error}"));
}

#[laravel::test(app = common::sealing)]
async fn the_fake_records_every_call_and_still_runs_it(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(SentinelFake::new());
    app.swap_as(Arc::clone(&fake) as Arc<dyn SentinelApi>);
    fake.assert_nothing_sealed();
    let invoice = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "F-1",
            amount: 3_i64
        })
        .await?)
    })
    .await?;
    let model = ModelRef::new("invoice", invoice.id);
    fake.assert_persisted("invoice", PersistOperation::Create);
    assert!(invoice.is_intact().await?);
    invoice.verify_seal().await?;
    fake.assert_verified(&model);
    invoice.seal_now().await?;
    fake.assert_sealed(&model);
    invoice.acknowledge_tampering("checked").await?;
    fake.assert_acknowledged(&model);
    sentinel().await?.checkpoint(None).await?;
    fake.assert_checkpointed();
    sentinel().await?.verify_ledger(LedgerVerifyOptions::default()).await?;
    sentinel().await?.scan(ScanOptions::new("invoice")).await?;
    sentinel().await?.prune(PruneOptions::default()).await?;
    let calls = fake.calls();
    assert!(calls.contains(&Call::LedgerVerified));
    assert!(calls.contains(&Call::Scanned("invoice".to_owned())));
    assert!(calls.contains(&Call::Pruned));
    let api = sentinel().await?;
    api.retrieved(&model).await?;
    api.check().await?;
    api.verify_all_in(
        sentinel_for_rust_laravel::enums::VerificationContext::Middleware,
        &model,
    )
    .await?;
    assert!(api.inspect_values(&model, None).await?.is_some());
    let calls = fake.calls();
    assert!(calls.contains(&Call::Retrieved(model.clone())));
    assert!(calls.contains(&Call::Checked));
    // A config-driver rotation fails (no database key), and is still recorded.
    let _ = sentinel().await?.rotate_key(RotateKey::new("default")).await;
    fake.assert_rotated("default");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn nothing_the_crate_emits_carries_a_class_name() -> laravel::Result<()> {
    register::<Invoice>();
    let invoice = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "N-1",
            amount: 3_i64
        })
        .await?)
    })
    .await?;
    let api = sentinel().await?;
    let verdict = invoice.verify_seal().await?;
    let scan = api.scan(ScanOptions::new("invoice")).await?;
    let history = invoice.seal_history(5).await?;
    api.checkpoint(None).await?;
    let ledger = api.verify_ledger(LedgerVerifyOptions::default()).await?;
    for value in [
        serde_json::to_value(&verdict)?,
        serde_json::to_value(&scan)?,
        serde_json::to_value(&history)?,
        serde_json::to_value(&ledger)?,
    ] {
        testing_for_rust_laravel::json::assert_no_class_names(&value);
    }
    assert_eq!(verdict.sealable_type, "invoice");
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn the_fake_forwards_every_contract_method(app: Application) -> laravel::Result<()> {
    use bytes::Bytes;
    use sentinel_for_rust_laravel::data::keys::{GenerateKey, ImportKey, RevokeKey};
    use sentinel_for_rust_laravel::data::seals::{AcknowledgeTampering, BaselineOptions, ResealOptions, SealRequest};
    use sentinel_for_rust_laravel::enums::Algorithm;
    use sentinel_for_rust_laravel::http::components::Message;
    use sentinel_for_rust_laravel::http::signatures::SigningOptions;
    use sentinel_for_rust_laravel::idempotency::{IdempotentCall, IdempotentRequest, ResponseSnapshot};

    let fake = Arc::new(SentinelFake::new());
    app.swap_as(Arc::clone(&fake) as Arc<dyn SentinelApi>);
    let api = sentinel().await?;
    register::<Invoice>();
    let invoice = create!(Invoice {
        number: "W-1",
        amount: 1_i64
    })
    .await?;
    let model = ModelRef::new("invoice", invoice.id);
    api.seal(SealRequest::new(model.clone()).seal("financial")).await?;
    api.verify(&model, None).await?;
    api.verify_or_fail(&model, None).await?;
    api.verify_all(&model).await?;
    api.verify_many(std::slice::from_ref(&model), None).await?;
    api.is_intact(&model).await?;
    api.acknowledge(AcknowledgeTampering::new(model.clone(), "fine"))
        .await?;
    api.ledger_history(&model, None, 5).await?;
    api.current_seal(&model, None).await?;
    api.reseal(ResealOptions::new("invoice")).await?;
    api.seal_missing(BaselineOptions::new("invoice", "baseline")).await?;
    assert!(api.sealables().contains(&"invoice".to_owned()));
    api.unseal(AcknowledgeTampering::new(model.clone(), "gone")).await?;
    api.ledger_head().await?;
    let _ = api
        .generate_key(GenerateKey::new("default", Algorithm::HmacSha256).for_config())
        .await;
    let _ = api
        .import_key(ImportKey::new("http", "x", Algorithm::HmacSha256, common::SEAL_KEY))
        .await;
    let _ = api.revoke_key(RevokeKey::new("http", "x", "test")).await;
    let _ = api.retire_key("http", "x").await;
    api.list_keys(None).await?;
    let _ = api.reseal_key_envelopes(None, true).await;
    let _ = api.mac("default", b"x").await;
    let _ = api.verify_mac("default", "k1", b"x", "AAAA").await;
    api.sign_with_secret(b"x", b"secret", Algorithm::HmacSha256)?;
    api.verify_with_secrets(b"x", b"mac", &[b"secret"], Algorithm::HmacSha256)?;
    let request = http::Request::post("https://example.com/a").body(Bytes::new())?;
    let _ = api.sign_request(request, "k1", &SigningOptions::new()).await;
    let incoming = Message::outgoing(&http::Request::post("https://example.com/a").body(Bytes::new())?);
    let _ = api.verify_request_signature(&incoming, None).await;
    let _ = api.verify_request_signature_deferred(&incoming, None).await;
    fake.assert_signature_verified_deferred(None);
    let response = http::Response::builder().status(200).body(Bytes::new())?;
    let _ = api.verify_response_signature(&response, None).await;
    let claim = IdempotentRequest {
        key_digest: "d".repeat(43),
        scope: "ip:1".to_owned(),
        fingerprint: "f".repeat(43),
        ttl: 60,
        owner_token: None,
        lease: None,
    };
    let decision = api.begin_idempotent_request(&claim).await?;
    let owned = IdempotentRequest {
        owner_token: decision.owner_token.clone(),
        ..claim
    };
    api.complete_idempotent_request(&owned, &ResponseSnapshot::for_value(&1)?)
        .await?;
    let _ = api.release_idempotent_request(&owned).await;
    api.run_idempotent(
        &IdempotentCall::new("fake-run", "s"),
        Box::new(|| Box::pin(async { Ok(serde_json::json!(true)) })),
    )
    .await?;
    api.forget_idempotency_key("fake-run", "s").await?;
    let nonce = api.issue_nonce("p", None, None).await?;
    api.consume_nonce("p", &nonce.value, None).await?;
    let until = laravel::time::Timestamp::now() + laravel::time::ToSpan::minutes(1);
    api.remember_nonce("peer", "0123456789abcdef", until).await?;
    let calls = fake.calls();
    assert!(calls.contains(&Call::Unsealed(model.clone())));
    assert!(calls.contains(&Call::Resealed("invoice".to_owned())));
    assert!(calls.contains(&Call::Baselined("invoice".to_owned())));
    assert!(calls.contains(&Call::NonceIssued("p".to_owned())));
    fake.assert_signed_with("k1");
    Ok(())
}

/// `is_intact` and `verify_many` are verifies too: the fake records one per model, as PHP's
/// fake does (`verifyAll` / `verifyManyIn` go through `verify`).
#[laravel::test(app = common::sealing)]
async fn the_fake_records_is_intact_and_verify_many(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(SentinelFake::new());
    app.swap_as(Arc::clone(&fake) as Arc<dyn SentinelApi>);
    let first = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "F-2",
            amount: 3_i64
        })
        .await?)
    })
    .await?;
    assert!(first.is_intact().await?);
    fake.assert_verified(&ModelRef::new("invoice", first.id));
    let second = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "F-3",
            amount: 4_i64
        })
        .await?)
    })
    .await?;
    let third = ModelRef::new("invoice", second.id);
    sentinel()
        .await?
        .verify_many(std::slice::from_ref(&third), None)
        .await?;
    fake.assert_verified(&third);
    Ok(())
}
