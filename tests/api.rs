//! The key, MAC, nonce, idempotency and prune API.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::db;
use laravel::event;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::data::keys::{GenerateKey, ImportKey, RevokeKey, RotateKey};
use sentinel_for_rust_laravel::data::seals::PruneOptions;
use sentinel_for_rust_laravel::enums::{Algorithm, IdempotencyRejection, KeyStatus};
use sentinel_for_rust_laravel::events::{KeyRevoked, KeyRotated};
use sentinel_for_rust_laravel::idempotency::IdempotentCall;
use sentinel_for_rust_laravel::stores::ResealOutcome;
use sentinel_for_rust_laravel::{SentinelError, sentinel};

fn database_ring() -> Application {
    common::sealing_with(|config| {
        let ring = config.rings.0.get_mut("http").unwrap();
        ring.driver = "database".to_owned();
    })
}

#[laravel::test(app = database_ring)]
async fn database_keys_are_generated_rotated_revoked_and_retired() -> laravel::Result<()> {
    let api = sentinel().await?;
    let owner = ModelRef::new("partner", 3_i64);
    let generated = api
        .generate_key(
            GenerateKey::new("http", Algorithm::Ed25519)
                .key_id("http-one")
                .owner(owner.clone())
                .label("first"),
        )
        .await?;
    assert_eq!(generated.key.key_id, "http-one");
    assert_eq!(generated.key.status, KeyStatus::Active);
    assert!(generated.env.is_none());
    assert!(generated.public.is_some());
    let duplicate = api
        .generate_key(GenerateKey::new("http", Algorithm::Ed25519).key_id("http-one"))
        .await;
    assert!(duplicate.is_err());
    let events = event::fake();
    let rotated = api.rotate_key(RotateKey::new("http")).await?;
    assert_eq!(rotated.current.algorithm, Algorithm::Ed25519);
    assert_eq!(
        rotated.previous.as_ref().map(|key| key.key_id.as_str()),
        Some("http-one")
    );
    events.assert_dispatched::<KeyRotated>();
    let keys = api.list_keys(Some("http")).await?;
    assert_eq!(keys.len(), 2);
    let revoked = api
        .revoke_key(RevokeKey::new("http", "http-one", "leaked").actor(owner))
        .await?;
    assert_eq!(revoked.status, KeyStatus::Revoked);
    events.assert_dispatched::<KeyRevoked>();
    let current = rotated.current.key_id.clone();
    let retired = api.retire_key("http", &current).await?;
    assert_eq!(retired.status, KeyStatus::Retired);
    assert!(api.revoke_key(RevokeKey::new("http", "missing", "x")).await.is_err());
    assert!(api.revoke_key(RevokeKey::new("http", &current, " ")).await.is_err());
    let resealed = api.reseal_key_envelopes(Some("http"), true).await?;
    assert!(
        resealed.iter().all(|key| key.outcome == ResealOutcome::Current),
        "{resealed:?}"
    );
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn config_keys_are_printed_as_environment_lines() -> laravel::Result<()> {
    let api = sentinel().await?;
    let generated = api
        .generate_key(GenerateKey::new("default", Algorithm::HmacSha512).for_config())
        .await?;
    let env = generated.env.unwrap();
    assert!(env.contains("SENTINEL_KEY_ID="), "{env}");
    assert!(env.contains("SENTINEL_ALGORITHM=hmac-sha512"), "{env}");
    assert_eq!(db::table("sentinel_keys").count().await?, 0);
    let rotated = api.rotate_key(RotateKey::new("default")).await?;
    assert!(rotated.env.is_some());
    let keys = api.list_keys(Some("default")).await?;
    assert_eq!(keys[0].key_id, "k1");
    assert!(api.retire_key("default", "k1").await.is_err());
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn imported_keys_verify_and_only_sign_when_allowed() -> laravel::Result<()> {
    let api = sentinel().await?;
    let secret = "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let partner = api
        .import_key(ImportKey::new("http", "partner-1", Algorithm::HmacSha256, secret).label("partner"))
        .await?;
    assert_eq!(partner.status, KeyStatus::VerifyOnly);
    let signing = api
        .import_key(ImportKey::new("http", "ours-1", Algorithm::HmacSha256, secret).signing())
        .await?;
    assert!(signing.has_private);
    assert_ne!(signing.status, KeyStatus::VerifyOnly);
    assert!(
        api.import_key(ImportKey::new("http", "bad", Algorithm::Ed25519, "nope"))
            .await
            .is_err()
    );
    assert!(
        api.import_key(ImportKey::new("nope", "x", Algorithm::HmacSha256, secret))
            .await
            .is_err()
    );
    Ok(())
}

fn mac_ring() -> Application {
    common::sealing_with(|config| {
        let mut ring = sentinel_for_rust_laravel::RingConfig::new("config");
        ring.key_id = Some("w1".to_owned());
        ring.key = Some(package_toolkit_for_rust_laravel::config::Secret::new(common::SEAL_KEY));
        config.rings.0.insert("webhooks".to_owned(), ring);
    })
}

#[laravel::test(app = mac_ring)]
async fn ring_macs_and_caller_secrets() -> laravel::Result<()> {
    let api = sentinel().await?;
    assert!(api.mac("default", b"hello").await.is_err());
    let issued = api.mac("webhooks", b"hello").await?;
    assert_eq!(
        (issued.key_id.as_str(), issued.algorithm),
        ("w1", Algorithm::HmacSha256)
    );
    let key = api
        .verify_mac("webhooks", &issued.key_id, b"hello", &issued.mac)
        .await?;
    assert_eq!(key.key_id, "w1");
    assert!(api.verify_mac("webhooks", "w1", b"hullo", &issued.mac).await.is_err());
    assert!(api.verify_mac("webhooks", "w9", b"hello", &issued.mac).await.is_err());
    for (key_id, mac) in [("w1", "not base64!"), ("bad id!", issued.mac.as_str())] {
        let error = api.verify_mac("webhooks", key_id, b"hello", mac).await.unwrap_err();
        assert_ne!(error.to_string(), "");
    }
    let mac = api.sign_with_secret(b"body", b"secret-one", Algorithm::HmacSha256)?;
    assert_eq!(mac.len(), 32);
    let secrets: [&[u8]; 2] = [b"secret-zero", b"secret-one"];
    assert_eq!(
        api.verify_with_secrets(b"body", &mac, &secrets, Algorithm::HmacSha256)?,
        Some(1)
    );
    assert_eq!(
        api.verify_with_secrets(b"bod", &mac, &secrets, Algorithm::HmacSha256)?,
        None
    );
    assert!(api.sign_with_secret(b"body", b"", Algorithm::HmacSha256).is_err());
    assert!(api.sign_with_secret(b"body", b"secret", Algorithm::Ed25519).is_err());
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn nonces_are_issued_once_and_peers_remembered() -> laravel::Result<()> {
    let api = sentinel().await?;
    let subject = ModelRef::new("user", 5_i64);
    let nonce = api.issue_nonce("reset", Some(600), Some(&subject)).await?;
    assert_eq!(nonce.purpose, "reset");
    assert!(!api.consume_nonce("reset", &nonce.value, None).await?);
    assert!(!api.consume_nonce("login", &nonce.value, Some(&subject)).await?);
    assert!(api.consume_nonce("reset", &nonce.value, Some(&subject)).await?);
    assert!(!api.consume_nonce("reset", &nonce.value, Some(&subject)).await?);
    assert!(!api.consume_nonce("reset", "short", Some(&subject)).await?);
    let until: Timestamp = Timestamp::now() + 5.minutes();
    assert!(api.remember_nonce("peer", "abcdef0123456789", until).await?);
    assert!(!api.remember_nonce("peer", "abcdef0123456789", until).await?);
    assert!(api.issue_nonce("reset", Some(0), None).await.is_err());
    assert!(api.issue_nonce("Bad Purpose", None, None).await.is_err());
    assert!(api.consume_nonce("Bad Purpose", "x", None).await.is_err());
    assert!(!api.consume_nonce("reset", &"x".repeat(600), None).await?);
    assert!(sentinel_for_rust_laravel::nonces::seen("peer", "abcdef0123456789").await?);
    assert!(!sentinel_for_rust_laravel::nonces::seen("peer", "unknown-value-000").await?);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn idempotent_runs_happen_once() -> laravel::Result<()> {
    let api = sentinel().await?;
    let call = IdempotentCall::new("charge-1", "billing").fingerprint("amount=5");
    let first = api
        .run_idempotent(
            &call,
            Box::new(|| Box::pin(async { Ok(serde_json::json!({"charged": 5})) })),
        )
        .await?;
    assert!(!first.replayed);
    let again = api
        .run_idempotent(
            &call,
            Box::new(|| Box::pin(async { Ok(serde_json::json!({"charged": 6})) })),
        )
        .await?;
    assert!(again.replayed);
    assert_eq!(again.value, serde_json::json!({"charged": 5}));
    let changed = api
        .run_idempotent(
            &IdempotentCall::new("charge-1", "billing").fingerprint("amount=6"),
            Box::new(|| Box::pin(async { Ok(serde_json::json!(null)) })),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        changed,
        SentinelError::Idempotency {
            rejection: IdempotencyRejection::Reused,
            ..
        }
    ));
    // A failing callback gives the key back.
    let failing = IdempotentCall::new("charge-2", "billing");
    assert!(
        api.run_idempotent(
            &failing,
            Box::new(|| Box::pin(async {
                Err(SentinelError::RowVanished {
                    kind: "x".to_owned(),
                    id: 1,
                })
            }))
        )
        .await
        .is_err()
    );
    let retried = api
        .run_idempotent(&failing, Box::new(|| Box::pin(async { Ok(serde_json::json!(1)) })))
        .await?;
    assert!(!retried.replayed);
    assert!(api.forget_idempotency_key("charge-1", "billing").await?);
    assert!(!api.forget_idempotency_key("charge-1", "billing").await?);
    assert!(api.forget_idempotency_key("", "billing").await.is_err());
    let typed = sentinel_for_rust_laravel::idempotency::run(
        &sentinel_for_rust_laravel::SentinelConfig::current(),
        &IdempotentCall::new("typed-1", "billing").ttl(120).lease(5),
        async || Ok(42_u32),
    )
    .await?;
    assert_eq!(typed.value, 42);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn prune_counts_then_deletes_what_expired() -> laravel::Result<()> {
    let api = sentinel().await?;
    api.issue_nonce("reset", Some(60), None).await?;
    db::table("sentinel_nonces")
        .update(laravel::db::values! { expires_at: Timestamp::now() - 1.hour() })
        .await?;
    let dry = api
        .prune(PruneOptions {
            dry_run: true,
            ..PruneOptions::default()
        })
        .await?;
    assert_eq!(dry.nonces, 1);
    let pruned = api.prune(PruneOptions::default()).await?;
    assert_eq!((pruned.nonces, pruned.idempotency_keys), (1, 0));
    assert_eq!(db::table("sentinel_nonces").count().await?, 0);
    Ok(())
}

#[laravel::test(app = common::sealing)]
async fn claims_wait_expire_and_can_be_lost() -> laravel::Result<()> {
    use sentinel_for_rust_laravel::enums::IdempotencyOutcome;
    use sentinel_for_rust_laravel::idempotency::{IdempotentRequest, ResponseSnapshot};
    let api = sentinel().await?;
    let claim = |digest: &str| IdempotentRequest {
        key_digest: digest.repeat(43),
        scope: "ip:1".to_owned(),
        fingerprint: "f".repeat(43),
        ttl: 60,
        owner_token: None,
        lease: Some(30),
    };
    let first = api.begin_idempotent_request(&claim("a")).await?;
    assert_eq!(first.outcome, IdempotencyOutcome::Proceed);
    let busy = api.begin_idempotent_request(&claim("a")).await?;
    assert_eq!(busy.outcome, IdempotencyOutcome::InProgress);
    assert!(busy.retry_after.is_some_and(|seconds| (1..=30).contains(&seconds)));
    // A stranger can't complete it.
    let stranger = IdempotentRequest {
        owner_token: Some("not-the-owner".to_owned()),
        ..claim("a")
    };
    assert!(
        !api.complete_idempotent_request(&stranger, &ResponseSnapshot::for_value(&1)?)
            .await?
    );
    // An expired lease is taken over.
    db::table("sentinel_idempotency_keys")
        .update(laravel::db::values! { locked_until: Timestamp::now() - 1.minute() })
        .await?;
    let taken = api.begin_idempotent_request(&claim("a")).await?;
    assert_eq!(taken.outcome, IdempotencyOutcome::Proceed);
    let owned = IdempotentRequest {
        owner_token: taken.owner_token.clone(),
        ..claim("a")
    };
    let mut unreplayable = ResponseSnapshot::for_value(&1)?;
    unreplayable.replayable = false;
    assert!(api.complete_idempotent_request(&owned, &unreplayable).await?);
    let unavailable = api.begin_idempotent_request(&claim("a")).await?;
    assert_eq!(unavailable.outcome, IdempotencyOutcome::Unavailable);
    // An expired, completed key starts over.
    db::table("sentinel_idempotency_keys")
        .update(laravel::db::values! { expires_at: Timestamp::now() - 1.minute() })
        .await?;
    let again = api.begin_idempotent_request(&claim("a")).await?;
    assert_eq!(again.outcome, IdempotencyOutcome::Proceed);
    api.release_idempotent_request(&IdempotentRequest {
        owner_token: again.owner_token.clone(),
        ..claim("a")
    })
    .await?;
    assert_eq!(db::table("sentinel_idempotency_keys").count().await?, 0);
    Ok(())
}

/// Key material and bearer tokens never reach a `{:?}` (a log line, a tracing field, a failing
/// assertion).
#[laravel::test(app = common::sealing)]
async fn debug_output_redacts_secrets() -> laravel::Result<()> {
    let api = sentinel().await?;
    let generated = api
        .generate_key(GenerateKey::new("default", Algorithm::HmacSha512).for_config())
        .await?;
    let env = generated.env.clone().unwrap();
    let secret = env
        .split("base64:")
        .nth(1)
        .unwrap()
        .split(['"', '\n'])
        .next()
        .unwrap()
        .to_owned();
    assert!(!format!("{generated:?}").contains(&secret), "{generated:?}");
    let rotated = api.rotate_key(RotateKey::new("default")).await?;
    let rotated_env = rotated.env.clone().unwrap();
    let rotated_secret = rotated_env
        .split("base64:")
        .nth(1)
        .unwrap()
        .split(['"', '\n'])
        .next()
        .unwrap()
        .to_owned();
    assert!(!format!("{rotated:?}").contains(&rotated_secret), "{rotated:?}");
    let import = ImportKey::new("default", "x", Algorithm::HmacSha256, common::SEAL_KEY);
    assert!(!format!("{import:?}").contains(common::SEAL_KEY), "{import:?}");
    let nonce = api.issue_nonce("reset", Some(600), None).await?;
    assert!(!format!("{nonce:?}").contains(&nonce.value), "{nonce:?}");
    let request = sentinel_for_rust_laravel::idempotency::IdempotentRequest {
        key_digest: "digest".to_owned(),
        scope: "ip:1".to_owned(),
        fingerprint: "fp".to_owned(),
        ttl: 60,
        owner_token: Some("owner-token-secret".to_owned()),
        lease: None,
    };
    assert!(!format!("{request:?}").contains("owner-token-secret"), "{request:?}");
    Ok(())
}

/// A rotation is one transaction: when ending an old signer fails, the new key is not stored.
#[laravel::test(app = database_ring)]
async fn a_rotation_that_fails_part_way_stores_nothing() -> laravel::Result<()> {
    let api = sentinel().await?;
    api.generate_key(GenerateKey::new("http", Algorithm::Ed25519).key_id("http-one"))
        .await?;
    // The signer's envelope no longer opens, so ending its signing fails.
    db::table("sentinel_keys")
        .filter(db::col("kid").eq("http-one"))
        .update(laravel::db::values! { envelope: "sentinel:aes-256-gcm:AAAA" })
        .await?;
    assert!(api.rotate_key(RotateKey::new("http")).await.is_err());
    assert_eq!(
        db::table("sentinel_keys")
            .filter(db::col("ring").eq("http"))
            .count()
            .await?,
        1
    );
    Ok(())
}
