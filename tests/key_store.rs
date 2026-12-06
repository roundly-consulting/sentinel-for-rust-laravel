//! The database key store: the PHP twin's legacy envelope re-sealed, refused or failed, imports
//! of PEM keys, and the config ring's previous keys.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::db::{self, values};
use laravel::event;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::data::keys::ImportKey;
use sentinel_for_rust_laravel::enums::Algorithm;
use sentinel_for_rust_laravel::events::KeyIntegrityViolated;
use sentinel_for_rust_laravel::keys::KeyMaterial;
use sentinel_for_rust_laravel::stores::ResealOutcome;
use sentinel_for_rust_laravel::{RingConfig, SentinelConfig, sentinel};

fn logs_ring(config: &mut SentinelConfig) {
    config.rings.0.insert("logs".to_owned(), RingConfig::new("database"));
}

fn app() -> Application {
    common::create_with(logs_ring)
}

fn bound_labels() -> Application {
    common::create_with(|config| {
        logs_ring(config);
        config.require_bound_label = sentinel_for_rust_laravel::Flag(true);
    })
}

async fn legacy_row(envelope: Option<&str>) -> laravel::Result<()> {
    let golden = common::golden("legacy-key-v1.json");
    let row = &golden["row"];
    let at: Timestamp = "2026-10-01T00:00:00Z".parse()?;
    db::table("sentinel_keys")
        .insert(values! {
            ring: "logs",
            kid: "billing-legacy",
            algorithm: "hmac-sha256",
            status: "verify_only",
            envelope: envelope.unwrap_or(row["envelope"].as_str().unwrap()).to_owned(),
            activates_at: at,
            label: "billing service",
            owner_type: row["owner_type"].as_str().unwrap().to_owned(),
            owner_id: 1_i64,
        })
        .await?;
    Ok(())
}

#[laravel::test(app = app)]
async fn a_legacy_php_envelope_is_resealed_once() -> laravel::Result<()> {
    legacy_row(None).await?;
    let api = sentinel().await?;
    let keys = api.list_keys(Some("logs")).await?;
    assert_eq!(keys[0].key_id, "billing-legacy");
    let dry = api.reseal_key_envelopes(Some("logs"), true).await?;
    assert_eq!(dry[0].outcome, ResealOutcome::Resealed);
    let done = api.reseal_key_envelopes(Some("logs"), false).await?;
    assert_eq!(done[0].outcome, ResealOutcome::Resealed);
    let again = api.reseal_key_envelopes(None, false).await?;
    assert!(
        again.iter().all(|key| key.outcome == ResealOutcome::Current),
        "{again:?}"
    );
    Ok(())
}

#[laravel::test(app = bound_labels)]
async fn bound_labels_refuse_the_legacy_envelope() -> laravel::Result<()> {
    legacy_row(None).await?;
    let done = sentinel().await?.reseal_key_envelopes(Some("logs"), false).await?;
    assert_eq!(done[0].outcome, ResealOutcome::Refused);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_damaged_envelope_fails_and_is_reported() -> laravel::Result<()> {
    legacy_row(Some("sentinel:aes-256-gcm:AAAA")).await?;
    let events = event::fake();
    let done = sentinel().await?.reseal_key_envelopes(Some("logs"), false).await?;
    assert_eq!(done[0].outcome, ResealOutcome::Failed);
    events.assert_dispatched::<KeyIntegrityViolated>();
    Ok(())
}

#[laravel::test(app = app)]
async fn pem_public_keys_import_and_private_ones_need_signing() -> laravel::Result<()> {
    let api = sentinel().await?;
    let ec = KeyMaterial::generate(Algorithm::EcdsaP256Sha256)?;
    let public = String::from_utf8(sentinel_for_rust_laravel::keys::codec::decode(
        &ec.encoded_public().unwrap(),
    )?)?;
    let imported = api
        .import_key(ImportKey::new(
            "logs",
            "ec-partner",
            Algorithm::EcdsaP256Sha256,
            public.as_str(),
        ))
        .await?;
    assert!(!imported.has_private);
    let private = String::from_utf8(sentinel_for_rust_laravel::keys::codec::decode(
        ec.encoded_private()?.unwrap().as_str(),
    )?)?;
    assert!(
        api.import_key(ImportKey::new(
            "logs",
            "ec-own",
            Algorithm::EcdsaP256Sha256,
            private.as_str()
        ))
        .await
        .is_err()
    );
    api.import_key(ImportKey::new("logs", "ec-own", Algorithm::EcdsaP256Sha256, private.as_str()).signing())
        .await?;
    let ed = KeyMaterial::generate(Algorithm::Ed25519)?;
    let raw = sentinel_for_rust_laravel::keys::codec::decode(&ed.encoded_public().unwrap())?;
    let mut der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    der.extend_from_slice(&raw);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        crypto_for_rust_laravel::codec::base64::encode(&der)
    );
    api.import_key(ImportKey::new("logs", "ed-partner", Algorithm::Ed25519, pem.as_str()))
        .await?;
    for bad in [
        "raw secret",
        "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----",
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
    ] {
        assert!(
            api.import_key(ImportKey::new("logs", "bad", Algorithm::Ed25519, bad))
                .await
                .is_err(),
            "{bad}"
        );
    }
    Ok(())
}

#[laravel::test(app = common::create)]
async fn previous_config_keys_must_be_well_formed() -> laravel::Result<()> {
    let secret = common::SEAL_KEY;
    for (previous, ok) in [
        (format!("old|hmac-sha256|{secret}"), true),
        ("missing-parts".to_owned(), false),
        (format!("old|md5|{secret}"), false),
        (format!("bad id!|hmac-sha256|{secret}"), false),
        ("old|hmac-sha256|base64:AAAA".to_owned(), false),
        (format!("old|hmac-sha256|{secret},old|hmac-sha256|{secret}"), false),
    ] {
        let mut config = SentinelConfig::current();
        let ring = config.rings.0.get_mut("default").unwrap();
        ring.key_id = Some("k1".to_owned());
        ring.key = Some(Secret::new(secret));
        ring.previous = Secret::new(previous.clone());
        let stores = sentinel_for_rust_laravel::stores::KeyStores::new(config);
        assert_eq!(stores.all(Some("default")).await.is_ok(), ok, "{previous}");
    }
    Ok(())
}

#[laravel::test(app = app)]
async fn imports_are_checked_before_they_are_stored() -> laravel::Result<()> {
    let api = sentinel().await?;
    let secret = common::SEAL_KEY;
    let owner = package_toolkit_for_rust_laravel::reference::ModelRef::new("partner", "acme");
    api.import_key(
        ImportKey::new("logs", "partner-a", Algorithm::HmacSha256, secret).owner(
            package_toolkit_for_rust_laravel::reference::ModelRef::new("partner", 4_i64),
        ),
    )
    .await?;
    for request in [
        ImportKey::new("logs", "bad id!", Algorithm::HmacSha256, secret),
        ImportKey::new("logs", "partner-b", Algorithm::HmacSha256, secret).label("x".repeat(200)),
        ImportKey::new("default", "partner-c", Algorithm::HmacSha256, secret),
        ImportKey::new("logs", "partner-a", Algorithm::HmacSha256, secret),
        ImportKey::new("ghost", "partner-d", Algorithm::HmacSha256, secret),
        ImportKey::new("logs", "partner-e", Algorithm::HmacSha256, secret).owner(owner),
    ] {
        assert!(api.import_key(request).await.is_err());
    }
    Ok(())
}

#[laravel::test(app = app)]
async fn a_first_rotation_of_an_empty_ring_has_no_previous_key() -> laravel::Result<()> {
    let api = sentinel().await?;
    let first = api
        .rotate_key(sentinel_for_rust_laravel::data::keys::RotateKey::new("logs"))
        .await?;
    assert!(first.previous.is_none());
    let second = api
        .rotate_key(sentinel_for_rust_laravel::data::keys::RotateKey::new("logs"))
        .await?;
    assert_eq!(second.previous.map(|key| key.key_id), Some(first.current.key_id));
    Ok(())
}
