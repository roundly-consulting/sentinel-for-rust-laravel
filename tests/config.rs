//! Every setting is checked at boot, with PHP's keys in the message.

mod common;

use sentinel_for_rust_laravel::{RingConfig, SentinelConfig};

type Change = Box<dyn Fn(&mut SentinelConfig)>;

fn ring(config: &mut SentinelConfig) -> &mut RingConfig {
    config.rings.0.get_mut("default").unwrap()
}

fn profile(config: &mut SentinelConfig) -> &mut sentinel_for_rust_laravel::SignatureProfile {
    config.profiles.0.get_mut("default").unwrap()
}

// One table of every setting; the test app is needed for `SentinelConfig::current()`.
#[allow(clippy::too_many_lines, unknown_lints, clippy::unused_async)]
#[laravel::test(app = common::create)]
async fn every_invalid_setting_names_its_key() -> laravel::Result<()> {
    let base = SentinelConfig::current();
    base.validate()?;
    let cases: Vec<(&str, Change)> = vec![
        ("key_type", Box::new(|config| config.key_type = "uiid".to_owned())),
        (
            "actor_key_type",
            Box::new(|config| config.actor_key_type = "uiid".to_owned()),
        ),
        ("ledger.batch_size", Box::new(|config| config.ledger_batch_size = 0)),
        (
            "ledger.batch_size",
            Box::new(|config| config.ledger_batch_size = 100_001),
        ),
        (
            "sealing.on_tampered_write",
            Box::new(|config| config.on_tampered_write = "explode".to_owned()),
        ),
        (
            "keys.revoked",
            Box::new(|config| config.revoked = "no-colon".to_owned()),
        ),
        (
            "ledger.anchors",
            Box::new(|config| config.anchors = "pigeon".to_owned()),
        ),
        (
            "schedule.verify",
            Box::new(|config| config.schedule_verify = "fortnightly".to_owned()),
        ),
        (
            "idempotency.min_length",
            Box::new(|config| config.idempotency.min_length = 0),
        ),
        (
            "idempotency.min_length",
            Box::new(|config| config.idempotency.max_length = 300),
        ),
        ("idempotency.ttl", Box::new(|config| config.idempotency.ttl = 0)),
        (
            "idempotency.methods",
            Box::new(|config| config.idempotency.methods = Vec::new()),
        ),
        (
            "idempotency.methods",
            Box::new(|config| config.idempotency.methods = vec!["PO ST".to_owned()]),
        ),
        (
            "idempotency.replayed_headers",
            Box::new(|config| config.idempotency.replayed_headers = vec!["content type".to_owned()]),
        ),
        ("nonces.length", Box::new(|config| config.nonce_length = 10)),
        (
            "keys.rings.Bad",
            Box::new(|config| {
                config.rings.0.insert("Bad".to_owned(), RingConfig::new("config"));
            }),
        ),
        (
            "keys.rings.default.driver",
            Box::new(|config| ring(config).driver = "vault".to_owned()),
        ),
        (
            "keys.rings.default.drivers",
            Box::new(|config| {
                ring(config).driver = "chain".to_owned();
                ring(config).drivers = vec!["chain".to_owned()];
            }),
        ),
        (
            "keys.rings.default.algorithms",
            Box::new(|config| ring(config).algorithms.clear()),
        ),
        (
            "keys.rings.default.key_id",
            Box::new(|config| ring(config).key_id = Some("bad id!".to_owned())),
        ),
        (
            "signatures.profiles.Nope",
            Box::new(|config| {
                let profile = profile(config).clone();
                config.profiles.0.insert("Nope".to_owned(), profile);
            }),
        ),
        (
            "signatures.profiles.default.ring",
            Box::new(|config| profile(config).ring = "ghost".to_owned()),
        ),
        (
            "signatures.profiles.default.label",
            Box::new(|config| profile(config).label = Some("Bad Label".to_owned())),
        ),
        (
            "signatures.profiles.default.tag",
            Box::new(|config| profile(config).tag = Some("bad\ntag".to_owned())),
        ),
        (
            "signatures.profiles.default.max_age",
            Box::new(|config| profile(config).max_age = 0),
        ),
        (
            "signatures.profiles.default.clock_skew",
            Box::new(|config| profile(config).clock_skew = -1),
        ),
        (
            "signatures.profiles.default.algorithms",
            Box::new(|config| profile(config).algorithms.clear()),
        ),
        (
            "signatures.outbound.ring",
            Box::new(|config| config.outbound.ring = "ghost".to_owned()),
        ),
        (
            "signatures.outbound.label",
            Box::new(|config| config.outbound.label = "Bad Label".to_owned()),
        ),
        (
            "signatures.outbound.components",
            Box::new(|config| config.outbound.components.clear()),
        ),
        (
            "signatures.outbound.expires_in",
            Box::new(|config| config.outbound.expires_in = Some(0)),
        ),
        (
            "signatures.outbound.tag",
            Box::new(|config| config.outbound.tag = Some("bad\ntag".to_owned())),
        ),
    ];
    for (key, change) in cases {
        let mut config = base.clone();
        change(&mut config);
        let error = config.validate().expect_err(key).to_string();
        assert!(error.contains(&format!("[sentinel.{key}")), "{key}: {error}");
    }
    assert!(base.profile(Some("ghost")).is_err());
    assert!(base.profile(None).is_ok());
    assert_ne!(base.signature_rings(), Vec::<String>::new());
    assert!(base.ledger_rings().contains(&"default".to_owned()));
    let mut debug = base.clone();
    ring(&mut debug).key = Some(package_toolkit_for_rust_laravel::config::Secret::new("hidden-value"));
    assert!(!format!("{debug:?}").contains("hidden-value"));
    Ok(())
}
