//! The input builders set what they name.

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use sentinel_for_rust_laravel::data::keys::{GenerateKey, ImportKey, RevokeKey, RotateKey};
use sentinel_for_rust_laravel::data::seals::{AcknowledgeTampering, ResealOptions, ScanOptions};
use sentinel_for_rust_laravel::enums::Algorithm;

#[test]
fn builders_set_every_field() {
    let at: Timestamp = "2026-10-02T18:30:00Z".parse().unwrap();
    let who = ModelRef::new("user", 1_i64);
    let generate = GenerateKey::new("r", Algorithm::Ed25519).activates_at(at);
    assert_eq!(generate.activates_at, Some(at));
    let import = ImportKey::new("r", "k", Algorithm::HmacSha256, "m")
        .activates_at(at)
        .owner(who.clone())
        .actor(who.clone());
    assert_eq!(
        (import.activates_at, import.owner.clone(), import.actor.clone()),
        (Some(at), Some(who.clone()), Some(who.clone()))
    );
    let rotate = RotateKey::new("r").algorithm(Algorithm::HmacSha512).activates_at(at);
    assert_eq!(
        (rotate.algorithm, rotate.activates_at),
        (Some(Algorithm::HmacSha512), Some(at))
    );
    let revoke = RevokeKey::new("r", "k", "why").actor(who.clone());
    assert_eq!(revoke.actor, Some(who.clone()));
    let acknowledge = AcknowledgeTampering::new(who.clone(), "ok").actor(who.clone());
    assert_eq!(acknowledge.actor, Some(who));
    let scan = ScanOptions::new("invoice").seal("financial").limit(5);
    assert_eq!((scan.seal.as_deref(), scan.limit), (Some("financial"), Some(5)));
    let reseal = ResealOptions::new("invoice").from_key_id("k1").only_outdated();
    assert_eq!(
        (reseal.from_key_id.as_deref(), reseal.only_outdated),
        (Some("k1"), true)
    );
}
