//! The crate follows the package rules.

mod common;

use common::DIR;
#[allow(unused_imports)] // only the integer-key build uses it
use laravel::testing::prelude::*;

#[test]
fn runtime_dependencies_follow_the_policy() {
    testing_for_rust_laravel::deps::assert_runtime_deps_allowed(DIR, &["async-trait", "rsa", "p384", "p521"]);
}

#[test]
fn the_manifest_keeps_the_package_rules() {
    testing_for_rust_laravel::manifest::assert_manifest_conforms(DIR);
}

#[test]
fn every_language_has_the_same_lines() {
    testing_for_rust_laravel::lang::assert_locales_match(DIR, &["en", "sk"]);
}

// The golden is PHP's default (bigint) schema.
#[cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]
#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_twin(_app: Application) -> laravel::Result<()> {
    // The golden is PHP's SQLite schema; the PostgreSQL leg proves the migrations run there.
    if !common::on_sqlite() {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(
        DIR,
        "contract/schema.sqlite.json",
        &[
            "sentinel_keys",
            "sentinel_checkpoints",
            "sentinel_ledger",
            "sentinel_seals",
            "sentinel_idempotency_keys",
            "sentinel_nonces",
        ],
    )
    .await
}
