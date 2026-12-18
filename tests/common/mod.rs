//! The test application.

#![allow(dead_code)]

use laravel::foundation::ApplicationBuilder;
use laravel::model::model;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::canonical::{Raw, SealType};
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals, SentinelConfig, SentinelServiceProvider};

laravel::db::migrations!(fn fixture_migrations = "tests/migrations");

/// A sealed host model: typed fields, a computed total and the default (strict, auto) policy.
#[model(table = "invoices", morph = "invoice")]
pub struct Invoice {
    pub id: i64,
    pub number: String,
    pub amount: i64,
    #[default]
    pub paid: bool,
    pub note: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

fn doubled(invoice: &Invoice) -> Raw {
    Raw::Int(invoice.amount * 2)
}

impl Sealable for Invoice {
    fn seals(seals: &mut Seals<Self>) {
        seals
            .seal("financial")
            .string(&["number"])
            .integer(&["amount"])
            .boolean(&["paid"])
            .computed("doubled", doubled, Some(SealType::Integer));
        seals.seal("notes").attributes(&["note"]).lenient().manual();
    }
}

impl HasSeals for Invoice {}

/// A second sealed model with a single lenient seal.
#[model(table = "notes", morph = "note")]
pub struct Note {
    pub id: i64,
    pub body: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Sealable for Note {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("default").string(&["body"]).lenient();
    }
}

impl HasSeals for Note {}

/// Every declared type, per-field tags, a tenant scope and the reseal policy.
#[model(table = "documents", morph = "document")]
pub struct Document {
    pub id: i64,
    pub tenant_id: i64,
    pub title: String,
    pub price: String,
    pub ratio: f64,
    pub issued_at: Option<Timestamp>,
    pub due_on: Option<String>,
    pub meta: Option<serde_json::Value>,
    pub blob: Option<Vec<u8>>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[allow(clippy::unnecessary_wraps)] // the `scope` hook's signature
fn tenant(document: &Document) -> Option<String> {
    Some(format!("tenant:{}", document.tenant_id))
}

impl Sealable for Document {
    fn seals(seals: &mut Seals<Self>) {
        seals
            .seal("content")
            .string(&["title"])
            .decimal("price", 2)
            .float("ratio", 3)
            .datetime(&["issued_at"])
            .date(&["due_on"])
            .json(&["meta"])
            .binary(&["blob"])
            .field_tags(true)
            .scope(tenant)
            .strict()
            .auto()
            .on_tampered_write(sentinel_for_rust_laravel::enums::TamperedWritePolicy::Reseal);
    }
}

impl HasSeals for Document {}

/// The default ring's config key (32 bytes, `base64:`).
pub const SEAL_KEY: &str = "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// A 32-byte test `APP_KEY` (the PHP contract fixtures' `app_key`).
pub const APP_KEY: &str = "base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

pub fn on_sqlite() -> bool {
    std::env::var("DB_CONNECTION").map_or(true, |connection| connection == "sqlite")
}

pub fn configure() -> ApplicationBuilder {
    configure_without_refresh().refresh_database()
}

/// [`configure`] without the test transaction: for MySQL tests that run DDL, which commits it.
pub fn configure_without_refresh() -> ApplicationBuilder {
    testing_for_rust_laravel::app::configure(DIR, SentinelServiceProvider)
        .with_envs([
            (
                "DB_CONNECTION",
                std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
            ),
            (
                "DATABASE_URL",
                std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
            ),
            ("APP_KEY", APP_KEY.to_owned()),
            // The key types this build stores (the `uuid-*` / `ulid-*` features).
            (
                "SENTINEL_KEY_TYPE",
                sentinel_for_rust_laravel::host_key_type().to_owned(),
            ),
            (
                "SENTINEL_ACTOR_KEY_TYPE",
                sentinel_for_rust_laravel::actor_key_type().to_owned(),
            ),
        ])
        .with_migrations(fixture_migrations())
}

pub fn create() -> Application {
    configure().create()
}

/// An app whose settings `change` adjusts.
pub fn create_with(change: impl FnOnce(&mut SentinelConfig) + 'static) -> Application {
    configure()
        .with_config(move |config, _| change(config.section_mut::<SentinelConfig>()))
        .create()
}

pub fn golden(name: &str) -> serde_json::Value {
    let path = format!("{DIR}/tests/goldens/contract/{name}");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// An app whose default ring signs with the config key `k1`.
pub fn sealing() -> Application {
    sealing_with(|_| {})
}

/// [`sealing`] with more settings.
pub fn sealing_with(change: impl FnOnce(&mut SentinelConfig) + 'static) -> Application {
    create_with(move |config| {
        let ring = config.rings.0.get_mut("default").unwrap();
        ring.key_id = Some("k1".to_owned());
        ring.key = Some(Secret::new(SEAL_KEY));
        change(config);
    })
}
