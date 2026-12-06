//! Sentinel's key table stays on its own connection (`SENTINEL_DB_CONNECTION`, or the
//! application's default), whatever connection the sealed model or the caller runs on.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::config::database::ConnectionConfig;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use sentinel_for_rust_laravel::data::keys::GenerateKey;
use sentinel_for_rust_laravel::enums::{Algorithm, VerificationStatus};
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals, sentinel};

/// An invoice stored on a second connection.
#[model(table = "invoices", morph = "secondary_invoice", connection = "secondary")]
pub struct SecondaryInvoice {
    /// The key.
    pub id: i64,
    /// The number.
    pub number: String,
    /// The amount.
    pub amount: i64,
    /// Whether it is paid.
    #[default]
    pub paid: bool,
    /// A note.
    pub note: Option<String>,
    /// Created.
    pub created_at: Option<Timestamp>,
    /// Updated.
    pub updated_at: Option<Timestamp>,
}

impl Sealable for SecondaryInvoice {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("financial").string(&["number"]).integer(&["amount"]);
    }
}

impl HasSeals for SecondaryInvoice {}

fn database_ring() -> Application {
    common::create_with(|config| config.rings.0.get_mut("default").unwrap().driver = "database".to_owned())
}

/// A second, empty database with every table, so a key lookup that strays onto it finds no key
/// instead of failing on a missing table: in memory on SQLite, a database of its own (`name`) on
/// PostgreSQL.
async fn secondary(app: &Application, name: &str) -> laravel::Result<()> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(base) if !common::on_sqlite() => {
            // Outside the test's transaction: CREATE DATABASE can't run inside one.
            let admin = laravel::db::manager().connect(ConnectionConfig::new(base.clone()))?;
            // Static SQL only (the query API takes no runtime strings): one pair per test.
            let (drop, create) = match name {
                "sentinel_secondary_seal" => (
                    "drop database if exists sentinel_secondary_seal with (force)",
                    "create database sentinel_secondary_seal",
                ),
                _ => (
                    "drop database if exists sentinel_secondary_keys with (force)",
                    "create database sentinel_secondary_keys",
                ),
            };
            admin.query(drop).statement().await?;
            admin.query(create).statement().await?;
            let (server, _) = base.rsplit_once('/').expect("a database URL");
            format!("{server}/{name}")
        }
        _ => "sqlite::memory:".to_owned(),
    };
    laravel::db::manager().add_connection("secondary", ConnectionConfig::new(url));
    app.command("migrate --database=secondary --force")
        .await
        .assert_successful();
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn a_model_on_another_connection_seals_with_the_default_connections_keys(
    app: Application,
) -> laravel::Result<()> {
    secondary(&app, "sentinel_secondary_seal").await?;
    sentinel()
        .await?
        .generate_key(GenerateKey::new("default", Algorithm::HmacSha256).key_id("db-1"))
        .await?;
    let invoice = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(SecondaryInvoice {
            number: "INV-2",
            amount: 10,
        })
        .await?)
    })
    .await?;
    let result = invoice.verify_seal().await?;
    assert_eq!(result.status, VerificationStatus::Intact);
    assert_eq!(result.key_id.as_deref(), Some("db-1"));
    Ok(())
}

#[laravel::test(app = database_ring)]
async fn key_lookups_ignore_the_callers_connection(app: Application) -> laravel::Result<()> {
    secondary(&app, "sentinel_secondary_keys").await?;
    let api = sentinel().await?;
    api.generate_key(GenerateKey::new("default", Algorithm::HmacSha256).key_id("db-1"))
        .await?;
    let keys = laravel::db::using_connection("secondary", api.list_keys(Some("default"))).await?;
    assert_eq!(keys.len(), 1);
    Ok(())
}
