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

fn on_mysql() -> bool {
    std::env::var("DB_CONNECTION").is_ok_and(|connection| connection == "mysql")
}

/// The default ring on the database store. MySQL commits the test's transaction (and drops its
/// savepoints) at the first DDL statement, and migrating the second connection is DDL: there each
/// test runs on a database of its own (`database`), without the test transaction.
fn database_ring_on(database: &str) -> Application {
    let builder = if on_mysql() {
        let url = std::env::var("DATABASE_URL").unwrap_or_default();
        let (base, name) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
        common::configure_without_refresh().with_envs([("DATABASE_URL", format!("{base}/{name}_{database}"))])
    } else {
        common::configure()
    };
    builder
        .with_config(|config, _| {
            config
                .section_mut::<sentinel_for_rust_laravel::SentinelConfig>()
                .rings
                .0
                .get_mut("default")
                .unwrap()
                .driver = "database".to_owned();
        })
        .create()
}

fn database_ring_seal() -> Application {
    database_ring_on("sentinel_seal")
}

fn database_ring_keys() -> Application {
    database_ring_on("sentinel_keys")
}

/// The default database migrated afresh where no test transaction resets it (MySQL).
async fn fresh(app: &Application) {
    if on_mysql() {
        app.command("migrate:fresh --force").await.assert_successful();
    }
}

/// A second, empty database with every table, so a key lookup that strays onto it finds no key
/// instead of failing on a missing table: in memory on SQLite, a database of its own (`name`) on
/// PostgreSQL and MySQL.
async fn secondary(app: &Application, name: &str) -> laravel::Result<()> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(base) if !common::on_sqlite() => {
            // Outside the test's transaction: CREATE DATABASE can't run inside one.
            let admin = laravel::db::manager().connect(ConnectionConfig::new(base.clone()))?;
            // Static SQL only (the query API takes no runtime strings): one pair per test.
            // `with (force)` is PostgreSQL's; MySQL drops a database other sessions still use.
            let mysql = std::env::var("DB_CONNECTION").is_ok_and(|connection| connection == "mysql");
            let (drop, create) = match (name, mysql) {
                ("sentinel_secondary_seal", false) => (
                    "drop database if exists sentinel_secondary_seal with (force)",
                    "create database sentinel_secondary_seal",
                ),
                ("sentinel_secondary_seal", true) => (
                    "drop database if exists sentinel_secondary_seal",
                    "create database sentinel_secondary_seal",
                ),
                (_, false) => (
                    "drop database if exists sentinel_secondary_keys with (force)",
                    "create database sentinel_secondary_keys",
                ),
                (_, true) => (
                    "drop database if exists sentinel_secondary_keys",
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

#[laravel::test(app = database_ring_seal)]
async fn a_model_on_another_connection_seals_with_the_default_connections_keys(
    app: Application,
) -> laravel::Result<()> {
    fresh(&app).await;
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

#[laravel::test(app = database_ring_keys)]
async fn key_lookups_ignore_the_callers_connection(app: Application) -> laravel::Result<()> {
    fresh(&app).await;
    secondary(&app, "sentinel_secondary_keys").await?;
    let api = sentinel().await?;
    api.generate_key(GenerateKey::new("default", Algorithm::HmacSha256).key_id("db-1"))
        .await?;
    let keys = laravel::db::using_connection("secondary", api.list_keys(Some("default"))).await?;
    assert_eq!(keys.len(), 1);
    Ok(())
}

/// `SENTINEL_DB_CONNECTION` names a second connection; the migrations put the key, idempotency
/// and nonce tables there, where the stores read them (PHP's migrations' `getConnection()`).
fn keys_on_their_own_connection() -> Application {
    common::configure()
        .with_config(|config, _| {
            config
                .database
                .connections
                .insert("keys".to_owned(), ConnectionConfig::new("sqlite::memory:"));
            let sentinel = config.section_mut::<sentinel_for_rust_laravel::SentinelConfig>();
            sentinel.connection = Some("keys".to_owned());
            sentinel.rings.0.get_mut("default").unwrap().driver = "database".to_owned();
        })
        .create()
}

#[laravel::test(app = keys_on_their_own_connection)]
async fn the_migrations_create_the_store_tables_on_the_configured_connection() -> laravel::Result<()> {
    if !common::on_sqlite() {
        return Ok(()); // the second connection is an in-memory SQLite database
    }
    let api = sentinel().await?;
    api.generate_key(GenerateKey::new("default", Algorithm::HmacSha256).key_id("db-1"))
        .await?;
    let call = sentinel_for_rust_laravel::idempotency::IdempotentCall::new("charge-1", "billing");
    let run = api
        .run_idempotent(&call, Box::new(|| Box::pin(async { Ok(serde_json::json!(5)) })))
        .await?;
    assert!(!run.replayed);
    let nonce = api.issue_nonce("reset", Some(600), None).await?;
    assert!(api.consume_nonce("reset", &nonce.value, None).await?);
    let keys = laravel::db::connection("keys")?;
    for table in ["sentinel_keys", "sentinel_idempotency_keys", "sentinel_nonces"] {
        assert!(keys.schema().has_table(table).await?, "{table} on [keys]");
    }
    Ok(())
}
