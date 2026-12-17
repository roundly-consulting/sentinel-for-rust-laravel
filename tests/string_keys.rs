//! Sealed models keyed by UUID or ULID (`SENTINEL_KEY_TYPE=uuid|ulid`), and actors, key owners
//! and nonce subjects keyed the same way (`SENTINEL_ACTOR_KEY_TYPE`), built with the
//! `uuid-keys,uuid-actor-keys` / `ulid-keys,ulid-actor-keys` features:
//! `cargo test --features sqlite,uuid-keys,uuid-actor-keys --test string_keys`.

#![cfg(all(
    any(feature = "uuid-keys", feature = "ulid-keys"),
    any(feature = "uuid-actor-keys", feature = "ulid-actor-keys")
))]

use laravel::db::{self, values};
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::data::keys::GenerateKey;
use sentinel_for_rust_laravel::data::seals::{AcknowledgeTampering, ScanOptions, SealRequest};
use sentinel_for_rust_laravel::enums::{Algorithm, VerificationStatus};
use sentinel_for_rust_laravel::models::Key;
use sentinel_for_rust_laravel::seals::ledger::LedgerVerifyOptions;
use sentinel_for_rust_laravel::{
    ActorKey, HasSeals, HostKey, ModelRef, RefKey, Sealable, Seals, SentinelConfig, SentinelError,
    SentinelServiceProvider, actor_key_type, host_key_type, register, retrieve, sentinel,
};

laravel::db::migrations!(fn string_migrations = "tests/string_migrations");

const SEAL_KEY: &str = "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const APP_KEY: &str = "base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

/// A sealed model keyed by UUID or ULID.
#[model(table = "articles", morph = "article")]
pub struct Article {
    /// The key.
    pub id: HostKey,
    /// The sealed title.
    pub title: String,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
}

impl Sealable for Article {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("content").string(&["title"]);
    }
}

impl HasSeals for Article {}

fn new_host_key() -> HostKey {
    #[cfg(feature = "uuid-keys")]
    {
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        laravel::str::ulid()
    }
}

fn new_actor_key() -> ActorKey {
    #[cfg(feature = "uuid-actor-keys")]
    {
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-actor-keys")]
    {
        laravel::str::ulid()
    }
}

/// The key in the other letter case: a spelling no row is stored under.
fn other_case(key: &impl ToString) -> String {
    let text = key.to_string();
    if text.chars().any(|c| c.is_ascii_lowercase()) {
        text.to_uppercase()
    } else {
        text.to_lowercase()
    }
}

fn configure(key_type: &str, actor_key_type: &str) -> laravel::foundation::ApplicationBuilder {
    let connection = std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned());
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    testing_for_rust_laravel::app::configure(env!("CARGO_MANIFEST_DIR"), SentinelServiceProvider)
        .with_envs([
            ("DB_CONNECTION".to_owned(), connection),
            ("DATABASE_URL".to_owned(), url),
            ("APP_KEY".to_owned(), APP_KEY.to_owned()),
            ("SENTINEL_KEY_TYPE".to_owned(), key_type.to_owned()),
            ("SENTINEL_ACTOR_KEY_TYPE".to_owned(), actor_key_type.to_owned()),
        ])
        .with_config(|config, _| {
            let config = config.section_mut::<SentinelConfig>();
            let ring = config.rings.0.get_mut("default").unwrap();
            ring.key_id = Some("k1".to_owned());
            ring.key = Some(Secret::new(SEAL_KEY));
            config.rings.0.get_mut("http").unwrap().driver = "database".to_owned();
        })
        .with_migrations(string_migrations())
        .refresh_database()
}

fn keyed() -> Application {
    configure(host_key_type(), actor_key_type()).create()
}

async fn article(title: &str) -> Result<Article, SentinelError> {
    let title = title.to_owned();
    sentinel_for_rust_laravel::create(move || async move {
        Ok(create!(Article {
            id: new_host_key(),
            title: title,
        })
        .await?)
    })
    .await
}

#[laravel::test(app = keyed)]
async fn string_keyed_models_are_sealed_verified_and_acknowledged(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = sentinel().await?;
    let post = article("hello").await?;
    let target = ModelRef::of(&post);
    assert!(matches!(target.id, RefKey::String(_)));
    assert!(post.is_intact().await?);
    assert_eq!(
        retrieve::<Article>(post.id).await?.map(|row| row.title),
        Some("hello".to_owned())
    );

    // The actor of a seal is stored under its own key type.
    let editor = ModelRef::new("member", new_actor_key());
    api.seal(SealRequest::new(target.clone()).reason("audit").actor(editor.clone()))
        .await?;
    let record = api.current_seal(&target, None).await?.unwrap();
    assert_eq!(record.sealed_by_type.as_deref(), Some("member"));
    assert_eq!(
        record.sealed_by_id.map(|id| id.to_string()),
        Some(editor.id.to_string())
    );

    // An out-of-band change is found, acknowledged by an actor, and the ledger records them.
    db::table("articles")
        .filter(db::col("id").eq(post.id))
        .update(values! { title: "changed" })
        .await?;
    assert_eq!(post.verify_seal().await?.status, VerificationStatus::Tampered);
    let acknowledged = api
        .acknowledge(AcknowledgeTampering::new(target.clone(), "fixed by hand").actor(editor.clone()))
        .await?;
    assert!(acknowledged.acknowledged);
    assert!(post.is_intact().await?);
    let history = api.ledger_history(&target, None, 10).await?;
    let actors: Vec<Option<String>> = history
        .iter()
        .map(|entry| entry.actor_id.map(|id| id.to_string()))
        .collect();
    assert!(actors.contains(&Some(editor.id.to_string())), "{actors:?}");

    // Paging over string keys: a scan reads every row once.
    let other = article("second").await?;
    let mut options = ScanOptions::new("article");
    options.chunk = 1;
    let report = api.scan(options).await?;
    assert_eq!(report.scanned, 2);
    assert_eq!(report.count(VerificationStatus::Intact), 2);
    assert!(other.is_intact().await?);

    // The ledger chain verifies with string ids in it.
    api.checkpoint(None).await?;
    assert!(api.verify_ledger(LedgerVerifyOptions::default()).await?.clean());
    Ok(())
}

#[laravel::test(app = keyed)]
async fn keys_this_build_does_not_store_are_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    register::<Article>();
    let api = sentinel().await?;
    let post = article("hello").await?;

    // An integer key, or the other letter case of a stored key, never names a row.
    for subject in [
        ModelRef::new("article", 5_i64),
        ModelRef::new("article", other_case(&post.id)),
    ] {
        let error = api.verify(&subject, None).await.unwrap_err();
        assert!(
            matches!(
                error,
                SentinelError::UnsupportedKey {
                    role: "sealed models",
                    ..
                }
            ),
            "{error:?}"
        );
        let expected = if host_key_type() == "uuid" { "UUID" } else { "ULID" };
        assert!(
            error
                .to_string()
                .starts_with(&format!("Only {expected} keys are supported for sealed models")),
            "{error}"
        );
    }

    // Actors, key owners and nonce subjects take only the actor key type.
    let integer_actor = ModelRef::new("member", 5_i64);
    let refused = api
        .seal(SealRequest::new(ModelRef::of(&post)).actor(integer_actor.clone()))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, SentinelError::UnsupportedKey { role: "actors", .. }),
        "{refused:?}"
    );
    let refused = api
        .issue_nonce("reset", Some(600), Some(&integer_actor))
        .await
        .unwrap_err();
    assert!(matches!(refused, SentinelError::UnsupportedKey { .. }), "{refused:?}");
    let refused = api
        .generate_key(GenerateKey::new("http", Algorithm::Ed25519).owner(integer_actor))
        .await
        .unwrap_err();
    assert!(matches!(refused, SentinelError::UnsupportedKey { .. }), "{refused:?}");
    Ok(())
}

#[laravel::test(app = keyed)]
async fn nonce_subjects_and_key_owners_use_the_actor_key(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = sentinel().await?;
    let member = ModelRef::new("member", new_actor_key());
    let nonce = api.issue_nonce("reset", Some(600), Some(&member)).await?;
    let stranger = ModelRef::new("member", new_actor_key());
    assert!(!api.consume_nonce("reset", &nonce.value, Some(&stranger)).await?);
    assert!(api.consume_nonce("reset", &nonce.value, Some(&member)).await?);

    api.generate_key(
        GenerateKey::new("http", Algorithm::Ed25519)
            .key_id("http-one")
            .owner(member.clone()),
    )
    .await?;
    let stored = Key::query().filter(Key::kid.eq("http-one")).first().await?.unwrap();
    assert_eq!(stored.owner_type.as_deref(), Some("member"));
    assert_eq!(stored.owner_id.map(|id| id.to_string()), Some(member.id.to_string()));
    Ok(())
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    for (key_type, actor_key_type, named) in [
        ("bigint", actor_key_type(), "key_type"),
        (host_key_type(), "bigint", "actor_key_type"),
    ] {
        let error = configure(key_type, actor_key_type)
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string());
        assert!(error.contains(&format!("[sentinel.{named}]")), "{error}");
    }
    // Any letter case and surrounding blanks name the built type, as PHP's `KeyType::fromConfig`.
    let booted = configure(&host_key_type().to_uppercase(), &format!(" {} ", actor_key_type()))
        .create()
        .boot()
        .await;
    assert!(booted.is_ok(), "{:?}", booted.err().map(|error| error.to_string()));
}

// Q28: ULID keys bind lower case, as PHP's `HasUlids` stores them, so a scan pages through the rows
// PHP wrote: the cursor moves past each lower-case key.
#[cfg(feature = "ulid-keys")]
#[laravel::test(app = keyed)]
async fn scanning_lower_case_ulids_walks_every_row(app: Application) -> laravel::Result<()> {
    let _ = &app;
    register::<Article>();
    for title in ["one", "two", "three"] {
        db::table("articles")
            .insert(values! { id: laravel::str::ulid().to_string().to_ascii_lowercase(), title: title })
            .await?;
    }
    let mut options = ScanOptions::new("article");
    options.chunk = 1;
    let api = sentinel().await?;
    let scanned = tokio::time::timeout(std::time::Duration::from_secs(30), api.scan(options)).await;
    let Ok(scanned) = scanned else {
        panic!("it repeated a page forever");
    };
    assert_eq!(scanned?.scanned, 3);
    Ok(())
}

// Q28: a sealed model's ULID and its actor's are stored lower case, as PHP's `HasUlids` writes them.
#[cfg(all(feature = "ulid-keys", feature = "ulid-actor-keys"))]
#[laravel::test(app = keyed)]
async fn ulid_keys_are_stored_lower_case(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let post = article("hello").await?;
    let editor = ModelRef::new("member", new_actor_key());
    sentinel()
        .await?
        .seal(SealRequest::new(ModelRef::of(&post)).actor(editor.clone()))
        .await?;
    let stored = |column: &'static str| async move {
        db::table("sentinel_seals")
            .select([column])
            .pluck::<String>(column)
            .await
    };
    assert_eq!(stored("sealable_id").await?, vec![post.id.to_string().to_lowercase()]);
    assert_eq!(
        stored("sealed_by_id").await?,
        vec![editor.id.to_string().to_lowercase()]
    );
    let ids: Vec<String> = db::table("articles").select(["id"]).pluck("id").await?;
    assert_eq!(ids, vec![post.id.to_string().to_lowercase()]);
    Ok(())
}
