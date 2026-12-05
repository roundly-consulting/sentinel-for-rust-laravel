//! The middleware over real routes: `verify_signature` and `ensure_idempotency`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use laravel::event;
use laravel::http::Request;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::enums::{Algorithm, SignatureRejection};
use sentinel_for_rust_laravel::events::{HttpSignatureRejected, IdempotencyRejected, IdempotentRequestReplayed};
use sentinel_for_rust_laravel::http::middleware::{
    Idempotency, IdempotencyScope, Profile, ensure_idempotency, verified_signature, verify_signature,
};
use sentinel_for_rust_laravel::http::signatures::SigningOptions;
use sentinel_for_rust_laravel::{RingConfig, sentinel};

const SECRET: &str = "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

static RUNS: AtomicUsize = AtomicUsize::new(0);

async fn signed_by(request: Request) -> String {
    verified_signature(&request).map_or_else(|| "none".to_owned(), |signature| signature.key_id.clone())
}

async fn order() -> String {
    format!("order {}", RUNS.fetch_add(1, Ordering::SeqCst))
}

#[laravel::http::middleware]
async fn scoped(request: Request, next: laravel::http::Next) -> laravel::http::Response {
    let (mut parts, body) = request.into_http().into_parts();
    parts.extensions.insert(IdempotencyScope::user("web", 7));
    next.run(Request::from_http(http::Request::from_parts(parts, body)))
        .await
}

fn app() -> Application {
    common::configure()
        .with_config(|config, _| {
            let config = config.section_mut::<sentinel_for_rust_laravel::SentinelConfig>();
            let http = config.rings.0.get_mut("http").unwrap();
            http.driver = "config".to_owned();
            http.previous = Secret::new(format!("partner|{}|{SECRET}", Algorithm::HmacSha256));
            let mut partner = RingConfig::new("config");
            partner.key_id = Some("partner".to_owned());
            partner.key = Some(Secret::new(SECRET));
            config.rings.0.insert("partner".to_owned(), partner);
            config.outbound.ring = "partner".to_owned();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/events", signed_by)
                    .middleware(verify_signature(Profile::default()));
                route
                    .post("/orders", order)
                    .middleware(ensure_idempotency(Idempotency::optional()));
                route
                    .post("/strict", order)
                    .middleware(ensure_idempotency(Idempotency::required().ttl(120)));
                route
                    .get("/orders", order)
                    .middleware(ensure_idempotency(Idempotency::required()));
            });
        })
        .create()
}

async fn sign(body: &'static str) -> laravel::Result<http::Request<Bytes>> {
    let request = http::Request::post("http://localhost/events")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Bytes::from_static(body.as_bytes()))?;
    Ok(sentinel()
        .await?
        .sign_request(request, "partner", &SigningOptions::new())
        .await?)
}

#[laravel::test(app = app)]
async fn a_signed_request_passes_once_and_a_replay_is_refused(app: Application) -> laravel::Result<()> {
    let signed = sign("{\"paid\":true}").await?;
    let send = || {
        let mut call = app.post("/events");
        for (name, value) in signed.headers() {
            call = call.header(name.as_str(), value.to_str().unwrap());
        }
        call.body("{\"paid\":true}")
    };
    send().await.assert_ok().assert_see("partner");
    let events = event::fake();
    let replay = send().await;
    replay.assert_status(401).assert_header_present("accept-signature");
    assert_eq!(replay.json()["code"], "replayed"); // APP_DEBUG names the reason
    events.assert_dispatched_where::<HttpSignatureRejected>(|event| event.reason == SignatureRejection::Replayed);
    Ok(())
}

#[laravel::test(app = app)]
async fn an_unsigned_or_altered_request_is_refused(app: Application) -> laravel::Result<()> {
    let response = app.post("/events").body("{}").await;
    response.assert_status(401);
    assert_eq!(response.header("content-type"), Some("application/problem+json"));
    let signed = sign("{\"paid\":true}").await?;
    let mut call = app.post("/events");
    for (name, value) in signed.headers() {
        call = call.header(name.as_str(), value.to_str().unwrap());
    }
    let altered = call.body("{\"paid\":false}").await;
    altered.assert_status(401);
    Ok(())
}

#[laravel::test(app = app)]
async fn an_idempotent_request_runs_once_and_replays(app: Application) -> laravel::Result<()> {
    let first = app
        .post("/orders")
        .header("idempotency-key", "\"order-0000000001\"")
        .json(serde_json::json!({"a": 1}))
        .await;
    first.assert_ok();
    let events = event::fake();
    let again = app
        .post("/orders")
        .header("idempotency-key", "\"order-0000000001\"")
        .json(serde_json::json!({"a": 1}))
        .await;
    again.assert_ok().assert_header("idempotent-replayed", "true");
    assert_eq!(again.text(), first.text());
    events.assert_dispatched::<IdempotentRequestReplayed>();
    let reused = app
        .post("/orders")
        .header("idempotency-key", "\"order-0000000001\"")
        .json(serde_json::json!({"a": 2}))
        .await;
    reused.assert_status(422);
    events.assert_dispatched::<IdempotencyRejected>();
    // Without a key an optional route just runs.
    let plain = app.post("/orders").json(serde_json::json!({"a": 1})).await;
    plain.assert_ok();
    assert_ne!(plain.text(), first.text());
    Ok(())
}

#[laravel::test(app = app)]
async fn a_required_key_must_be_present_and_well_formed(app: Application) -> laravel::Result<()> {
    app.post("/strict").json(serde_json::json!({})).await.assert_status(400);
    app.post("/strict")
        .header("idempotency-key", "\"\"")
        .json(serde_json::json!({}))
        .await
        .assert_status(400);
    app.post("/strict")
        .header("idempotency-key", "\"a\"")
        .header("idempotency-key", "\"b\"")
        .json(serde_json::json!({}))
        .await
        .assert_status(400);
    app.post("/strict")
        .header("idempotency-key", "\"strict-000000001\"")
        .json(serde_json::json!({}))
        .await
        .assert_ok();
    // GET is not guarded.
    app.get("/orders").await.assert_ok();
    Ok(())
}

fn scoped_app() -> Application {
    common::configure()
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/mine", order)
                    .middleware((scoped, ensure_idempotency(Idempotency::optional())));
            });
        })
        .create()
}

#[laravel::test(app = scoped_app)]
async fn a_host_scope_keys_the_request(app: Application) -> laravel::Result<()> {
    let first = app
        .post("/mine")
        .header("idempotency-key", "\"mine-00000000001\"")
        .json(serde_json::json!({}))
        .await;
    let again = app
        .post("/mine")
        .header("idempotency-key", "\"mine-00000000001\"")
        .json(serde_json::json!({}))
        .await;
    first.assert_ok();
    assert_eq!(first.text(), again.text());
    assert_eq!(
        sentinel()
            .await?
            .forget_idempotency_key("mine-00000000001", "user:web:7")
            .await
            .ok(),
        Some(false)
    );
    Ok(())
}

async fn broken() -> laravel::Result<String> {
    laravel::abort!(500);
}

fn transactional_app() -> Application {
    common::configure()
        .with_config(|config, _| {
            config
                .section_mut::<sentinel_for_rust_laravel::SentinelConfig>()
                .idempotency
                .transactional = true;
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/orders", order)
                    .middleware(ensure_idempotency(Idempotency::optional()));
                route
                    .post("/broken", broken)
                    .middleware(ensure_idempotency(Idempotency::optional()));
            });
        })
        .create()
}

#[laravel::test(app = transactional_app)]
async fn a_transactional_route_stores_or_releases_with_the_handler(app: Application) -> laravel::Result<()> {
    let key = "\"txn-000000000001\"";
    let first = app
        .post("/orders")
        .header("idempotency-key", key)
        .json(serde_json::json!({}))
        .await;
    first.assert_ok();
    let again = app
        .post("/orders")
        .header("idempotency-key", key)
        .json(serde_json::json!({}))
        .await;
    assert_eq!(again.text(), first.text());
    // A server error is not stored: the key is released and the next request runs again.
    let broken = "\"txn-000000000002\"";
    app.post("/broken")
        .header("idempotency-key", broken)
        .json(serde_json::json!({}))
        .await
        .assert_status(500);
    app.post("/broken")
        .header("idempotency-key", broken)
        .json(serde_json::json!({}))
        .await
        .assert_status(500);
    Ok(())
}

fn plain_app() -> Application {
    common::configure()
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/broken", broken)
                    .middleware(ensure_idempotency(Idempotency::optional()));
            });
        })
        .create()
}

#[laravel::test(app = plain_app)]
async fn an_unstored_response_releases_the_key(app: Application) -> laravel::Result<()> {
    let key = "\"plain-0000000001\"";
    app.post("/broken")
        .header("idempotency-key", key)
        .json(serde_json::json!({}))
        .await
        .assert_status(500);
    assert_eq!(laravel::db::table("sentinel_idempotency_keys").count().await?, 0);
    Ok(())
}
