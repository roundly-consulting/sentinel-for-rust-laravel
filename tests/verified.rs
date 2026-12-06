//! Request-time integrity: `verify_seals` (PHP's `sentinel.verified`), the `Intact` rule (PHP's
//! `IntactSeal`) and single-use signed URLs. Pinned by the PHP `verified.json` golden.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use common::Invoice;
use laravel::db::{self, values};
use laravel::event;
use laravel::http::{Next, Request, Response, middleware};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::validation::Valid;
use package_toolkit_for_rust_laravel::locale;
use sentinel_for_rust_laravel::events::TamperDetected;
use sentinel_for_rust_laravel::http::verified::{
    Intact, VerifySeals, consume_single_use_url, single_use_url, verify_seals,
};
use sentinel_for_rust_laravel::{SentinelError, register};

#[middleware]
async fn localized(request: Request, next: Next) -> Response {
    if let Some(wanted) = request.header("x-locale") {
        locale::set(wanted.to_owned());
    }
    next.run(request).await
}

async fn show() -> &'static str {
    "shown"
}

async fn download() -> &'static str {
    "downloaded"
}

#[allow(missing_docs)] // a test fixture
#[laravel::input]
#[validate(anyone)]
pub struct Pay {
    #[validate(required, Intact::<Invoice>::new())]
    invoice_id: i64,
}

async fn pay(Valid(form): Valid<Pay>) -> String {
    format!("paid {}", form.invoice_id)
}

fn routes(builder: laravel::foundation::ApplicationBuilder) -> Application {
    builder
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/invoices/{invoice}", show)
                    .middleware((localized, verify_seals(VerifySeals::new().model::<Invoice>("invoice"))));
                route
                    .get("/financial/{invoice}", show)
                    .middleware(verify_seals(VerifySeals::new().seal::<Invoice>("invoice", "financial")));
                route
                    .get("/unbound/{invoice}", show)
                    .middleware(verify_seals(VerifySeals::new().model::<Invoice>("other")));
                route.post("/pay", pay).middleware(localized);
                route
                    .get("/downloads/{file}", download)
                    .middleware(consume_single_use_url);
            });
        })
        .create()
}

fn app() -> Application {
    routes(common::configure().with_config(|config, _| {
        let sentinel = config.section_mut::<sentinel_for_rust_laravel::SentinelConfig>();
        let ring = sentinel.rings.0.get_mut("default").unwrap();
        ring.key_id = Some("k1".to_owned());
        ring.key = Some(package_toolkit_for_rust_laravel::config::Secret::new(common::SEAL_KEY));
    }))
}

fn reporting() -> Application {
    routes(common::configure().with_config(|config, _| {
        let sentinel = config.section_mut::<sentinel_for_rust_laravel::SentinelConfig>();
        let ring = sentinel.rings.0.get_mut("default").unwrap();
        ring.key_id = Some("k1".to_owned());
        ring.key = Some(package_toolkit_for_rust_laravel::config::Secret::new(common::SEAL_KEY));
        sentinel.verified_reaction = "report".to_owned();
    }))
}

async fn invoice() -> Result<Invoice, SentinelError> {
    sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice {
            number: "V-1",
            amount: 10_i64
        })
        .await?)
    })
    .await
}

async fn tamper(id: i64) -> laravel::Result<()> {
    db::table("invoices")
        .filter(db::col("id").eq(id))
        .update(values! { amount: 99_i64 })
        .await?;
    Ok(())
}

#[laravel::test(app = app)]
async fn a_tampered_route_model_is_refused_as_php_answers(app: Application) -> laravel::Result<()> {
    register::<Invoice>();
    let golden = common::golden("verified.json");
    let model = invoice().await?;
    app.get(format!("/invoices/{}", model.id)).await.assert_ok();
    app.get(format!("/financial/{}", model.id)).await.assert_ok();
    tamper(model.id).await?;
    for expected in golden["responses"].as_array().unwrap() {
        let response = app
            .get(format!("/invoices/{}", model.id))
            .header("accept", "application/json")
            .header("x-locale", expected["locale"].as_str().unwrap())
            .await;
        response.assert_status(u16::try_from(expected["status"].as_u64().unwrap()).unwrap());
        assert_eq!(response.text(), expected["body"].as_str().unwrap());
        assert_eq!(response.header("content-type"), Some("application/json"));
    }
    let plain = app.get(format!("/financial/{}", model.id)).await;
    plain.assert_status(409);
    assert_eq!(plain.text(), "The requested resource failed an integrity check.");
    // No row is a 404 (PHP's binding); a parameter the route lacks fails closed.
    app.get("/invoices/999999").await.assert_status(404);
    app.get("/invoices/not-a-key").await.assert_status(404);
    app.get(format!("/unbound/{}", model.id)).await.assert_status(500);
    Ok(())
}

#[laravel::test(app = reporting)]
async fn the_report_reaction_lets_the_request_through(app: Application) -> laravel::Result<()> {
    register::<Invoice>();
    let events = event::fake();
    let model = invoice().await?;
    tamper(model.id).await?;
    app.get(format!("/invoices/{}", model.id)).await.assert_ok();
    events.assert_dispatched::<TamperDetected>();
    Ok(())
}

#[laravel::test(app = app)]
async fn the_intact_rule_speaks_phps_messages(app: Application) -> laravel::Result<()> {
    register::<Invoice>();
    let golden = common::golden("verified.json");
    let model = invoice().await?;
    app.post("/pay")
        .json(serde_json::json!({"invoice_id": model.id}))
        .await
        .assert_ok();
    tamper(model.id).await?;
    for rule in golden["rules"].as_array().unwrap() {
        let id = if rule["case"] == "missing" { 999_999 } else { model.id };
        let response = app
            .post("/pay")
            .header("accept", "application/json")
            .header("x-locale", rule["locale"].as_str().unwrap())
            .json(serde_json::json!({"invoice_id": id}))
            .await;
        response.assert_status(422);
        assert_eq!(
            response.json()["errors"]["invoice_id"][0],
            rule["message"],
            "{}",
            response.text()
        );
    }
    Ok(())
}

#[laravel::test(app = app)]
async fn a_single_use_url_opens_once(app: Application) -> laravel::Result<()> {
    let url = single_use_url(download, vec![("file".to_owned(), "report".to_owned())], Some(300)).await?;
    let path = url.find("/downloads/").map(|start| url[start..].to_owned()).unwrap();
    assert!(path.contains("_nonce=") && path.contains("signature="), "{path}");
    let tampered = path.replace("/report", "/other");
    app.get(&tampered).await.assert_status(403);
    let first = app.get(&path).await;
    first.assert_ok();
    assert_eq!(first.text(), "downloaded");
    let again = app.get(&path).await;
    again.assert_status(403);
    assert_eq!(again.header("content-type"), Some("application/problem+json"));
    app.get("/downloads/report").await.assert_status(403);
    Ok(())
}
