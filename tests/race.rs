//! Single-use nonces under real concurrency: of racing consumers on separate pool connections,
//! exactly one wins. Runs on PostgreSQL (`DB_CONNECTION=pgsql`) without the test transaction,
//! which would put every query on one connection; SQLite's in-memory database is per connection,
//! so the race only means something on a server.

mod common;

use laravel::testing::prelude::*;
use sentinel_for_rust_laravel::http::verified::{consume_single_use_url, single_use_url};
use sentinel_for_rust_laravel::sentinel;

async fn download() -> &'static str {
    "downloaded"
}

fn pooled() -> Application {
    testing_for_rust_laravel::app::configure(common::DIR, sentinel_for_rust_laravel::SentinelServiceProvider)
        .with_envs([
            (
                "DB_CONNECTION",
                std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
            ),
            (
                "DATABASE_URL",
                std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
            ),
            ("APP_KEY", common::APP_KEY.to_owned()),
        ])
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/race/{file}", download).middleware(consume_single_use_url);
            });
        })
        .create()
}

const RACERS: usize = 16;

#[laravel::test(app = pooled)]
async fn racing_consumers_win_exactly_once(app: Application) -> laravel::Result<()> {
    if common::on_sqlite() {
        return Ok(());
    }
    app.command("migrate --force").await.assert_successful();
    let api = sentinel().await?;
    for round in 0..5 {
        let nonce = api.issue_nonce("race", Some(60), None).await?;
        let mut racers = Vec::new();
        for _ in 0..RACERS {
            let value = nonce.value.clone();
            racers.push(laravel::task::spawn(async move {
                sentinel()
                    .await?
                    .consume_nonce("race", &value, None)
                    .await
                    .map_err(laravel::Error::from)
            }));
        }
        let mut won = 0;
        for racer in racers {
            if racer.await.map_err(|error| laravel::Error::msg(error.to_string()))?? {
                won += 1;
            }
        }
        assert_eq!(won, 1, "round {round}");
    }
    // The same through the URL: one 200, every other request a 403.
    let url = single_use_url(download, vec![("file".to_owned(), "report".to_owned())], Some(60)).await?;
    let path = url[url.find("/race/").unwrap()..].to_owned();
    let mut requests = Vec::new();
    for _ in 0..RACERS {
        let request = app.get(&path);
        requests.push(laravel::task::spawn(async move { request.await.status().as_u16() }));
    }
    let mut statuses = Vec::new();
    for request in requests {
        statuses.push(request.await.map_err(|error| laravel::Error::msg(error.to_string()))?);
    }
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|status| **status == 403).count(), RACERS - 1);
    Ok(())
}
