//! The test application.

#![allow(dead_code)]

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sentinel_for_rust_laravel::{SentinelConfig, SentinelServiceProvider};

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// A 32-byte test `APP_KEY` (the PHP contract fixtures' `app_key`).
pub const APP_KEY: &str = "base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

pub fn on_sqlite() -> bool {
    std::env::var("DB_CONNECTION").map_or(true, |connection| connection == "sqlite")
}

pub fn configure() -> ApplicationBuilder {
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
        ])
        .refresh_database()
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
