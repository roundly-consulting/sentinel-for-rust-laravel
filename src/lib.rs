//! Sentinel for Laravel Rust.

pub mod canonical;
mod config;
pub mod enums;
mod error;
pub mod events;
pub mod http;
pub mod idempotency;
pub mod keys;
mod lang;
pub mod macs;
mod manager;
pub mod models;
pub mod nonces;
mod provider;
mod schedule;
pub mod stores;
pub mod support;

pub use config::{Flag, IdempotencyConfig, Outbound, Profiles, RingConfig, Rings, SentinelConfig, SignatureProfile};
pub use error::{CanonicalError, SentinelError};
pub use provider::SentinelServiceProvider;

/// The translation namespace: `sentinel::messages.tampered`.
pub const NAMESPACE: &str = "sentinel";
