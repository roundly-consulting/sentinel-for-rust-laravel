//! Sentinel for Laravel Rust: tamper-evident models, an append-only ledger with checkpoints and
//! anchors, idempotency keys, single-use nonces and RFC 9421 HTTP message signatures. The Rust
//! twin of `sentinel-for-laravel`: same tables, the same canonical format and wire formats.
//!
//! Register [`SentinelServiceProvider`], declare seals with [`Sealable`], and write sealed models
//! through [`create`], [`save`] and [`delete`] so each seal follows its row:
//!
//! ```ignore
//! impl Sealable for Invoice {
//!     fn seals(seals: &mut Seals<Self>) {
//!         seals.seal("financial").string(&["number"]).integer(&["amount"]);
//!     }
//! }
//!
//! impl HasSeals for Invoice {}
//!
//! let invoice = sentinel_for_rust_laravel::create(|| async { Ok(create!(Invoice { number: "A-1", amount: 5 }).await?) }).await?;
//! assert!(invoice.is_intact().await?);
//! ```
//!
//! Everything else goes through [`sentinel()`] (the [`SentinelApi`] contract), which a test
//! swaps for [`SentinelFake`]. The middleware live in [`http::middleware`].

pub mod actions;
pub mod canonical;
mod commands;
mod config;
mod contract;
pub mod data;
pub mod drivers;
pub mod enums;
mod error;
pub mod events;
mod fake;
pub mod http;
pub mod idempotency;
mod key_types;
pub mod keys;
mod lang;
pub mod macs;
mod manager;
pub mod models;
pub mod nonces;
mod provider;
mod schedule;
pub mod seals;
pub mod stores;
pub mod support;
mod traits;

pub use config::{Flag, IdempotencyConfig, Outbound, Profiles, RingConfig, Rings, SentinelConfig, SignatureProfile};
pub use contract::SentinelApi;
pub use drivers::Drivers;
pub use error::{CanonicalError, SentinelError};
pub use fake::{Call, SentinelFake};
pub use key_types::{ActorKey, HostKey, actor_key_type, host_key_type};
pub use manager::SentinelManager;
pub use manager::sealables::register;
/// For a host's own anchor, driver or store implementations.
pub use package_toolkit_for_rust_laravel::async_trait;
/// The redacting string type of [`RingConfig::key`] and `previous`.
pub use package_toolkit_for_rust_laravel::config::Secret;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
pub use provider::SentinelServiceProvider;
pub use seals::{SealDefinition, Sealable, Seals};
pub use traits::{HasSeals, create, delete, reference, retrieve, save, sentinel, trash};

/// The translation namespace: `sentinel::messages.tampered`.
pub const NAMESPACE: &str = "sentinel";
