//! Sentinel for Laravel Rust.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`sentinel()`]: the facade stand-in, resolving the [`SentinelApi`] contract
//!   from the container (a test can swap in [`SentinelFake`]);
//! - [`SentinelManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Register [`SentinelServiceProvider`] in your application:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(sentinel_for_rust_laravel::SentinelServiceProvider);
//! });
//! ```

use laravel::container::Inject;

pub mod actions;
mod config;
mod contract;
mod fake;
mod manager;
mod provider;

pub use config::SentinelConfig;
pub use contract::SentinelApi;
pub use fake::SentinelFake;
pub use manager::SentinelManager;
pub use provider::SentinelServiceProvider;

/// The translation namespace: `sentinel::messages.greeting`.
pub const NAMESPACE: &str = "sentinel";

/// The package's API, as registered in the container: the manager, or a fake in tests.
pub async fn sentinel() -> laravel::Result<Inject<dyn SentinelApi>> {
    laravel::resolve::<dyn SentinelApi>().await
}
