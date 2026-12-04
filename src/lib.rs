//! Package Template for Laravel Rust.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`package_template()`]: the facade stand-in, resolving the [`PackageTemplateApi`] contract
//!   from the container (a test can swap in [`PackageTemplateFake`]);
//! - [`PackageTemplateManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Register [`PackageTemplateServiceProvider`] in your application:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(package_template_for_rust_laravel::PackageTemplateServiceProvider);
//! });
//! ```

use laravel::container::Inject;

pub mod actions;
mod config;
mod contract;
mod fake;
mod manager;
mod provider;

pub use config::PackageTemplateConfig;
pub use contract::PackageTemplateApi;
pub use fake::PackageTemplateFake;
pub use manager::PackageTemplateManager;
pub use provider::PackageTemplateServiceProvider;

/// The translation namespace: `package-template::messages.greeting`.
pub const NAMESPACE: &str = "package-template";

/// The package's API, as registered in the container: the manager, or a fake in tests.
pub async fn package_template() -> laravel::Result<Inject<dyn PackageTemplateApi>> {
    laravel::resolve::<dyn PackageTemplateApi>().await
}
