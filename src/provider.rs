//! The service provider: config, translations, the API, migrations, commands, middleware and the
//! upkeep schedule.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::{reference, translation};

use crate::NAMESPACE;
use crate::config::SentinelConfig;

static LANG: Embedded = laravel::embed!("resources/lang");

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package.
///
/// ```ignore
/// providers.add(SentinelServiceProvider);
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelServiceProvider;

impl ServiceProvider for SentinelServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        translation::register(NAMESPACE, &LANG);
        reference::register_default(app);
        crate::manager::register(app);
        crate::schedule::register(app);
        if app.config().section::<SentinelConfig>().run_migrations {
            app.migrations().add(migrations());
        }
    }

    #[allow(unknown_lints, clippy::unused_async_trait_impl)] // the trait's signature (a newer clippy lint)
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<SentinelConfig>();
        config.validate()?;
        // A cache store without atomic locks would break the guarantees: refuse it up front.
        if config.idempotency_store.trim() == "cache" {
            crate::idempotency::CacheIdempotencyStore::new(config)?;
        }
        if config.nonce_store.trim() == "cache" {
            crate::nonces::CacheNonceStore::new(config)?;
        }
        Ok(())
    }
}
