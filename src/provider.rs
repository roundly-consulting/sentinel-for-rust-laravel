use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;

use crate::{NAMESPACE, PackageTemplateApi, PackageTemplateManager};

static LANG: Embedded = laravel::embed!("resources/lang");

/// Registers the package: its config, translations and API.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackageTemplateServiceProvider;

impl ServiceProvider for PackageTemplateServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        translation::register(NAMESPACE, &LANG);
        app.instance_as(Arc::new(PackageTemplateManager) as Arc<dyn PackageTemplateApi>);
    }
}
