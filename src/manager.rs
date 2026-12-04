use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::Greet;
use crate::{PackageTemplateApi, PackageTemplateConfig};

/// The package's API: thin methods that run an action each.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackageTemplateManager;

#[async_trait]
impl PackageTemplateApi for PackageTemplateManager {
    async fn greet(&self, name: &str) -> laravel::Result<String> {
        let config = laravel::config().section::<PackageTemplateConfig>().clone();
        Ok(Greet::new(config).execute(name))
    }
}
