use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::Greet;
use crate::{SentinelApi, SentinelConfig};

/// The package's API: thin methods that run an action each.
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelManager;

#[async_trait]
impl SentinelApi for SentinelManager {
    async fn greet(&self, name: &str) -> laravel::Result<String> {
        let config = laravel::config().section::<SentinelConfig>().clone();
        Ok(Greet::new(config).execute(name))
    }
}
