use package_toolkit_for_rust_laravel::translation;

use crate::SentinelConfig;

/// Greets someone in the current locale.
#[derive(Debug, Clone)]
pub struct Greet {
    config: SentinelConfig,
}

impl Greet {
    /// The action, with the package's settings.
    pub fn new(config: SentinelConfig) -> Self {
        Self { config }
    }

    /// The greeting for `name`, repeated as configured.
    pub fn execute(&self, name: &str) -> String {
        let key = format!("{}::messages.greeting", crate::NAMESPACE);
        let line = translation::trans_with(&key, &[("name", name)]);
        let times = usize::try_from(self.config.repeat.get()).unwrap_or(1);
        vec![line; times].join(" ")
    }
}
