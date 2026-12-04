use package_toolkit_for_rust_laravel::translation;

use crate::PackageTemplateConfig;

/// Greets someone in the current locale.
#[derive(Debug, Clone)]
pub struct Greet {
    config: PackageTemplateConfig,
}

impl Greet {
    /// The action, with the package's settings.
    pub fn new(config: PackageTemplateConfig) -> Self {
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
