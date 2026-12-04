use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::Ranged;

/// The package's settings, read from the environment.
#[derive(Clone, Debug, Section)]
pub struct PackageTemplateConfig {
    /// How many times a greeting may repeat the name (`PACKAGE_TEMPLATE_REPEAT`, 1–5).
    #[env("PACKAGE_TEMPLATE_REPEAT", default = "1")]
    pub repeat: Ranged<1, 5>,
}
