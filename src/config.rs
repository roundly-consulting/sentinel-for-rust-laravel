use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::Ranged;

/// The package's settings, read from the environment.
#[derive(Clone, Debug, Section)]
pub struct SentinelConfig {
    /// How many times a greeting may repeat the name (`SENTINEL_REPEAT`, 1–5).
    #[env("SENTINEL_REPEAT", default = "1")]
    pub repeat: Ranged<1, 5>,
}
