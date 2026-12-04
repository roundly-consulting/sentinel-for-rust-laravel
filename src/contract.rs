use package_toolkit_for_rust_laravel::async_trait;

/// Everything the package offers an application.
#[async_trait]
pub trait SentinelApi: Send + Sync {
    /// Greets `name` in the current locale.
    async fn greet(&self, name: &str) -> laravel::Result<String>;
}
