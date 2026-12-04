use std::sync::Mutex;

use package_toolkit_for_rust_laravel::async_trait;

use crate::PackageTemplateApi;

/// A test double for the package's API: records every call, answers without side effects.
///
/// ```ignore
/// let fake = Arc::new(PackageTemplateFake::default());
/// app.swap_as(fake.clone() as Arc<dyn PackageTemplateApi>);
/// // … run the code under test …
/// fake.assert_greeted("Ada");
/// ```
#[derive(Debug, Default)]
pub struct PackageTemplateFake {
    greeted: Mutex<Vec<String>>,
}

impl PackageTemplateFake {
    /// The names greeted so far.
    pub fn greeted(&self) -> Vec<String> {
        self.greeted.lock().map_or_else(|_| Vec::new(), |names| names.clone())
    }

    /// Asserts that `name` was greeted.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[track_caller]
    pub fn assert_greeted(&self, name: &str) {
        let greeted = self.greeted();
        assert!(
            greeted.iter().any(|greeted| greeted == name),
            "`{name}` wasn't greeted; greeted: {greeted:?}"
        );
    }

    /// Asserts that nobody was greeted.
    ///
    /// # Panics
    ///
    /// When somebody was.
    #[track_caller]
    pub fn assert_nothing_greeted(&self) {
        let greeted = self.greeted();
        assert!(greeted.is_empty(), "expected no greetings; greeted: {greeted:?}");
    }
}

#[async_trait]
impl PackageTemplateApi for PackageTemplateFake {
    async fn greet(&self, name: &str) -> laravel::Result<String> {
        if let Ok(mut greeted) = self.greeted.lock() {
            greeted.push(name.to_owned());
        }
        Ok(format!("greeted {name}"))
    }
}
