//! The README's usage example, run as written.

use std::sync::Arc;

use laravel::testing::prelude::*;
use package_template_for_rust_laravel::{
    PackageTemplateApi, PackageTemplateFake, PackageTemplateServiceProvider, package_template,
};
use package_toolkit_for_rust_laravel::locale;

fn create() -> Application {
    testing_for_rust_laravel::app::configure(env!("CARGO_MANIFEST_DIR"), PackageTemplateServiceProvider).create()
}

fn create_repeating() -> Application {
    testing_for_rust_laravel::app::configure(env!("CARGO_MANIFEST_DIR"), PackageTemplateServiceProvider)
        .with_envs([("PACKAGE_TEMPLATE_REPEAT", "2")])
        .create()
}

#[laravel::test(app = create)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert_eq!(package_template().await?.greet("Ada").await?, "Hello, Ada!");

    locale::set("sk");
    assert_eq!(package_template().await?.greet("Ada").await?, "Ahoj, Ada!");
    Ok(())
}

#[laravel::test(app = create_repeating)]
async fn the_greeting_repeats_as_configured(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert_eq!(package_template().await?.greet("Ada").await?, "Hello, Ada! Hello, Ada!");
    Ok(())
}

#[laravel::test(app = create)]
async fn the_fake_records_calls(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(PackageTemplateFake::default());
    app.swap_as(fake.clone() as Arc<dyn PackageTemplateApi>);
    fake.assert_nothing_greeted();

    assert_eq!(package_template().await?.greet("Ada").await?, "greeted Ada");
    fake.assert_greeted("Ada");
    assert_eq!(fake.greeted(), vec!["Ada".to_owned()]);
    Ok(())
}

#[test]
#[should_panic(expected = "wasn't greeted")]
fn the_fake_fails_on_a_missing_call() {
    PackageTemplateFake::default().assert_greeted("Ada");
}

#[test]
#[should_panic(expected = "PACKAGE_TEMPLATE_REPEAT")]
fn an_out_of_range_setting_stops_the_app() {
    let _ = testing_for_rust_laravel::app::configure(env!("CARGO_MANIFEST_DIR"), PackageTemplateServiceProvider)
        .with_envs([("PACKAGE_TEMPLATE_REPEAT", "9")])
        .create();
}
