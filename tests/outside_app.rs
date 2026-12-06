//! Outside a running application the helper returns an error instead of panicking, the settings
//! read are the defaults, and every key parsed from text must be canonical.

use package_toolkit_for_rust_laravel::app::NoApplication;
use sentinel_for_rust_laravel::{SentinelConfig, sentinel};

#[tokio::test]
async fn the_helper_errors_outside_an_application() {
    let Err(error) = sentinel().await else {
        panic!("sentinel() outside an application must fail");
    };
    assert!(error.downcast_ref::<NoApplication>().is_some());
    assert_eq!(SentinelConfig::current().ledger_batch_size, 1000);
}

#[cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]
#[test]
fn only_canonical_integer_keys_are_accepted() {
    use sentinel_for_rust_laravel::support::{actor_key, host_key};
    use sentinel_for_rust_laravel::{ModelRef, SentinelError};

    for read in [host_key, actor_key] {
        assert_eq!(read(&ModelRef::new("post", "5")).ok(), Some(5));
        assert_eq!(read(&ModelRef::new("post", 7)).ok(), Some(7));
        for spelling in ["05", "+5", " 5", "5 ", ""] {
            let error = read(&ModelRef::new("post", spelling)).unwrap_err();
            assert!(matches!(error, SentinelError::UnsupportedKey { .. }), "{spelling:?}");
            assert!(
                error.to_string().starts_with("Only integer keys are supported for "),
                "{error}"
            );
        }
    }
}
