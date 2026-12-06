//! Outside a running application the helper returns an error instead of panicking, the settings
//! read are the defaults, and every key parsed from text must be canonical.

use package_toolkit_for_rust_laravel::app::NoApplication;
use sentinel_for_rust_laravel::support::int_key;
use sentinel_for_rust_laravel::{RefKey, SentinelConfig, sentinel};

#[tokio::test]
async fn the_helper_errors_outside_an_application() {
    let Err(error) = sentinel().await else {
        panic!("sentinel() outside an application must fail");
    };
    assert!(error.downcast_ref::<NoApplication>().is_some());
    assert_eq!(SentinelConfig::current().ledger_batch_size, 1000);
}

#[test]
fn only_canonical_integer_keys_are_accepted() {
    assert_eq!(int_key(&RefKey::String("5".into())).ok(), Some(5));
    assert_eq!(int_key(&RefKey::Int(7)).ok(), Some(7));
    for spelling in ["05", "+5", " 5", "5 ", ""] {
        assert!(int_key(&RefKey::String(spelling.into())).is_err(), "{spelling:?}");
    }
}
