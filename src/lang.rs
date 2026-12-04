//! Translated lines (`sentinel::…`), exported from the PHP twin's language files.

use package_toolkit_for_rust_laravel::translation;

use crate::NAMESPACE;
use crate::enums::Algorithm;

/// The line `key` (`messages.problems.nonce_rejected.title`) in the current locale.
pub fn line(key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_with(&format!("{NAMESPACE}::{key}"), replace)
}

/// The line `key` in `locale`.
pub fn line_in(locale: &str, key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_in(locale, &format!("{NAMESPACE}::{key}"), replace)
}

/// `messages.macs.not_hmac`.
pub fn macs_not_hmac(algorithm: Algorithm) -> String {
    line("messages.macs.not_hmac", &[("algorithm", algorithm.as_str())])
}
