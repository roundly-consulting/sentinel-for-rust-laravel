//! Small shared helpers: the clock and identifier rules.

/// The clock, in UTC microseconds (PHP's precision, so stored and signed times agree).
pub mod clock {
    use laravel::time::Timestamp;

    /// Now, truncated to the microsecond: the application's clock (tests may travel), or the
    /// system clock outside the application.
    pub fn now() -> Timestamp {
        let at = if laravel::context::Context::current().is_some() {
            laravel::now().timestamp()
        } else {
            Timestamp::now()
        };
        truncate(at)
    }

    /// `at` without its sub-microsecond part.
    pub fn truncate(at: Timestamp) -> Timestamp {
        Timestamp::from_microsecond(at.as_microsecond()).unwrap_or(at)
    }

    /// `Y-m-d\TH:i:s.u\Z`.
    pub fn iso(at: Timestamp) -> String {
        at.strftime("%Y-%m-%dT%H:%M:%S.%6fZ").to_string()
    }

    /// `Y-m-d H:i:s.u`, as PHP writes times to the database.
    pub fn database(at: Timestamp) -> String {
        at.strftime("%Y-%m-%d %H:%M:%S.%6f").to_string()
    }

    /// Parses `Y-m-d\TH:i:s.u\Z` exactly.
    pub fn parse_iso(value: &str) -> Option<Timestamp> {
        let bytes = value.as_bytes();
        let shape = bytes.len() == 27
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes[10] == b'T'
            && bytes[13] == b':'
            && bytes[16] == b':'
            && bytes[19] == b'.'
            && bytes[26] == b'Z'
            && bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| matches!(index, 4 | 7 | 10 | 13 | 16 | 19 | 26) || byte.is_ascii_digit());
        if !shape {
            return None;
        }
        value.parse().ok()
    }

    /// Whole seconds since the epoch.
    pub fn seconds(at: Timestamp) -> i64 {
        at.as_second()
    }
}

/// PHP's `Identifiers` rules.
pub mod identifiers {
    fn matches(value: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool, max: usize) -> bool {
        let bytes = value.as_bytes();
        !bytes.is_empty() && bytes.len() <= max && first(bytes[0]) && bytes[1..].iter().all(|byte| rest(*byte))
    }

    /// `^[a-z][a-z0-9_-]{0,63}$`
    pub fn is_ring(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_lowercase(),
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-',
            64,
        )
    }

    /// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
    pub fn is_key_id(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_alphanumeric(),
            |byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'),
            64,
        )
    }

    /// `^[a-z][a-z0-9_.-]{0,63}$`
    pub fn is_seal(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_lowercase(),
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-'),
            64,
        )
    }

    /// `^[A-Za-z_][A-Za-z0-9_]{0,63}$`
    pub fn is_column(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_alphabetic() || byte == b'_',
            |byte| byte.is_ascii_alphanumeric() || byte == b'_',
            64,
        )
    }

    /// `^[a-z][a-z0-9_]{0,63}$`
    pub fn is_computed(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_lowercase(),
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_',
            64,
        )
    }

    /// `^[a-z0-9][a-z0-9:._-]{0,127}$`
    pub fn is_purpose(value: &str) -> bool {
        matches(
            value,
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit(),
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b':' | b'.' | b'_' | b'-'),
            128,
        )
    }

    /// A comma-separated list, trimmed, blanks dropped.
    pub fn csv(value: &str) -> Vec<String> {
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

/// The integer key of a reference (Sentinel's morph id columns are `bigint`).
///
/// # Errors
///
/// A string key.
pub fn int_key(key: &package_toolkit_for_rust_laravel::reference::RefKey) -> Result<i64, crate::error::SentinelError> {
    match key {
        package_toolkit_for_rust_laravel::reference::RefKey::Int(id) => Ok(*id),
        package_toolkit_for_rust_laravel::reference::RefKey::String(id) => id.parse().map_err(|_| {
            crate::error::SentinelError::config(
                "key_type",
                "is bigint: uuid and ulid keys are not supported by the Rust twin yet",
            )
        }),
    }
}
