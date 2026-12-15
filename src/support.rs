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

    /// `^[A-Za-z0-9._-]{1,64}$`: a driver name safe to show in a message.
    pub fn is_driver_name(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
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

/// The key of a sealed-model reference as this build stores it ([`HostKey`](crate::HostKey)), in
/// its canonical spelling only.
///
/// # Errors
///
/// [`SentinelError::UnsupportedKey`](crate::SentinelError::UnsupportedKey) for any other key.
pub fn host_key(
    model: &package_toolkit_for_rust_laravel::reference::ModelRef,
) -> Result<crate::HostKey, crate::error::SentinelError> {
    crate::key_types::host_key(&model.id)
        .ok_or_else(|| unsupported_key(model, "sealed models", crate::key_types::host_key_type()))
}

/// The key of an actor, key-owner or nonce-subject reference as this build stores it
/// ([`ActorKey`](crate::ActorKey)), in its canonical spelling only.
///
/// # Errors
///
/// [`SentinelError::UnsupportedKey`](crate::SentinelError::UnsupportedKey) for any other key.
pub fn actor_key(
    model: &package_toolkit_for_rust_laravel::reference::ModelRef,
) -> Result<crate::ActorKey, crate::error::SentinelError> {
    crate::key_types::actor_key(&model.id)
        .ok_or_else(|| unsupported_key(model, "actors", crate::key_types::actor_key_type()))
}

fn unsupported_key(
    model: &package_toolkit_for_rust_laravel::reference::ModelRef,
    role: &'static str,
    key_type: &str,
) -> crate::error::SentinelError {
    crate::error::SentinelError::UnsupportedKey {
        role,
        expected: match key_type {
            "uuid" => "UUID",
            "ulid" => "ULID",
            _ => "integer",
        },
        kind: model.kind.clone(),
        id: model.id.to_string(),
    }
}

/// Runs the work `make` builds with `connection` (when set) as the default connection: the key,
/// idempotency and nonce tables live on `SENTINEL_DB_CONNECTION` (PHP's
/// `Settings::keyConnection()`), seals and ledger rows on their model's.
///
/// `make` runs inside the scope on purpose: the query builder resolves its connection when a
/// query is built (`count()`, `first()`, `db::transaction(…)`), not when it is awaited.
pub(crate) async fn on_connection<F, Fut>(connection: Option<&str>, make: F) -> Fut::Output
where
    F: FnOnce() -> Fut,
    Fut: IntoFuture,
{
    match connection {
        // Boxed: the wrapped work is often a whole write path, too large to nest by value.
        Some(name) => {
            laravel::db::using_connection(name.to_owned(), async move { Box::pin(make().into_future()).await }).await
        }
        None => Box::pin(make().into_future()).await,
    }
}

/// The columns of `columns` the table lacks (PHP's `Schema::hasColumn`). Laravel Rust has no
/// schema introspection: a query naming the column fails when it doesn't exist.
pub(crate) async fn missing_columns(table: &str, columns: &[&str]) -> Vec<String> {
    let mut missing = Vec::new();
    for column in columns {
        let query = laravel::db::table(table.to_owned())
            .filter(laravel::db::col(*column).is_null())
            .limit(1);
        if !probe(query).await {
            missing.push((*column).to_owned());
        }
    }
    missing
}

/// Whether `query` runs. In its own transaction (a savepoint inside another): a failed statement
/// would otherwise abort the caller's PostgreSQL transaction.
pub(crate) async fn probe(query: laravel::db::Builder) -> bool {
    laravel::db::transaction(async move |_| query.count().await)
        .await
        .is_ok()
}

/// Creates a key, idempotency or nonce table for a migration: on `SENTINEL_DB_CONNECTION` when it
/// names another connection than the one migrating (PHP's migrations override `getConnection()`),
/// else on `connection`. On the other connection an existing table is left alone, so migrating
/// a second connection, or again after a fresh default database, doesn't fail.
pub(crate) async fn create_store_table(
    connection: &laravel::db::AnyConnection,
    table: &str,
    define: impl FnOnce(&mut laravel::db::schema::Blueprint),
) -> laravel::Result<()> {
    let configured = crate::config::SentinelConfig::current()
        .connection
        .filter(|name| !name.trim().is_empty() && name != connection.name());
    match configured {
        Some(name) => {
            let other = laravel::db::connection(&name)?;
            if other.schema().has_table(table).await? {
                return Ok(());
            }
            other.schema().create(table, define).await
        }
        None => connection.schema().create(table, define).await,
    }
}

/// The connection of the key, idempotency and nonce tables.
pub(crate) fn tables_connection() -> Option<String> {
    key_connection(crate::config::SentinelConfig::current().connection.as_deref())
}

/// The connection of the key, idempotency and nonce tables: `configured`
/// (`SENTINEL_DB_CONNECTION`), or the application's configured default connection (PHP:
/// `Settings::keyConnection() ?? default`). Never the ambient default a model's or ledger's
/// connection scope sets, so a model on another connection still reads Sentinel's keys. `None`
/// only outside an application.
pub(crate) fn key_connection(configured: Option<&str>) -> Option<String> {
    match configured.filter(|name| !name.trim().is_empty()) {
        Some(name) => Some(name.to_owned()),
        None => laravel::context::Context::current().map(|_| laravel::config().database.default.clone()),
    }
}

/// PHP's `json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)`: members in the given
/// order, four-space indents, and every non-ASCII character as a `\uXXXX` escape (what Laravel's
/// JSON error responses and `sentinel:check --json` print).
pub mod php_json {
    use std::fmt::Write as _;

    use crate::canonical::Jv;

    /// Encodes `value` the way PHP would.
    pub fn pretty(value: &Jv) -> String {
        let mut out = String::new();
        write(value, 0, &mut out);
        out
    }

    fn write(value: &Jv, depth: usize, out: &mut String) {
        let indent = |out: &mut String, depth: usize| out.push_str(&"    ".repeat(depth));
        match value {
            Jv::Null => out.push_str("null"),
            Jv::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
            Jv::Int(number) => out.push_str(&number.to_string()),
            Jv::Float(number) => out.push_str(&crate::canonical::number(*number).unwrap_or_else(|_| "0".to_owned())),
            Jv::Str(text) => string(text, out),
            Jv::List(items) if items.is_empty() => out.push_str("[]"),
            Jv::Object(members) if members.is_empty() => out.push_str("{}"),
            Jv::List(items) => {
                out.push_str("[\n");
                for (position, item) in items.iter().enumerate() {
                    indent(out, depth + 1);
                    write(item, depth + 1, out);
                    out.push_str(if position + 1 < items.len() { ",\n" } else { "\n" });
                }
                indent(out, depth);
                out.push(']');
            }
            Jv::Object(members) => {
                out.push_str("{\n");
                for (position, (name, member)) in members.iter().enumerate() {
                    indent(out, depth + 1);
                    string(name, out);
                    out.push_str(": ");
                    write(member, depth + 1, out);
                    out.push_str(if position + 1 < members.len() { ",\n" } else { "\n" });
                }
                indent(out, depth);
                out.push('}');
            }
        }
    }

    fn string(text: &str, out: &mut String) {
        out.push('"');
        for character in text.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                ' '..='~' => out.push(character),
                _ => {
                    let mut units = [0_u16; 2];
                    for unit in character.encode_utf16(&mut units) {
                        let _ = write!(out, "\\u{unit:04x}");
                    }
                }
            }
        }
        out.push('"');
    }
}
