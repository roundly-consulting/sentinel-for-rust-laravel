//! The two morph key axes (the PHP twin's `sentinel.key_type` and `sentinel.actor_key_type`):
//! the ids of sealed models, and the ids of actors, key owners and nonce subjects. Each is chosen at
//! build time, because a model's field types can't follow runtime config.

use package_toolkit_for_rust_laravel::reference::RefKey;

#[cfg(all(feature = "ulid-keys", feature = "uuid-keys"))]
compile_error!("enable one of the `ulid-keys` and `uuid-keys` features, not both");

#[cfg(all(feature = "ulid-actor-keys", feature = "uuid-actor-keys"))]
compile_error!("enable one of the `ulid-actor-keys` and `uuid-actor-keys` features, not both");

/// The id of a sealed model as the `sealable_id` columns store it: an integer, or a ULID / UUID
/// with the `ulid-keys` / `uuid-keys` feature (`SENTINEL_KEY_TYPE`).
#[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
pub type HostKey = i64;
/// The id of a sealed model (the `ulid-keys` feature), bound and stored lower case as PHP's
/// `HasUlids` writes it.
#[cfg(feature = "ulid-keys")]
pub type HostKey = laravel::str::Ulid;
/// The id of a sealed model (the `uuid-keys` feature).
#[cfg(feature = "uuid-keys")]
pub type HostKey = laravel::str::Uuid;

/// The id of an actor, key owner or nonce subject as the `actor_id`, `sealed_by_id`, `owner_id`
/// and `subject_id` columns store it: an integer, or a ULID / UUID with the `ulid-actor-keys` /
/// `uuid-actor-keys` feature (`SENTINEL_ACTOR_KEY_TYPE`).
#[cfg(not(any(feature = "ulid-actor-keys", feature = "uuid-actor-keys")))]
pub type ActorKey = i64;
/// The id of an actor, key owner or nonce subject (the `ulid-actor-keys` feature), bound and
/// stored lower case as PHP's `HasUlids` writes it.
#[cfg(feature = "ulid-actor-keys")]
pub type ActorKey = laravel::str::Ulid;
/// The id of an actor, key owner or nonce subject (the `uuid-actor-keys` feature).
#[cfg(feature = "uuid-actor-keys")]
pub type ActorKey = laravel::str::Uuid;

/// The sealed-model key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `SENTINEL_KEY_TYPE` must say.
#[must_use]
pub const fn host_key_type() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// The actor key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `SENTINEL_ACTOR_KEY_TYPE` must say.
#[must_use]
pub const fn actor_key_type() -> &'static str {
    if cfg!(feature = "ulid-actor-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-actor-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// `key` as a key of `T`, only in its canonical spelling: an integer as `5` or `"5"` (never
/// `"05"`, `"+5"` or `" 5"`), a UUID in lowercase hyphenated form, a ULID in lowercase (PHP's
/// `HasUlids` spelling). So one row never answers to many spellings.
fn parse<T>(key: &RefKey, bigint: bool) -> Option<T>
where
    T: std::str::FromStr + std::fmt::Display,
{
    if bigint {
        return key.as_int()?.to_string().parse().ok();
    }
    let RefKey::String(text) = key else {
        return None;
    };
    let parsed: T = text.parse().ok()?;
    (parsed.to_string() == *text).then_some(parsed)
}

/// `key` as a sealed-model id this build stores, in its canonical spelling only.
#[must_use]
pub(crate) fn host_key(key: &RefKey) -> Option<HostKey> {
    parse(key, host_key_type() == "bigint")
}

/// `text` (a route segment, a command argument) as a sealed-model id this build stores, in its
/// canonical spelling only.
#[must_use]
pub(crate) fn host_key_text(text: &str) -> Option<HostKey> {
    host_key(&RefKey::String(text.to_owned()))
}

/// `key` as an actor id this build stores, in its canonical spelling only.
#[must_use]
pub(crate) fn actor_key(key: &RefKey) -> Option<ActorKey> {
    parse(key, actor_key_type() == "bigint")
}

/// A random sealed-model id of this build's type, for the factories.
pub(crate) fn fake_host_key(fake: &mut laravel::model::Faker) -> HostKey {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        fake.number(1_i64..=1_000_000)
    }
    #[cfg(feature = "ulid-keys")]
    {
        fake.ulid()
    }
    #[cfg(feature = "uuid-keys")]
    {
        fake.uuid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_read_only_in_their_canonical_spelling() {
        assert_eq!(parse::<i64>(&RefKey::Int(7), true), Some(7));
        assert_eq!(parse::<i64>(&RefKey::String("7".into()), true), Some(7));
        for spelling in ["05", "+5", " 5", "abc", "9223372036854775808"] {
            assert_eq!(parse::<i64>(&RefKey::String(spelling.into()), true), None, "{spelling}");
        }
    }

    #[test]
    fn uuids_are_read_only_in_lowercase() {
        let spelled = "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192";
        let parsed = parse::<laravel::str::Uuid>(&RefKey::String(spelled.into()), false);
        assert_eq!(parsed.map(|id| id.to_string()).as_deref(), Some(spelled));
        assert_eq!(
            parse::<laravel::str::Uuid>(&RefKey::String(spelled.to_uppercase()), false),
            None
        );
        assert_eq!(parse::<laravel::str::Uuid>(&RefKey::Int(5), false), None);
    }

    #[test]
    fn ulids_are_read_only_in_lowercase() {
        use laravel::str::Ulid;
        let spelled = "01hzy3m5q8v2n4k6r9t0w1x2y3";
        let parsed = parse::<Ulid>(&RefKey::String(spelled.into()), false);
        assert_eq!(parsed.map(|id| id.to_string()).as_deref(), Some(spelled));
        assert_eq!(parse::<Ulid>(&RefKey::String(spelled.to_uppercase()), false), None);
        assert_eq!(
            parse::<Ulid>(&RefKey::String("01Hzy3m5q8v2n4k6r9t0w1x2y3".into()), false),
            None
        );
        assert_eq!(parse::<Ulid>(&RefKey::Int(5), false), None);
    }

    #[test]
    fn the_build_names_its_key_types() {
        let expected = |uuid: bool, ulid: bool| {
            if ulid {
                "ulid"
            } else if uuid {
                "uuid"
            } else {
                "bigint"
            }
        };
        assert_eq!(
            host_key_type(),
            expected(cfg!(feature = "uuid-keys"), cfg!(feature = "ulid-keys"))
        );
        assert_eq!(
            actor_key_type(),
            expected(cfg!(feature = "uuid-actor-keys"), cfg!(feature = "ulid-actor-keys"))
        );
        assert_eq!(host_key(&RefKey::Int(5)).is_some(), host_key_type() == "bigint");
        assert_eq!(actor_key(&RefKey::Int(5)).is_some(), actor_key_type() == "bigint");
    }
}
