//! The package settings (`SENTINEL_*`), the PHP twin's `config/sentinel.php`.
//!
//! The PHP twin's env variables keep their names. Key rings and signature profiles are typed
//! structs: the two default rings (`default`, `http`) read the PHP env variables; hosts add rings
//! and profiles in code with `config.section_mut::<SentinelConfig>()`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use laravel::config::{Env, Section};
use package_toolkit_for_rust_laravel::config::Secret;

use crate::drivers::Drivers;
use crate::enums::{Algorithm, DigestAlgorithm, TamperedWritePolicy};
use crate::error::SentinelError;
use crate::http::components;
use crate::support::identifiers;

/// A flag that reads `true`, `1`, `yes` and `on` as on (PHP's `filter_var` booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flag(pub bool);

impl FromStr for Flag {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Self(true)),
            "" | "0" | "false" | "no" | "off" => Ok(Self(false)),
            other => Err(format!("[{other}] is not a boolean")),
        }
    }
}

/// One key ring.
#[derive(Clone)]
pub struct RingConfig {
    /// `config`, `database` or `chain`.
    pub driver: String,
    /// The algorithms its keys may use.
    pub algorithms: Vec<Algorithm>,
    /// The configured key's id (`config` driver).
    pub key_id: Option<String>,
    /// The configured key's algorithm.
    pub algorithm: Algorithm,
    /// The configured private material (`base64:`).
    pub key: Option<Secret>,
    /// The configured public material (`base64:`).
    pub public_key: Option<String>,
    /// Verify-only keys: `kid|algorithm|base64:…`, comma-separated.
    pub previous: Secret,
    /// The drivers of a `chain` ring, in order.
    pub drivers: Vec<String>,
    /// A configured algorithm name (`SENTINEL_ALGORITHM` / `SENTINEL_HTTP_ALGORITHM`) that names no
    /// supported algorithm: validation refuses it rather than fall back to `hmac-sha256`.
    pub invalid_algorithm: Option<String>,
}

impl fmt::Debug for RingConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingConfig")
            .field("driver", &self.driver)
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm)
            .field("key", &"[redacted]")
            .field("previous", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl RingConfig {
    /// A ring with the given driver, every algorithm allowed, and no configured key.
    pub fn new(driver: impl Into<String>) -> Self {
        Self {
            driver: driver.into(),
            algorithms: Algorithm::ALL.to_vec(),
            key_id: None,
            algorithm: Algorithm::HmacSha256,
            key: None,
            public_key: None,
            previous: Secret::default(),
            drivers: vec!["config".to_owned(), "database".to_owned()],
            invalid_algorithm: None,
        }
    }

    /// Whether the ring allows `algorithm`.
    pub fn allows(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }
}

/// The key rings, by name.
#[derive(Debug, Clone)]
pub struct Rings(pub BTreeMap<String, RingConfig>);

fn blank(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn ring_from_env(env: &Env, prefix: &str, driver: &str, algorithms: &[Algorithm], previous: &str) -> RingConfig {
    let read = |name: &str| blank(env.get::<String>(&format!("{prefix}{name}")));
    let algorithm = read("ALGORITHM");
    RingConfig {
        driver: read("KEY_DRIVER").unwrap_or_else(|| driver.to_owned()),
        algorithms: algorithms.to_vec(),
        key_id: read("KEY_ID"),
        algorithm: algorithm
            .as_deref()
            .and_then(Algorithm::from_value)
            .unwrap_or(Algorithm::HmacSha256),
        key: read("KEY").map(Secret::new),
        public_key: read("PUBLIC_KEY"),
        previous: Secret::new(blank(env.get::<String>(previous)).unwrap_or_default()),
        drivers: vec!["config".to_owned(), "database".to_owned()],
        invalid_algorithm: algorithm.filter(|name| Algorithm::from_value(name).is_none()),
    }
}

#[allow(clippy::unnecessary_wraps)] // the `from_env` hook's signature
fn rings_from_env(env: &Env) -> Option<Rings> {
    let http = [
        Algorithm::HmacSha256,
        Algorithm::Ed25519,
        Algorithm::EcdsaP256Sha256,
        Algorithm::EcdsaP384Sha384,
    ];
    let mut rings = BTreeMap::new();
    rings.insert(
        "default".to_owned(),
        ring_from_env(env, "SENTINEL_", "config", Algorithm::ALL, "SENTINEL_PREVIOUS_KEYS"),
    );
    rings.insert(
        "http".to_owned(),
        ring_from_env(env, "SENTINEL_HTTP_", "database", &http, "SENTINEL_HTTP_KEYS"),
    );
    Some(Rings(rings))
}

impl Default for Rings {
    fn default() -> Self {
        rings_from_env(&Env::default()).unwrap_or(Self(BTreeMap::new()))
    }
}

/// An inbound RFC 9421 profile (`sentinel.signatures.profiles.<name>`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the PHP twin's settings, one flag each
pub struct SignatureProfile {
    /// The key ring key ids resolve in.
    pub ring: String,
    /// The label to verify (none: the only one, or the one with the tag).
    pub label: Option<String>,
    /// The `tag` a signature must carry.
    pub tag: Option<String>,
    /// The components every signature must cover.
    pub components: Vec<String>,
    /// Require `@query` whenever there's a query.
    pub require_query: bool,
    /// Require `content-digest` whenever there's a body.
    pub require_content_digest: bool,
    /// Require a nonce (replays are refused).
    pub require_nonce: bool,
    /// How old `created` may be, in seconds (1..=86400).
    pub max_age: i64,
    /// The clock skew allowed, in seconds (0..=3600).
    pub clock_skew: i64,
    /// The algorithms accepted.
    pub algorithms: Vec<Algorithm>,
    /// Accept keys that can sign (refused by default: inbound keys are the partners').
    pub accept_signing_keys: bool,
}

impl Default for SignatureProfile {
    fn default() -> Self {
        Self {
            ring: "http".to_owned(),
            label: None,
            tag: None,
            components: vec!["@method".to_owned(), "@authority".to_owned(), "@path".to_owned()],
            require_query: true,
            require_content_digest: true,
            require_nonce: true,
            max_age: 300,
            clock_skew: 30,
            algorithms: vec![
                Algorithm::HmacSha256,
                Algorithm::Ed25519,
                Algorithm::EcdsaP256Sha256,
                Algorithm::EcdsaP384Sha384,
            ],
            accept_signing_keys: false,
        }
    }
}

impl SignatureProfile {
    /// Whether the profile accepts `algorithm`.
    pub fn allows(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }
}

/// The inbound profiles, by name.
#[derive(Debug, Clone)]
pub struct Profiles(pub BTreeMap<String, SignatureProfile>);

impl Default for Profiles {
    fn default() -> Self {
        Self(BTreeMap::from([("default".to_owned(), SignatureProfile::default())]))
    }
}

/// Outbound signing defaults (`sentinel.signatures.outbound`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    /// The ring of the signing keys.
    pub ring: String,
    /// The signature label.
    pub label: String,
    /// The components to cover (absent ones are skipped).
    pub components: Vec<String>,
    /// The `Content-Digest` algorithm.
    pub digest: DigestAlgorithm,
    /// `expires` after `created`, in seconds.
    pub expires_in: Option<i64>,
    /// The `tag` parameter.
    pub tag: Option<String>,
    /// Include the `alg` parameter.
    pub include_alg: bool,
}

impl Default for Outbound {
    fn default() -> Self {
        Self {
            ring: "http".to_owned(),
            label: "sig1".to_owned(),
            components: [
                "@method",
                "@authority",
                "@path",
                "@query",
                "content-digest",
                "content-type",
            ]
            .map(str::to_owned)
            .to_vec(),
            digest: DigestAlgorithm::Sha256,
            expires_in: None,
            tag: None,
            include_alg: false,
        }
    }
}

/// Idempotency settings (`sentinel.idempotency`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the PHP twin's settings, one flag each
pub struct IdempotencyConfig {
    /// The request header.
    pub header: String,
    /// The replay marker header.
    pub replay_header: String,
    /// The methods the middleware guards.
    pub methods: Vec<String>,
    /// Seconds a key lives.
    pub ttl: i64,
    /// Seconds a claim holds before another request may take over.
    pub lock_seconds: i64,
    /// The shortest key.
    pub min_length: usize,
    /// The longest key.
    pub max_length: usize,
    /// Accept a bare (unquoted) key.
    pub accept_unquoted: bool,
    /// Store 4xx responses.
    pub store_client_errors: bool,
    /// Store 5xx responses.
    pub store_server_errors: bool,
    /// Encrypt stored responses.
    pub encrypt: bool,
    /// The largest response stored.
    pub max_response_bytes: usize,
    /// The response headers stored and replayed.
    pub replayed_headers: Vec<String>,
    /// Run the handler and store its response in one transaction.
    pub transactional: bool,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            header: "Idempotency-Key".to_owned(),
            replay_header: "Idempotent-Replayed".to_owned(),
            methods: vec!["POST".to_owned(), "PATCH".to_owned()],
            ttl: 86_400,
            lock_seconds: 60,
            min_length: 16,
            max_length: 255,
            accept_unquoted: true,
            store_client_errors: true,
            store_server_errors: false,
            encrypt: true,
            max_response_bytes: 1_048_576,
            replayed_headers: [
                "content-type",
                "content-language",
                "location",
                "etag",
                "last-modified",
                "cache-control",
            ]
            .map(str::to_owned)
            .to_vec(),
            transactional: false,
        }
    }
}

/// The package's settings.
#[derive(Debug, Clone, Section)]
pub struct SentinelConfig {
    /// Run the package migrations (`SENTINEL_RUN_MIGRATIONS`).
    #[env("SENTINEL_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,

    /// The domain separator bound into every seal, ledger entry and checkpoint (`SENTINEL_CONTEXT`).
    #[env("SENTINEL_CONTEXT", default = "")]
    pub context: String,

    /// The id type of sealed models (`SENTINEL_KEY_TYPE`): `bigint`, `uuid` or `ulid`, the type this
    /// build stores ([`host_key_type`](crate::host_key_type)): `uuid` and `ulid` need the
    /// `uuid-keys` / `ulid-keys` feature.
    #[env("SENTINEL_KEY_TYPE", default = "bigint")]
    pub key_type: String,

    /// The id type of actors, key owners and nonce subjects (`SENTINEL_ACTOR_KEY_TYPE`): `bigint`,
    /// `uuid` or `ulid`, the type this build stores ([`actor_key_type`](crate::actor_key_type)):
    /// `uuid` and `ulid` need the `uuid-actor-keys` / `ulid-actor-keys` feature.
    #[env("SENTINEL_ACTOR_KEY_TYPE", default = "bigint")]
    pub actor_key_type: String,

    /// The ring seals use (`SENTINEL_DEFAULT_RING`).
    #[env("SENTINEL_DEFAULT_RING", default = "default")]
    pub default_ring: String,

    /// Revoked keys, `ring:kid,…` (`SENTINEL_REVOKED_KEYS`); beats every driver.
    #[env("SENTINEL_REVOKED_KEYS", default = "")]
    pub revoked: String,

    /// Refuse database keys whose envelope doesn't bind the label (`SENTINEL_REQUIRE_BOUND_LABEL`).
    #[env("SENTINEL_REQUIRE_BOUND_LABEL", default = Flag(false))]
    pub require_bound_label: Flag,

    /// The key rings.
    #[env(with = rings_from_env)]
    pub rings: Rings,

    /// What a write on a row that isn't intact does (`SENTINEL_ON_TAMPERED_WRITE`).
    #[env("SENTINEL_ON_TAMPERED_WRITE", default = "refuse")]
    pub on_tampered_write: String,

    /// Store per-field tags (`SENTINEL_FIELD_TAGS`).
    #[env("SENTINEL_FIELD_TAGS", default = Flag(true))]
    pub field_tags: Flag,

    /// The longest acknowledgement, unseal or baseline reason.
    #[section(default = 1000)]
    pub reason_max_length: usize,

    /// Retries of Sentinel's own transactions.
    #[section(default = 3)]
    pub transaction_attempts: u32,

    /// Also compare seals with the ledger (`SENTINEL_VERIFY_LEDGER`).
    #[env("SENTINEL_VERIFY_LEDGER", default = Flag(true))]
    pub check_ledger: Flag,

    /// An outdated seal over intact data counts as intact (`SENTINEL_OUTDATED_IS_INTACT`).
    #[env("SENTINEL_OUTDATED_IS_INTACT", default = Flag(true))]
    pub outdated_is_intact: Flag,

    /// Keep the ledger (`SENTINEL_LEDGER`).
    #[env("SENTINEL_LEDGER", default = Flag(true))]
    pub ledger: Flag,

    /// The ring of ledger and checkpoint MACs (`SENTINEL_LEDGER_RING`).
    #[env("SENTINEL_LEDGER_RING", default = "default")]
    pub ledger_ring: String,

    /// Entries per checkpoint.
    #[section(default = 1000)]
    pub ledger_batch_size: usize,

    /// Seconds entries may wait for a checkpoint before `ledger verify` warns.
    #[section(default = 600)]
    pub backlog_warning_seconds: i64,

    /// External anchors, comma-separated: `cache`, `filesystem`, `log` (`SENTINEL_ANCHORS`).
    #[env("SENTINEL_ANCHORS", default = "")]
    pub anchors: String,

    /// The cache key of the `cache` anchor.
    #[section(default = "sentinel:ledger:anchor".to_owned())]
    pub anchor_cache_key: String,

    /// The storage disk of the `filesystem` anchor (`SENTINEL_ANCHOR_DISK`).
    #[env("SENTINEL_ANCHOR_DISK", default = "local")]
    pub anchor_disk: String,

    /// The folder of the `filesystem` anchor (`SENTINEL_ANCHOR_PATH`).
    #[env("SENTINEL_ANCHOR_PATH", default = "sentinel/anchors")]
    pub anchor_path: String,

    /// Idempotency settings (`SENTINEL_IDEMPOTENCY_TTL`, `…_ACCEPT_UNQUOTED`, `…_ENCRYPT` and code).
    #[env(with = idempotency_from_env)]
    pub idempotency: IdempotencyConfig,

    /// Seconds an issued nonce lives.
    #[section(default = 900)]
    pub nonce_ttl: i64,

    /// The length of an issued nonce, in base64url characters.
    #[section(default = 43)]
    pub nonce_length: usize,

    /// The base of problem `type` URIs (`SENTINEL_PROBLEM_TYPE_BASE`).
    #[env("SENTINEL_PROBLEM_TYPE_BASE")]
    pub problem_type_base: Option<String>,

    /// The profile `verify_signature` uses without one.
    #[section(default = "default".to_owned())]
    pub default_profile: String,

    /// The inbound profiles.
    #[section(default = Profiles::default())]
    pub profiles: Profiles,

    /// Outbound signing defaults.
    #[section(default = Outbound::default())]
    pub outbound: Outbound,

    /// Add `Accept-Signature` to 401 answers (`SENTINEL_ADVERTISE_SIGNATURE`).
    #[env("SENTINEL_ADVERTISE_SIGNATURE", default = Flag(true))]
    pub advertise: Flag,

    /// Register the upkeep schedule (`SENTINEL_SCHEDULE`).
    #[env("SENTINEL_SCHEDULE", default = Flag(true))]
    pub schedule: Flag,

    /// How often `sentinel:checkpoint` runs (`SENTINEL_SCHEDULE_CHECKPOINT`).
    #[env("SENTINEL_SCHEDULE_CHECKPOINT", default = "everyMinute")]
    pub schedule_checkpoint: String,

    /// How often `sentinel:verify` runs (`SENTINEL_SCHEDULE_VERIFY`).
    #[env("SENTINEL_SCHEDULE_VERIFY", default = "daily")]
    pub schedule_verify: String,

    /// How often `sentinel:prune` runs (`SENTINEL_SCHEDULE_PRUNE`).
    #[env("SENTINEL_SCHEDULE_PRUNE", default = "daily")]
    pub schedule_prune: String,

    /// Seal and verify on every write through the package (`SENTINEL_AUTO_SEAL`); off, seals
    /// move only through the explicit API (`seal`, `reseal_where`, `seal-missing`).
    #[env("SENTINEL_AUTO_SEAL", default = Flag(true))]
    pub auto_seal: Flag,

    /// What a model loaded with [`crate::retrieve`] does when a `verify_on_retrieve` seal is not
    /// intact: `throw` (the default) or `report` (`SENTINEL_RETRIEVE_REACTION`).
    #[env("SENTINEL_RETRIEVE_REACTION", default = "throw")]
    pub retrieve_reaction: String,

    /// Also compare with the ledger on retrieve (`SENTINEL_RETRIEVE_CHECKS_LEDGER`).
    #[env("SENTINEL_RETRIEVE_CHECKS_LEDGER", default = Flag(false))]
    pub retrieve_checks_ledger: Flag,

    /// The status `verify_seals` answers a model that isn't intact with (400..=599).
    #[section(default = 409)]
    pub verified_status: u16,

    /// Whether `verify_seals` aborts (`abort`, the default) or only reports
    /// (`SENTINEL_VERIFIED_REACTION`).
    #[env("SENTINEL_VERIFIED_REACTION", default = "abort")]
    pub verified_reaction: String,

    /// PHP's `sentinel.acknowledgement.ability` (`SENTINEL_ACKNOWLEDGE_ABILITY`). Laravel Rust
    /// has no string Gate abilities, so a set value fails the boot instead of being ignored:
    /// bind an [`AcknowledgementPolicy`](crate::seals::AcknowledgementPolicy) instead.
    #[env("SENTINEL_ACKNOWLEDGE_ABILITY")]
    pub acknowledge_ability: Option<String>,

    /// The connection of the key, idempotency and nonce tables (`SENTINEL_DB_CONNECTION`;
    /// none: the application's default connection).
    #[env("SENTINEL_DB_CONNECTION")]
    pub connection: Option<String>,

    /// The connections whose ledger is checkpointed and verified (`None` = the default one).
    #[section(default = vec![None])]
    pub ledger_connections: Vec<Option<String>>,

    /// The cache store of the `cache` anchor (`SENTINEL_ANCHOR_CACHE_STORE`; none: the default).
    #[env("SENTINEL_ANCHOR_CACHE_STORE")]
    pub anchor_cache_store: Option<String>,

    /// Where idempotency records live: `database`, `cache`, or a store bound with
    /// [`crate::Drivers::idempotency_store`] (`SENTINEL_IDEMPOTENCY_STORE`).
    #[env("SENTINEL_IDEMPOTENCY_STORE", default = "database")]
    pub idempotency_store: String,

    /// The cache store of the `cache` idempotency store (`SENTINEL_IDEMPOTENCY_CACHE_STORE`).
    #[env("SENTINEL_IDEMPOTENCY_CACHE_STORE")]
    pub idempotency_cache_store: Option<String>,

    /// Where nonces live: `database`, `cache`, or a store bound with
    /// [`crate::Drivers::nonce_store`] (`SENTINEL_NONCE_STORE`).
    #[env("SENTINEL_NONCE_STORE", default = "database")]
    pub nonce_store: String,

    /// The cache store of the `cache` nonce store (`SENTINEL_NONCE_CACHE_STORE`).
    #[env("SENTINEL_NONCE_CACHE_STORE")]
    pub nonce_cache_store: Option<String>,

    /// Custom key-store and anchor drivers (see [`crate::drivers`]).
    #[section(default = Drivers::default())]
    pub drivers: Drivers,
}

#[allow(clippy::unnecessary_wraps)] // the `from_env` hook's signature
fn idempotency_from_env(env: &Env) -> Option<IdempotencyConfig> {
    let mut config = IdempotencyConfig::default();
    if let Some(ttl) = env.get::<i64>("SENTINEL_IDEMPOTENCY_TTL") {
        config.ttl = ttl;
    }
    if let Some(Flag(flag)) = env.get::<Flag>("SENTINEL_IDEMPOTENCY_ACCEPT_UNQUOTED") {
        config.accept_unquoted = flag;
    }
    if let Some(Flag(flag)) = env.get::<Flag>("SENTINEL_IDEMPOTENCY_ENCRYPT") {
        config.encrypt = flag;
    }
    if let Some(Flag(flag)) = env.get::<Flag>("SENTINEL_IDEMPOTENCY_TRANSACTIONAL") {
        config.transactional = flag;
    }
    Some(config)
}

/// The schedule frequencies PHP accepts.
pub const FREQUENCIES: &[&str] = &[
    "off",
    "everyMinute",
    "everyTwoMinutes",
    "everyFiveMinutes",
    "everyTenMinutes",
    "everyFifteenMinutes",
    "everyThirtyMinutes",
    "hourly",
    "everyTwoHours",
    "everyThreeHours",
    "everyFourHours",
    "everySixHours",
    "daily",
    "weekly",
];

impl SentinelConfig {
    /// The current settings; the defaults outside a running application, never a panic.
    #[must_use]
    pub fn current() -> Self {
        if package_toolkit_for_rust_laravel::app::is_running() {
            laravel::config().section::<Self>().clone()
        } else {
            Self::default()
        }
    }

    /// A ring's settings.
    ///
    /// # Errors
    ///
    /// A ring that isn't configured.
    pub fn ring(&self, name: &str) -> Result<&RingConfig, SentinelError> {
        self.rings
            .0
            .get(name)
            .ok_or_else(|| SentinelError::UnknownRing(name.to_owned()))
    }

    /// The revoked keys, `ring:kid`.
    pub fn revoked_keys(&self) -> Vec<String> {
        identifiers::csv(&self.revoked)
    }

    /// A profile by name (the default one without a name).
    ///
    /// # Errors
    ///
    /// An unknown profile.
    pub fn profile(&self, name: Option<&str>) -> Result<&SignatureProfile, SentinelError> {
        let name = name.unwrap_or(&self.default_profile);
        self.profiles
            .0
            .get(name)
            .ok_or_else(|| SentinelError::config(format!("signatures.profiles.{name}"), "is not a configured profile"))
    }

    /// The rings HTTP message signatures use (inbound profiles and outbound).
    pub fn signature_rings(&self) -> Vec<String> {
        let mut rings = vec![self.outbound.ring.clone()];
        for profile in self.profiles.0.values() {
            if !rings.contains(&profile.ring) {
                rings.push(profile.ring.clone());
            }
        }
        rings
    }

    /// The rings the ledger and checkpoints use (the ledger ring and the default ring).
    pub fn ledger_rings(&self) -> Vec<String> {
        let mut rings = vec![self.ledger_ring.clone()];
        if !rings.contains(&self.default_ring) {
            rings.push(self.default_ring.clone());
        }
        rings
    }

    /// The anchors configured.
    pub fn anchor_names(&self) -> Vec<String> {
        identifiers::csv(&self.anchors)
    }

    /// The tampered-write policy.
    pub fn tampered_write_policy(&self) -> TamperedWritePolicy {
        TamperedWritePolicy::from_value(self.on_tampered_write.trim()).unwrap_or(TamperedWritePolicy::Refuse)
    }

    /// Checks every setting, with PHP's messages.
    ///
    /// # Errors
    ///
    /// The first setting that isn't valid.
    pub fn validate(&self) -> Result<(), SentinelError> {
        key_type("key_type", &self.key_type, crate::host_key_type(), "keys")?;
        key_type(
            "actor_key_type",
            &self.actor_key_type,
            crate::actor_key_type(),
            "actor-keys",
        )?;
        if TamperedWritePolicy::from_value(self.on_tampered_write.trim()).is_none() {
            return Err(SentinelError::config(
                "sealing.on_tampered_write",
                "must be refuse, reseal or skip",
            ));
        }
        for entry in self.revoked_keys() {
            let valid = entry
                .split_once(':')
                .is_some_and(|(ring, kid)| identifiers::is_ring(ring) && identifiers::is_key_id(kid));
            if !valid {
                return Err(SentinelError::config(
                    "keys.revoked",
                    "must be a comma-separated list of ring:kid entries",
                ));
            }
        }
        for (name, ring) in &self.rings.0 {
            validate_ring(&self.drivers, name, ring)?;
        }
        self.ring(&self.default_ring)?;
        self.ring(&self.ledger_ring)?;
        for (name, profile) in &self.profiles.0 {
            validate_profile(self, name, profile)?;
        }
        self.profile(None)?;
        validate_outbound(self)?;
        for anchor in self.anchor_names() {
            if !self.drivers.has_anchor(&anchor) {
                return Err(crate::drivers::unknown_anchor(&anchor));
            }
        }
        validate_stores(self)?;
        for (key, value) in [
            ("schedule.checkpoint", &self.schedule_checkpoint),
            ("schedule.verify", &self.schedule_verify),
            ("schedule.prune", &self.schedule_prune),
        ] {
            if !FREQUENCIES.contains(&value.trim()) {
                return Err(SentinelError::config(key, "must be a scheduler frequency or off"));
            }
        }
        let idempotency = &self.idempotency;
        if idempotency.min_length < 1 || idempotency.max_length < idempotency.min_length || idempotency.max_length > 255
        {
            return Err(SentinelError::config(
                "idempotency.min_length",
                "must be between 1 and max_length (at most 255)",
            ));
        }
        if idempotency.ttl < 1 || idempotency.lock_seconds < 1 {
            return Err(SentinelError::config(
                "idempotency.ttl",
                "must be a positive number of seconds",
            ));
        }
        let method =
            |value: &String| (1..=16).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_alphabetic());
        if idempotency.methods.is_empty() || !idempotency.methods.iter().all(method) {
            return Err(SentinelError::config(
                "idempotency.methods",
                "must be a non-empty list of HTTP methods",
            ));
        }
        let header = |value: &String| {
            (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        };
        if !idempotency.replayed_headers.iter().all(header) {
            return Err(SentinelError::config(
                "idempotency.replayed_headers",
                "must be a list of header names",
            ));
        }
        if self
            .acknowledge_ability
            .as_deref()
            .is_some_and(|ability| !ability.trim().is_empty())
        {
            return Err(SentinelError::config(
                "acknowledgement.ability",
                "can't be checked in Laravel Rust, which has no string Gate abilities: unset SENTINEL_ACKNOWLEDGE_ABILITY and bind an AcknowledgementPolicy (one that calls your policy's `can`)",
            ));
        }
        if self.nonce_ttl < 1 || !(22..=128).contains(&self.nonce_length) {
            return Err(SentinelError::config("nonces.length", "must be between 22 and 128"));
        }
        Ok(())
    }
}

fn validate_ring(drivers: &Drivers, name: &str, ring: &RingConfig) -> Result<(), SentinelError> {
    if !identifiers::is_ring(name) {
        return Err(SentinelError::config(
            format!("keys.rings.{name}"),
            "must be named [a-z][a-z0-9_-]{0,63}",
        ));
    }
    if !drivers.has_key_store(&ring.driver) {
        return Err(crate::drivers::unknown_driver(name, &ring.driver));
    }
    if ring.driver == "chain" {
        if ring.drivers.is_empty() || ring.drivers.iter().any(|driver| driver == "chain") {
            return Err(SentinelError::config(
                format!("keys.rings.{name}.drivers"),
                "must list the drivers of the chain (config, database or a registered one; no chain)",
            ));
        }
        if let Some(unknown) = ring.drivers.iter().find(|driver| !drivers.has_key_store(driver)) {
            return Err(crate::drivers::unknown_driver(name, unknown));
        }
    }
    if ring.invalid_algorithm.is_some() {
        return Err(SentinelError::config(
            format!("keys.rings.{name}.algorithm"),
            "must be a supported algorithm name",
        ));
    }
    if ring.algorithms.is_empty() {
        return Err(SentinelError::config(
            format!("keys.rings.{name}.algorithms"),
            "must list at least one algorithm",
        ));
    }
    if let Some(key_id) = &ring.key_id
        && !identifiers::is_key_id(key_id)
    {
        return Err(SentinelError::config(
            format!("keys.rings.{name}.key_id"),
            "must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}",
        ));
    }
    Ok(())
}

fn validate_profile(config: &SentinelConfig, name: &str, profile: &SignatureProfile) -> Result<(), SentinelError> {
    let prefix = format!("signatures.profiles.{name}");
    if !identifiers::is_ring(name) {
        return Err(SentinelError::config(prefix, "must be named [a-z][a-z0-9_-]{0,63}"));
    }
    if !config.rings.0.contains_key(&profile.ring) {
        return Err(SentinelError::config(
            format!("{prefix}.ring"),
            "must name a configured key ring",
        ));
    }
    if let Some(label) = &profile.label
        && !components::is_label(label)
    {
        return Err(SentinelError::config(
            format!("{prefix}.label"),
            "must be a signature label ([a-z*][a-z0-9_-.*]*) or null",
        ));
    }
    if let Some(tag) = &profile.tag
        && !components::is_tag(tag)
    {
        return Err(SentinelError::config(
            format!("{prefix}.tag"),
            "must be a printable ASCII string or null",
        ));
    }
    components::validate_list(&format!("{prefix}.components"), &profile.components)?;
    if !(1..=86_400).contains(&profile.max_age) {
        return Err(SentinelError::config(
            format!("{prefix}.max_age"),
            "must be an integer between 1 and 86400",
        ));
    }
    if !(0..=3_600).contains(&profile.clock_skew) {
        return Err(SentinelError::config(
            format!("{prefix}.clock_skew"),
            "must be an integer between 0 and 3600",
        ));
    }
    if profile.algorithms.is_empty()
        || profile
            .algorithms
            .iter()
            .any(|algorithm| !algorithm.is_http_registered())
    {
        return Err(SentinelError::config(
            format!("{prefix}.algorithms"),
            "must list RFC 9421 algorithms (hmac-sha256, ed25519, ecdsa-p256-sha256, ecdsa-p384-sha384)",
        ));
    }
    Ok(())
}

fn validate_outbound(config: &SentinelConfig) -> Result<(), SentinelError> {
    let outbound = &config.outbound;
    if !config.rings.0.contains_key(&outbound.ring) {
        return Err(SentinelError::config(
            "signatures.outbound.ring",
            "must name a configured key ring",
        ));
    }
    if !components::is_label(&outbound.label) {
        return Err(SentinelError::config(
            "signatures.outbound.label",
            "must be a signature label ([a-z*][a-z0-9_-.*]*)",
        ));
    }
    components::validate_list("signatures.outbound.components", &outbound.components)?;
    if outbound.components.is_empty() {
        return Err(SentinelError::config(
            "signatures.outbound.components",
            "must be a non-empty list of component names",
        ));
    }
    if outbound
        .expires_in
        .is_some_and(|seconds| !(1..=86_400).contains(&seconds))
    {
        return Err(SentinelError::config(
            "signatures.outbound.expires_in",
            "must be between 1 and 86400 seconds or null",
        ));
    }
    if outbound.tag.as_deref().is_some_and(|tag| !components::is_tag(tag)) {
        return Err(SentinelError::config(
            "signatures.outbound.tag",
            "must be a printable ASCII string or null",
        ));
    }
    Ok(())
}

fn validate_stores(config: &SentinelConfig) -> Result<(), SentinelError> {
    if !(400..=599).contains(&config.verified_status) {
        return Err(SentinelError::config(
            "middleware.verified_status",
            "must be an integer between 400 and 599",
        ));
    }
    if !["abort", "report"].contains(&config.verified_reaction.trim()) {
        return Err(SentinelError::config(
            "middleware.verified_reaction",
            "must be abort or report",
        ));
    }
    if !["throw", "report"].contains(&config.retrieve_reaction.trim()) {
        return Err(SentinelError::config(
            "verification.retrieve_reaction",
            "must be throw or report",
        ));
    }
    if !(1..=100_000).contains(&config.ledger_batch_size) {
        return Err(SentinelError::config(
            "ledger.batch_size",
            "must be an integer between 1 and 100000",
        ));
    }
    if config.ledger_connections.is_empty() {
        return Err(SentinelError::config(
            "ledger.connections",
            "must be a non-empty list of connection names (null = default)",
        ));
    }
    for (key, store) in [
        ("idempotency.store", &config.idempotency_store),
        ("nonces.store", &config.nonce_store),
    ] {
        if !identifiers::is_ring(store.trim()) {
            return Err(SentinelError::config(
                key,
                "must be database, cache or the name of a bound store",
            ));
        }
    }
    if !config.drivers.has_idempotency_store(config.idempotency_store.trim()) {
        return Err(crate::drivers::unknown_store(
            "idempotency.store",
            "Drivers::idempotency_store()",
        ));
    }
    if !config.drivers.has_nonce_store(config.nonce_store.trim()) {
        return Err(crate::drivers::unknown_store("nonces.store", "Drivers::nonce_store()"));
    }
    if config.idempotency.transactional && config.idempotency_store.trim() != "database" {
        return Err(SentinelError::config(
            "idempotency.transactional",
            "needs idempotency.store = database \u{2014} a cache record is not rolled back with the transaction",
        ));
    }
    Ok(())
}

/// `value` (blank = `bigint`, case-insensitive, as PHP's `KeyType::fromConfig`) must name a key
/// type, and the one this build stores.
fn key_type(key: &str, value: &str, built: &str, axis: &str) -> Result<(), SentinelError> {
    let named = value.trim().to_ascii_lowercase();
    let named = if named.is_empty() { "bigint" } else { named.as_str() };
    if !matches!(named, "bigint" | "uuid" | "ulid") {
        return Err(SentinelError::config(key, "must be bigint, uuid or ulid"));
    }
    if named != built {
        return Err(SentinelError::config(
            key,
            format!(
                "must be \"{built}\", the type this build stores (enable the `uuid-{axis}` or `ulid-{axis}` feature for another)"
            ),
        ));
    }
    Ok(())
}
