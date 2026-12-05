//! The installation health check (PHP's `CheckInstallationAction`).

use std::collections::BTreeMap;

use laravel::db;
use laravel::time::SignedDuration;

use crate::config::SentinelConfig;
use crate::data::health::{HealthCheck, HealthReport};
use crate::enums::{HealthStatus, KeyStatus};
use crate::error::SentinelError;
use crate::keys::envelope;
use crate::manager::sealables;
use crate::models::{Key, LedgerEntry, Seal};
use crate::stores::KeyStores;
use crate::support::{clock, identifiers, on_connection};

type Verdict = (HealthStatus, String);

/// Checks the installation: settings, signing keys, `APP_KEY`, tables, models, anchors, the
/// checkpoint backlog, the schedule, seals on retired keys, the stores and legacy key envelopes.
/// A check that fails to run is a failure, never an error. Never reports key material, key ids
/// or labels.
#[derive(Debug, Clone, Default)]
pub struct CheckInstallation;

/// The checks, in PHP's order.
pub const CHECKS: [&str; 11] = [
    "configuration",
    "signing_keys",
    "app_key",
    "tables",
    "models",
    "anchors",
    "checkpoints",
    "schedule",
    "retired_keys",
    "stores",
    "key_envelopes",
];

impl CheckInstallation {
    /// Runs every check.
    pub async fn execute(&self, stores: &KeyStores) -> HealthReport {
        let mut checks = Vec::with_capacity(CHECKS.len());
        for name in CHECKS {
            let verdict = match name {
                "configuration" => Ok(configuration(stores.config())),
                "signing_keys" => Ok(signing_keys(stores).await),
                "app_key" => Ok(app_key(stores.config())),
                "tables" => Ok(tables(stores.config()).await),
                "models" => Ok(models(stores.config()).await),
                "anchors" => anchors(stores.config()).await,
                "checkpoints" => checkpoints(stores.config()).await,
                "schedule" => Ok(schedule(stores.config())),
                "retired_keys" => retired_keys(stores).await,
                "stores" => Ok(self::stores(stores.config())),
                _ => key_envelopes(stores).await,
            };
            let (status, message) = verdict.unwrap_or_else(|error| {
                (
                    HealthStatus::Failure,
                    format!("could not be checked: {}", describe(&error)),
                )
            });
            checks.push(HealthCheck::new(name, status, message));
        }
        HealthReport { checks }
    }
}

fn describe(error: &SentinelError) -> String {
    match error {
        SentinelError::InvalidConfiguration { .. } | SentinelError::InvalidSealDefinition(_) => error.to_string(),
        SentinelError::Framework(_) => "a database or framework failure".to_owned(),
        other => {
            let name = format!("{other:?}");
            name.split(['(', ' ', '{']).next().unwrap_or_default().to_owned()
        }
    }
}

fn configuration(config: &SentinelConfig) -> Verdict {
    match config.validate() {
        Ok(()) => (HealthStatus::Ok, "the sentinel settings are valid".to_owned()),
        Err(error) => (HealthStatus::Failure, error.to_string()),
    }
}

fn uses_database(config: &SentinelConfig, ring: &str) -> bool {
    config.ring(ring).is_ok_and(|ring| {
        ring.driver == "database" || (ring.driver == "chain" && ring.drivers.iter().any(|driver| driver == "database"))
    })
}

fn ledger_names(config: &SentinelConfig) -> Vec<String> {
    let manager = db::manager();
    config
        .ledger_connections
        .iter()
        .map(|connection| {
            connection
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| manager.default_connection_name())
        })
        .collect()
}

async fn signing_keys(stores: &KeyStores) -> Verdict {
    let config = stores.config();
    let mut rings = vec![config.default_ring.clone()];
    if config.ledger.0 {
        rings.push(config.ledger_ring.clone());
    }
    for kind in sealables::all() {
        if let Some(ops) = sealables::find(&kind)
            && let Ok(inspection) = (ops.inspect)(config)
        {
            rings.extend(inspection.rings);
        }
    }
    let mut unique: Vec<String> = Vec::new();
    for ring in rings {
        if !unique.contains(&ring) {
            unique.push(ring);
        }
    }
    let mut missing = Vec::new();
    let mut broken = Vec::new();
    for ring in &unique {
        match stores.signing_key(ring).await {
            Ok(_) => {}
            Err(SentinelError::NoSigningKey(_)) => missing.push(ring.clone()),
            Err(error) => broken.push(format!("ring [{ring}]: {}", describe(&error))),
        }
    }
    if !broken.is_empty() {
        return (HealthStatus::Failure, broken.join(" "));
    }
    if missing.is_empty() {
        return (
            HealthStatus::Ok,
            format!("every ring that seals has a signing key: {}", unique.join(", ")),
        );
    }
    let message = format!(
        "no active signing key in ring(s) {} \u{2014} generate one with `laravel sentinel:key:generate --ring=<ring>`",
        missing.join(", ")
    );
    if config.auto_seal.0 {
        (HealthStatus::Failure, message)
    } else {
        (
            HealthStatus::Warning,
            format!("{message} (SENTINEL_AUTO_SEAL is off: a verify-only node)"),
        )
    }
}

fn app_key(config: &SentinelConfig) -> Verdict {
    let mut users: Vec<String> = config
        .rings
        .0
        .keys()
        .filter(|ring| uses_database(config, ring))
        .cloned()
        .collect();
    if config.idempotency.encrypt {
        users.push("idempotency.encrypt".to_owned());
    }
    let set = laravel::config().app.key.as_deref().is_some_and(|key| !key.is_empty());
    if users.is_empty() || set {
        let message = if users.is_empty() { "not needed" } else { "set" };
        return (HealthStatus::Ok, message.to_owned());
    }
    (
        HealthStatus::Failure,
        format!(
            "app.key is empty, but {} encrypt with it \u{2014} set APP_KEY",
            users.join(", ")
        ),
    )
}

/// The tables Sentinel needs: `(table, connection)`.
fn needed(config: &SentinelConfig) -> Vec<(&'static str, Option<String>)> {
    let tables = config.connection.clone().filter(|name| !name.trim().is_empty());
    let mut needed = vec![
        ("sentinel_keys", tables.clone()),
        ("sentinel_idempotency_keys", tables.clone()),
        ("sentinel_nonces", tables),
    ];
    for connection in &config.ledger_connections {
        let connection = connection.clone().filter(|name| !name.trim().is_empty());
        needed.push(("sentinel_seals", connection.clone()));
        if config.ledger.0 {
            needed.push(("sentinel_ledger", connection.clone()));
            needed.push(("sentinel_checkpoints", connection));
        }
    }
    needed
}

async fn tables(config: &SentinelConfig) -> Verdict {
    let needed = needed(config);
    let mut missing = Vec::new();
    for (table, connection) in &needed {
        let name = connection
            .clone()
            .unwrap_or_else(|| db::manager().default_connection_name());
        // No schema introspection in the framework: a table that answers a count exists.
        let present = on_connection(connection.as_deref(), || {
            crate::support::probe(db::table(*table).limit(1))
        })
        .await;
        if !present {
            missing.push(format!("{table} on [{name}]"));
        }
    }
    if missing.is_empty() {
        (HealthStatus::Ok, format!("{} tables present", needed.len()))
    } else {
        (
            HealthStatus::Failure,
            format!(
                "missing: {} \u{2014} run the migrations (laravel migrate)",
                missing.join(", ")
            ),
        )
    }
}

async fn models(config: &SentinelConfig) -> Verdict {
    let kinds = sealables::all();
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let ledger = ledger_names(config);
    let default = db::manager().default_connection_name();
    for kind in &kinds {
        let Some(ops) = sealables::find(kind) else { continue };
        match (ops.inspect)(config) {
            Ok(inspection) => {
                let mut missing: Vec<String> = Vec::new();
                for (_, columns) in (ops.schema)(config.clone()).await.unwrap_or_default() {
                    for column in columns {
                        if !missing.contains(&column) {
                            missing.push(column);
                        }
                    }
                }
                if !missing.is_empty() {
                    problems.push(format!(
                        "[{kind}] seals columns its table lacks: {}",
                        missing.join(", ")
                    ));
                }
                let connection = inspection.connection.map_or_else(|| default.clone(), str::to_owned);
                if !ledger.contains(&connection) {
                    warnings.push(format!(
                        "[{kind}] lives on the connection [{connection}], which ledger_connections does not list: its ledger is never checkpointed or verified"
                    ));
                }
            }
            Err(error) => problems.push(error.to_string()),
        }
    }
    if !problems.is_empty() {
        return (HealthStatus::Failure, problems.join(" "));
    }
    if kinds.is_empty() {
        return (
            HealthStatus::Warning,
            "no sealable models: register them with sentinel_for_rust_laravel::register::<Model>()".to_owned(),
        );
    }
    let summary = format!("{} registered", kinds.len());
    if warnings.is_empty() {
        (HealthStatus::Ok, summary)
    } else {
        (HealthStatus::Warning, format!("{summary}; {}", warnings.join("; ")))
    }
}

async fn anchors(config: &SentinelConfig) -> Result<Verdict, SentinelError> {
    let names = config.anchor_names();
    if names.is_empty() {
        return Ok((
            HealthStatus::Warning,
            "none configured: a rollback of the whole database is undetectable (set SENTINEL_ANCHORS)".to_owned(),
        ));
    }
    let mut unreachable = Vec::new();
    for name in &names {
        for connection in ledger_names(config) {
            if let Err(error) = crate::seals::ledger::anchor_latest(config, name, &connection).await? {
                unreachable.push(format!("[{name}] ({error})"));
                break;
            }
        }
    }
    if !unreachable.is_empty() {
        return Ok((
            HealthStatus::Failure,
            format!("unreachable: {}", unreachable.join(", ")),
        ));
    }
    let listed = names.join(", ");
    if !names.iter().any(|name| name == "cache") {
        return Ok((HealthStatus::Ok, listed));
    }
    let cache = laravel::config();
    let configured = config.anchor_cache_store.clone().filter(|name| !name.trim().is_empty());
    let store = configured.clone().unwrap_or_else(|| cache.cache.default.clone());
    let driver = cache
        .cache
        .stores
        .get(&store)
        .map_or_else(String::new, |store| store.driver().to_owned());
    Ok(match driver.as_str() {
        "memory" | "discard" => (
            HealthStatus::Failure,
            format!(
                "[cache] uses the [{store}] store, which lives in process memory: every process starts without the anchor"
            ),
        ),
        "database" if configured.is_none() => (
            HealthStatus::Failure,
            format!(
                "[cache] uses the [{store}] store in the database it protects: a restore or an attacker removes the anchor with the checkpoints"
            ),
        ),
        _ if configured.is_none() => (
            HealthStatus::Warning,
            format!(
                "[cache] uses the default cache store [{store}]: set SENTINEL_ANCHOR_CACHE_STORE to a store outside the protected database"
            ),
        ),
        _ => (HealthStatus::Ok, listed),
    })
}

async fn checkpoints(config: &SentinelConfig) -> Result<Verdict, SentinelError> {
    if !config.ledger.0 {
        return Ok((HealthStatus::Ok, "the ledger is off".to_owned()));
    }
    let seconds = config.backlog_warning_seconds;
    let now = clock::now();
    let threshold = now.checked_sub(SignedDuration::from_secs(seconds)).unwrap_or(now);
    let mut stale = 0;
    for connection in &config.ledger_connections {
        let connection = connection.as_deref().filter(|name| !name.trim().is_empty());
        let query = LedgerEntry::query()
            .filter(LedgerEntry::checkpoint_id.is_null())
            .filter(LedgerEntry::occurred_at.lt(threshold));
        stale += on_connection(connection, || query.count()).await?;
    }
    Ok(if stale == 0 {
        (HealthStatus::Ok, "no backlog".to_owned())
    } else {
        (
            HealthStatus::Warning,
            format!(
                "{stale} ledger entries are older than {seconds}s and not checkpointed \u{2014} is sentinel:checkpoint scheduled?"
            ),
        )
    })
}

fn schedule(config: &SentinelConfig) -> Verdict {
    if config.schedule.0 {
        return (HealthStatus::Ok, "auto (SENTINEL_SCHEDULE)".to_owned());
    }
    if !config.ledger.0 {
        return (HealthStatus::Ok, "manual; the ledger is off".to_owned());
    }
    (
        HealthStatus::Warning,
        "SENTINEL_SCHEDULE is off: schedule sentinel:checkpoint yourself, or the rollback window grows until you do"
            .to_owned(),
    )
}

#[derive(Debug, Clone, db::FromRow)]
struct Usage {
    ring: String,
    key_id: String,
}

async fn retired_keys(stores: &KeyStores) -> Result<Verdict, SentinelError> {
    let config = stores.config();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for connection in &config.ledger_connections {
        let connection = connection.as_deref().filter(|name| !name.trim().is_empty());
        let pairs = db::table("sentinel_seals").select(["ring", "key_id"]).distinct();
        for usage in on_connection(connection, || pairs.get::<Usage>()).await? {
            let state = if config.ring(&usage.ring).is_err() {
                Some("unknown")
            } else {
                match stores.find(&usage.ring, &usage.key_id).await? {
                    None => Some("unknown"),
                    Some(key) if key.status == KeyStatus::Revoked => Some("revoked"),
                    Some(key) if key.status == KeyStatus::Retired => Some("retired"),
                    Some(_) => None,
                }
            };
            let Some(state) = state else { continue };
            let ring = if identifiers::is_ring(&usage.ring) {
                usage.ring.as_str()
            } else {
                "(invalid)"
            };
            let seals = Seal::query()
                .filter(Seal::ring.eq(usage.ring.as_str()))
                .filter(Seal::key_id.eq(usage.key_id.as_str()));
            *counts.entry(format!("{state} keys in ring [{ring}]")).or_default() +=
                on_connection(connection, || seals.count()).await?;
        }
    }
    if counts.is_empty() {
        return Ok((HealthStatus::Ok, "every seal uses a usable key".to_owned()));
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(label, count)| format!("{count} seal(s) on {label}"))
        .collect();
    Ok((
        HealthStatus::Warning,
        format!(
            "{} \u{2014} re-seal them with `laravel sentinel:reseal --from-key=<kid>` (sentinel:key:list shows the keys)",
            parts.join(", ")
        ),
    ))
}

fn stores(config: &SentinelConfig) -> Verdict {
    let mut problems = Vec::new();
    if let Err(error) = crate::idempotency::store(config) {
        problems.push(format!("the idempotency store cannot be built: {}", describe(&error)));
    }
    if let Err(error) = crate::nonces::store(config) {
        problems.push(format!("the nonce store cannot be built: {}", describe(&error)));
    }
    if problems.is_empty() {
        (
            HealthStatus::Ok,
            format!(
                "{} (idempotency), {} (nonces)",
                config.idempotency_store.trim(),
                config.nonce_store.trim()
            ),
        )
    } else {
        (HealthStatus::Failure, problems.join(" "))
    }
}

async fn key_envelopes(stores: &KeyStores) -> Result<Verdict, SentinelError> {
    let config = stores.config();
    let rings: Vec<String> = config
        .rings
        .0
        .keys()
        .filter(|ring| uses_database(config, ring))
        .cloned()
        .collect();
    if rings.is_empty() {
        return Ok((HealthStatus::Ok, "no ring stores keys in the database".to_owned()));
    }
    let query = Key::query().filter(Key::ring.is_in(rings.clone()));
    let rows = on_connection(stores.connection().as_deref(), || query.get()).await?;
    let mut legacy: BTreeMap<String, u64> = BTreeMap::new();
    for row in rows {
        let version = envelope::open(&crate::stores::identity_of(&row), &row.envelope, false)
            .ok()
            .map(|(_, version)| version);
        if version == Some(envelope::LEGACY_VERSION) {
            *legacy.entry(row.ring.clone()).or_default() += 1;
        }
    }
    if legacy.is_empty() {
        return Ok((HealthStatus::Ok, "every database key binds its label".to_owned()));
    }
    let counts: Vec<String> = legacy
        .iter()
        .map(|(ring, count)| format!("{count} in ring [{ring}]"))
        .collect();
    let message = format!(
        "{} database key(s) use the legacy envelope ({}), which does not bind the label: {}",
        legacy.values().sum::<u64>(),
        envelope::LEGACY_VERSION,
        counts.join(", ")
    );
    Ok(if config.require_bound_label.0 {
        (
            HealthStatus::Failure,
            format!(
                "{message}; SENTINEL_REQUIRE_BOUND_LABEL is on, so they fail their integrity check \u{2014} turn it off, run `laravel sentinel:key:reseal`, then turn it back on"
            ),
        )
    } else {
        (
            HealthStatus::Warning,
            format!(
                "{message} \u{2014} run `laravel sentinel:key:reseal`, check the labels it prints, then set SENTINEL_REQUIRE_BOUND_LABEL=true"
            ),
        )
    })
}
