//! The `sentinel:*` console commands, with the PHP twin's names, arguments, options and lines.
//! `sentinel:install`, `sentinel:check` and `sentinel:inspect` are not ported (see the docs).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use laravel::console::{Console, command};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::SentinelConfig;
use crate::data::keys::{GenerateKey, ImportKey, RevokeKey, RotateKey};
use crate::data::seals::{BaselineOptions, Progress, PruneOptions, ResealOptions, ScanOptions};
use crate::enums::{Algorithm, HealthStatus, LedgerFindingKind, VerificationContext, VerificationStatus};
use crate::error::SentinelError;
use crate::seals::ledger::{AnchorPayload, LedgerVerifyOptions};
use crate::stores::ResealOutcome;
use crate::traits::sentinel;

/// The largest key file `sentinel:key:import` reads.
const MAX_KEY_FILE: u64 = 64 * 1024;

/// An integer option as PHP's `intOption` reads it: absent or blank is `None`; otherwise 1 to 18
/// plain digits within `minimum..=maximum`, else "The option [--name] must be an integer between
/// …" (exit 2, before any work).
fn int_option(name: &str, value: Option<&str>, minimum: u64, maximum: u64) -> Result<Option<usize>, String> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let number = (value.len() <= 18 && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse::<u64>().ok())
        .flatten()
        .filter(|number| (minimum..=maximum).contains(number))
        .and_then(|number| usize::try_from(number).ok());
    number
        .map(Some)
        .ok_or_else(|| format!("The option [--{name}] must be an integer between {minimum} and {maximum}."))
}

/// A string option as PHP reads it: blank is absent.
fn text(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn ring(value: Option<String>) -> String {
    text(value).unwrap_or_else(|| SentinelConfig::current().default_ring)
}

fn at(value: Option<String>) -> Result<Option<Timestamp>, String> {
    match text(value) {
        None => Ok(None),
        Some(value) => value
            .parse::<Timestamp>()
            .or_else(|_| format!("{value}Z").parse::<Timestamp>())
            .map(Some)
            .map_err(|_| format!("The time [{value}] is not valid; use ISO 8601.")),
    }
}

fn owner(kind: Option<String>, id: Option<String>) -> Option<ModelRef> {
    let (kind, id) = (text(kind)?, text(id)?);
    Some(match package_toolkit_for_rust_laravel::reference::parse_int_key(&id) {
        Some(id) => ModelRef::new(kind, id),
        None => ModelRef::new(kind, id),
    })
}

/// A package error is a line and exit code 1; a framework error stops the command.
/// Runs a bulk `work` under a spinner counting `rows` (PHP's `ShowsProgress`): only on an
/// interactive terminal, never with `--json`.
async fn tracked<T>(console: &mut Console, show: bool, rows: &Arc<AtomicU64>, work: impl Future<Output = T>) -> T {
    if !show || !console.is_interactive() {
        return work.await;
    }
    let Ok(mut spinner) = console.spinner("0 rows") else {
        return work.await;
    };
    let mut work = std::pin::pin!(work);
    let output = loop {
        match tokio::time::timeout(std::time::Duration::from_millis(200), &mut work).await {
            Ok(output) => break output,
            Err(_) => {
                spinner.message(format!("{} rows", rows.load(Ordering::Relaxed)));
            }
        }
    };
    let _ = spinner.finish(format!("{} rows", rows.load(Ordering::Relaxed)));
    output
}

/// A progress callback that keeps the rows processed in `rows`.
fn counting(rows: &Arc<AtomicU64>) -> Progress {
    let rows = Arc::clone(rows);
    Progress::new(move |processed| rows.store(processed, Ordering::Relaxed))
}

/// PHP's `VerifyCommand::failOn`: statuses and ledger finding kinds, comma-separated or repeated.
fn parse_fail_on(values: &[String]) -> Result<(Vec<VerificationStatus>, Vec<LedgerFindingKind>), String> {
    let mut statuses = Vec::new();
    let mut kinds = Vec::new();
    for name in values.iter().flat_map(|value| value.split(',')).map(str::trim) {
        if name.is_empty() {
            continue;
        }
        if let Some(status) = VerificationStatus::from_value(name) {
            statuses.push(status);
        } else if let Some(kind) = LedgerFindingKind::from_value(name) {
            kinds.push(kind);
        } else {
            let shown = if name.len() <= 64 && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
                name
            } else {
                "(invalid)"
            };
            return Err(format!(
                "The option [--fail-on] names an unknown status or ledger finding [{shown}]."
            ));
        }
    }
    Ok((statuses, kinds))
}

fn fail(console: &mut Console, error: SentinelError) -> laravel::Result<u8> {
    match error {
        SentinelError::Framework(error) => Err(laravel::Error::msg(error.to_string())),
        error => {
            console.error(error.to_string());
            Ok(1)
        }
    }
}

/// Checkpoint the ledger and publish the newest checkpoint to the anchors.
#[command("sentinel:checkpoint")]
pub async fn checkpoint(
    /// Ledger entries per checkpoint, 1–100000 (default: the `ledger_batch_size` setting).
    #[arg(long)]
    batch: Option<String>,
    /// Connections to checkpoint (default: `ledger_connections`).
    #[arg(long)]
    connection: Vec<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let batch = match int_option("batch", batch.as_deref(), 1, 100_000) {
        Ok(batch) => batch,
        Err(message) => {
            console.error(message);
            return Ok(2);
        }
    };
    let connections: Vec<Option<String>> = if connection.is_empty() {
        SentinelConfig::current().ledger_connections
    } else {
        connection.into_iter().map(Some).collect()
    };
    let mut code = 0;
    for connection in connections {
        let connection = connection.filter(|name| !name.trim().is_empty());
        let console = &mut *console;
        code = code.max(
            crate::support::on_connection(connection.as_deref(), move || checkpoint_connection(batch, console)).await?,
        );
    }
    Ok(code)
}

async fn checkpoint_connection(batch: Option<usize>, console: &mut Console) -> laravel::Result<u8> {
    let api = sentinel().await?;
    let name = crate::seals::ledger::connection_name();
    let mut made = 0;
    loop {
        match api.checkpoint(batch).await {
            Ok(Some(result)) => {
                made += 1;
                console.info(format!(
                    "[{name}] checkpoint #{} over {} entries (root {}).",
                    result.seq, result.entries, result.root
                ));
                for publication in result.anchors.iter().filter(|publication| !publication.published) {
                    console.warn(format!(
                        "Anchor [{}] did not take the checkpoint: {}",
                        publication.anchor,
                        publication.error.clone().unwrap_or_default()
                    ));
                }
            }
            Ok(None) => break,
            Err(SentinelError::CheckpointConflict(_)) => {
                console.warn(format!("Another checkpoint run holds [{name}]; skipped."));
                return Ok(0);
            }
            Err(error) => {
                console.error(format!("[{name}] {error}"));
                return Ok(1);
            }
        }
    }
    if made == 0 {
        console.info(format!("[{name}] nothing to checkpoint."));
    }
    Ok(0)
}

/// Verify every sealed model, and the ledger.
#[command("sentinel:verify")]
#[allow(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::too_many_lines
)] // the PHP twin's options
pub async fn verify(
    /// Morph types (none: every registered sealable model).
    models: Vec<String>,
    /// Only this seal.
    #[arg(long)]
    seal: Option<String>,
    /// Rows per chunk, 1–100000 (default 500).
    #[arg(long)]
    chunk: Option<String>,
    /// At most this many rows in total.
    #[arg(long)]
    limit: Option<String>,
    /// Also verify checkpoints, anchors and every entity's ledger head.
    #[arg(long)]
    ledger: bool,
    /// The JSON payload of a write-only (log) anchor to compare.
    #[arg(long)]
    anchor: Option<String>,
    /// Check that every sealed column exists before scanning.
    #[arg(long)]
    check_schema: bool,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Statuses or ledger findings that fail the run (default: every failure and violation).
    #[arg(long)]
    fail_on: Vec<String>,
    /// List at most this many findings, 0–1000000 (default 1000).
    #[arg(long)]
    max_findings: Option<String>,
    /// Exit 0 (with a warning) when there is nothing to scan.
    #[arg(long)]
    allow_empty: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let (statuses, kinds) = match parse_fail_on(&fail_on) {
        Ok(fail_on) => fail_on,
        Err(message) => {
            console.error(message);
            return Ok(2);
        }
    };
    let numbers = int_option("chunk", chunk.as_deref(), 1, 100_000).and_then(|chunk| {
        Ok((
            chunk.unwrap_or(500),
            int_option("limit", limit.as_deref(), 1, i64::MAX.unsigned_abs())?,
            int_option("max-findings", max_findings.as_deref(), 0, 1_000_000)?.unwrap_or(1000),
        ))
    });
    let (chunk, limit, max_findings) = match numbers {
        Ok(numbers) => numbers,
        Err(message) => {
            console.error(message);
            return Ok(2);
        }
    };
    let api = sentinel().await?;
    let models = if models.is_empty() { api.sealables() } else { models };
    if models.is_empty() && !ledger {
        if allow_empty {
            console.warn("No models to scan: register sealable models at boot.");
            return Ok(0);
        }
        console.error("Nothing to verify: register sealable models at boot (--allow-empty accepts an empty run).");
        return Ok(1);
    }
    let manual_anchor = match text(anchor).map(|json| AnchorPayload::decode(&json)).transpose() {
        Ok(anchor) => anchor,
        Err(error) => return fail(console, error),
    };
    let mut failed = false;
    let mut reports = Vec::new();
    for model in &models {
        let mut options = ScanOptions::new(model.as_str());
        options.seal.clone_from(&seal);
        options.chunk = chunk;
        options.limit = limit;
        options.max_findings = max_findings;
        options.check_schema = check_schema;
        let rows = Arc::new(AtomicU64::new(0));
        options.progress = Some(counting(&rows));
        let report = match tracked(console, !json, &rows, api.scan(options)).await {
            Ok(report) => report,
            Err(error) => return fail(console, error),
        };
        failed |= report.has_findings(&statuses);
        reports.push((model.clone(), report));
    }
    let ledger_report = if ledger {
        let options = LedgerVerifyOptions {
            manual_anchor,
            ..LedgerVerifyOptions::default()
        };
        match api.verify_ledger(options).await {
            Ok(report) => {
                failed |= report
                    .findings
                    .iter()
                    .any(|finding| finding.kind.is_violation() || kinds.contains(&finding.kind));
                Some(report)
            }
            Err(error) => return fail(console, error),
        }
    } else {
        None
    };
    if json {
        let scans: Vec<serde_json::Value> = reports
            .iter()
            .map(|(model, report)| serde_json::json!({ "model": model, "report": report }))
            .collect();
        console.line(serde_json::json!({ "models": scans, "ledger": ledger_report }).to_string());
        return Ok(u8::from(failed));
    }
    for (model, report) in &reports {
        console.line(format!("[{model}] {} verdicts", report.scanned));
        for count in &report.counts {
            console.line(format!("  {:<22} {}", count.status.as_str(), count.count));
        }
        for finding in &report.findings {
            console.line(format!(
                "  {}#{} [{}] {}{}",
                finding.sealable_type,
                finding.sealable_id,
                finding.seal,
                finding.status,
                finding.reason.as_ref().map_or_default(|reason| format!(" ({reason})"))
            ));
        }
        if report.truncated {
            console.warn("More findings exist than --max-findings lists.");
        }
    }
    if let Some(report) = &ledger_report {
        if SentinelConfig::current().anchor_names().is_empty() {
            console.warn("No anchor is configured: a rollback of the whole database is undetectable.");
        }
        for finding in &report.findings {
            console.line(format!("  {} {}", finding.kind, finding.detail));
        }
        if report.clean() {
            console.info("The ledger is intact.");
        } else {
            console.error("The ledger has integrity violations.");
        }
    }
    if !failed {
        console.info("Every sealed model is intact.");
    }
    Ok(u8::from(failed))
}

/// Prune expired idempotency keys and nonces.
#[command("sentinel:prune")]
pub async fn prune(
    /// Only expired idempotency keys.
    #[arg(long)]
    idempotency: bool,
    /// Only expired nonces.
    #[arg(long)]
    nonces: bool,
    /// Count, delete nothing.
    #[arg(long)]
    dry_run: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let both = !idempotency && !nonces;
    let options = PruneOptions {
        idempotency: both || idempotency,
        nonces: both || nonces,
        dry_run,
    };
    match sentinel().await?.prune(options).await {
        Ok(result) => {
            let verb = if dry_run { "Would prune" } else { "Pruned" };
            console.info(format!(
                "{verb} {} idempotency key(s) and {} nonce(s).",
                result.idempotency_keys, result.nonces
            ));
            Ok(0)
        }
        Err(error) => fail(console, error),
    }
}

/// Generate a key.
#[command("sentinel:key:generate")]
#[allow(clippy::too_many_arguments)] // the PHP twin's options
pub async fn key_generate(
    /// The key ring (default: `SENTINEL_DEFAULT_RING`).
    #[arg(long)]
    ring: Option<String>,
    /// The algorithm.
    #[arg(long, default_value = "hmac-sha256")]
    algorithm: String,
    /// The key id (default: `<ring>-<Ymd>-<random>`).
    #[arg(long)]
    kid: Option<String>,
    /// Store the key, encrypted, in `sentinel_keys` instead of printing environment lines.
    #[arg(long)]
    database: bool,
    /// When a database key starts signing.
    #[arg(long)]
    activate_at: Option<String>,
    /// The owner's morph type.
    #[arg(long)]
    owner_type: Option<String>,
    /// The owner's key.
    #[arg(long)]
    owner_id: Option<String>,
    /// A short label.
    #[arg(long)]
    label: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(algorithm) = Algorithm::from_value(&algorithm) else {
        console.error(
            "Unknown --algorithm. Use hmac-sha256, hmac-sha384, hmac-sha512, ed25519, ecdsa-p256-sha256 or ecdsa-p384-sha384.",
        );
        return Ok(1);
    };
    let ring = self::ring(ring);
    let starts = match at(activate_at) {
        Ok(at) => at,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let mut request = GenerateKey::new(ring.as_str(), algorithm);
    request.key_id = text(kid);
    request.activates_at = starts;
    request.owner = owner(owner_type, owner_id);
    request.label = text(label);
    if !database {
        request = request.for_config();
    }
    let key = match sentinel().await?.generate_key(request).await {
        Ok(key) => key,
        Err(error) => return fail(console, error),
    };
    if let Some(env) = &key.env {
        console.warn("Treat these lines as secrets: add them to the environment — never commit or log them.");
        for line in env.lines() {
            console.line(line);
        }
        return Ok(0);
    }
    console.info(format!("Stored key [{ring}:{}] ({algorithm}).", key.key.key_id));
    if let Some(public) = &key.public {
        console.line(format!("Public key: {public}"));
    }
    Ok(0)
}

/// Import a key (a partner's public key, or a shared secret).
#[command("sentinel:key:import")]
#[allow(clippy::too_many_arguments)] // the PHP twin's options
pub async fn key_import(
    /// The key id to store the key under.
    kid: String,
    /// The key ring (default: `SENTINEL_DEFAULT_RING`).
    #[arg(long)]
    ring: Option<String>,
    /// The algorithm (required).
    #[arg(long)]
    algorithm: Option<String>,
    /// The key may sign.
    #[arg(long)]
    signing: bool,
    /// A file holding the material: PEM, or `base64:…`.
    #[arg(long)]
    file: Option<String>,
    /// When the key becomes usable.
    #[arg(long)]
    activate_at: Option<String>,
    /// The owner's morph type.
    #[arg(long)]
    owner_type: Option<String>,
    /// The owner's key.
    #[arg(long)]
    owner_id: Option<String>,
    /// A short label.
    #[arg(long)]
    label: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(algorithm) = algorithm.as_deref().and_then(Algorithm::from_value) else {
        console.error(
            "A valid --algorithm is required: hmac-sha256, hmac-sha384, hmac-sha512, ed25519, ecdsa-p256-sha256 or ecdsa-p384-sha384.",
        );
        return Ok(1);
    };
    let Some(file) = text(file) else {
        console.error("Pass the material with --file (PEM or base64:…); it is never read from an argument.");
        return Ok(1);
    };
    let material = match tokio::fs::metadata(&file).await {
        Ok(metadata) if metadata.len() > 0 && metadata.len() <= MAX_KEY_FILE => {
            tokio::fs::read_to_string(&file).await.ok()
        }
        _ => None,
    };
    let Some(material) = material.filter(|material| !material.trim().is_empty()) else {
        console.error("The --file is missing, unreadable, empty or larger than 64 KB.");
        return Ok(1);
    };
    let starts = match at(activate_at) {
        Ok(at) => at,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let ring = self::ring(ring);
    let mut request = ImportKey::new(ring.as_str(), kid, algorithm, material.trim());
    request.signing = signing;
    request.activates_at = starts;
    request.owner = owner(owner_type, owner_id);
    request.label = text(label);
    match sentinel().await?.import_key(request).await {
        Ok(key) => {
            console.info(format!(
                "Imported key [{}:{}] ({}).",
                key.ring, key.key_id, key.algorithm
            ));
            Ok(0)
        }
        Err(error) => fail(console, error),
    }
}

/// List Sentinel keys (never their material).
#[command("sentinel:key:list")]
pub async fn key_list(
    /// Only this ring.
    #[arg(long)]
    ring: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let keys = match sentinel().await?.list_keys(text(ring).as_deref()).await {
        Ok(keys) => keys,
        Err(error) => return fail(console, error),
    };
    for key in keys {
        console.line(format!(
            "{}:{}  {}  {}  {}{}",
            key.ring,
            key.key_id,
            key.algorithm,
            key.status,
            key.driver,
            key.label.map_or_default(|label| format!("  {label}"))
        ));
    }
    Ok(0)
}

/// Rotate a ring to a new signing key.
#[command("sentinel:key:rotate")]
pub async fn key_rotate(
    /// The key ring (default: `SENTINEL_DEFAULT_RING`).
    #[arg(long)]
    ring: Option<String>,
    /// The new key's algorithm (default: the current key's).
    #[arg(long)]
    algorithm: Option<String>,
    /// When the new database key starts signing.
    #[arg(long)]
    activate_at: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let mut request = RotateKey::new(self::ring(ring));
    if let Some(algorithm) = text(algorithm) {
        let Some(algorithm) = Algorithm::from_value(&algorithm) else {
            console.error("Unknown --algorithm.");
            return Ok(1);
        };
        request.algorithm = Some(algorithm);
    }
    request.activates_at = match at(activate_at) {
        Ok(at) => at,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let result = match sentinel().await?.rotate_key(request).await {
        Ok(result) => result,
        Err(error) => return fail(console, error),
    };
    console.info(format!(
        "New signing key [{}:{}] ({}).",
        result.current.ring, result.current.key_id, result.current.algorithm
    ));
    if let Some(previous) = &result.previous {
        console.line(format!("Previous key [{}] is now verify-only.", previous.key_id));
    }
    if let Some(env) = &result.env {
        console.warn("Treat these lines as secrets: replace the environment values — never commit or log them.");
        for line in env.lines() {
            console.line(line);
        }
    }
    Ok(0)
}

/// Revoke a key.
#[command("sentinel:key:revoke")]
pub async fn key_revoke(
    /// The key id.
    kid: String,
    /// The key ring (default: `SENTINEL_DEFAULT_RING`).
    #[arg(long)]
    ring: Option<String>,
    /// Why the key is revoked (required).
    #[arg(long)]
    reason: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(reason) = text(reason) else {
        console.error("A --reason is required.");
        return Ok(1);
    };
    let ring = self::ring(ring);
    match sentinel()
        .await?
        .revoke_key(RevokeKey::new(ring.as_str(), kid.as_str(), reason))
        .await
    {
        Ok(_) => {
            console.info(format!("Revoked key [{ring}:{kid}]."));
            Ok(0)
        }
        Err(error) => fail(console, error),
    }
}

/// Retire a key (it still verifies history).
#[command("sentinel:key:retire")]
pub async fn key_retire(
    /// The key id.
    kid: String,
    /// The key ring (default: `SENTINEL_DEFAULT_RING`).
    #[arg(long)]
    ring: Option<String>,
    /// Retire even if seals still use the key.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let ring = self::ring(ring);
    if !force {
        let in_use = laravel::db::table("sentinel_seals")
            .filter(laravel::db::col("ring").eq(ring.as_str()))
            .filter(laravel::db::col("key_id").eq(kid.as_str()))
            .count()
            .await?;
        if in_use > 0 {
            console.error(format!(
                "{in_use} seal(s) still use key [{ring}:{kid}]; re-seal them first (sentinel:reseal --from-key={kid}) or pass --force."
            ));
            return Ok(1);
        }
    }
    match sentinel().await?.retire_key(&ring, &kid).await {
        Ok(_) => {
            console.info(format!("Retired key [{ring}:{kid}]."));
            Ok(0)
        }
        Err(error) => fail(console, error),
    }
}

/// Re-seal stored key envelopes under the current `APP_KEY`.
#[command("sentinel:key:reseal")]
pub async fn key_reseal(
    /// Only this ring.
    #[arg(long)]
    ring: Option<String>,
    /// Print what would be re-sealed, write nothing.
    #[arg(long)]
    dry_run: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let results = match sentinel()
        .await?
        .reseal_key_envelopes(text(ring).as_deref(), dry_run)
        .await
    {
        Ok(results) => results,
        Err(error) => return fail(console, error),
    };
    let count = |outcome: ResealOutcome| results.iter().filter(|result| result.outcome == outcome).count();
    let (resealed, refused, failed) = (
        count(ResealOutcome::Resealed),
        count(ResealOutcome::Refused),
        count(ResealOutcome::Failed),
    );
    console.info(if dry_run {
        format!("{resealed} key(s) would be re-sealed.")
    } else {
        format!("Re-sealed {resealed} key(s).")
    });
    if failed > 0 {
        console.error(format!(
            "{failed} key(s) fail their integrity check and were not re-sealed — find out why before setting SENTINEL_REQUIRE_BOUND_LABEL=true."
        ));
    }
    if refused > 0 {
        console.error(format!(
            "{refused} legacy key(s) were refused: SENTINEL_REQUIRE_BOUND_LABEL is on. Turn it off, run sentinel:key:reseal again, then turn it back on."
        ));
    }
    Ok(u8::from(failed > 0 || refused > 0))
}

/// Re-seal every row of a sealable model.
#[command("sentinel:reseal")]
#[allow(clippy::too_many_arguments)] // the PHP twin's options
pub async fn reseal(
    /// The morph type.
    model: String,
    /// Only this seal.
    #[arg(long)]
    seal: Option<String>,
    /// Only rows sealed by this key id.
    #[arg(long)]
    from_key: Option<String>,
    /// Only rows whose seal definition changed.
    #[arg(long)]
    only_outdated: bool,
    /// Only rows of an older canonical format.
    #[arg(long)]
    upgrade_format: bool,
    /// Rows per chunk, 1–100000 (default 500).
    #[arg(long)]
    chunk: Option<String>,
    /// Count, write nothing.
    #[arg(long)]
    dry_run: bool,
    /// A reason: acknowledge rows that are not intact instead of skipping them.
    #[arg(long)]
    acknowledge: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let chunk = match int_option("chunk", chunk.as_deref(), 1, 100_000) {
        Ok(chunk) => chunk.unwrap_or(500),
        Err(message) => {
            console.error(message);
            return Ok(2);
        }
    };
    let mut options = ResealOptions::new(model);
    options.upgrade_format = upgrade_format;
    let rows = Arc::new(AtomicU64::new(0));
    options.progress = Some(counting(&rows));
    options.seal = text(seal);
    options.from_key_id = text(from_key);
    options.only_outdated = only_outdated;
    options.chunk = chunk;
    options.dry_run = dry_run;
    options.acknowledge_reason = text(acknowledge);
    let report = match tracked(console, true, &rows, sentinel().await?.reseal(options)).await {
        Ok(report) => report,
        Err(error) => return fail(console, error),
    };
    console.info(format!(
        "{}{} re-sealed, {} acknowledged, {} skipped, {} failed.",
        if dry_run { "(dry run) " } else { "" },
        report.resealed,
        report.acknowledged,
        report.skipped,
        report.failed
    ));
    for result in &report.skipped_results {
        console.line(format!(
            "  {}#{} [{}] {}",
            result.sealable_type, result.sealable_id, result.seal, result.status
        ));
    }
    Ok(u8::from(report.failed > 0))
}

/// Seal every row of a sealable model that has no seal yet (a baseline).
#[command("sentinel:seal-missing")]
pub async fn seal_missing(
    /// The morph type.
    model: String,
    /// Only this seal.
    #[arg(long)]
    seal: Option<String>,
    /// Why these rows are trusted (required, recorded in the ledger).
    #[arg(long)]
    reason: Option<String>,
    /// Rows per chunk, 1–100000 (default 500).
    #[arg(long)]
    chunk: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(reason) = text(reason) else {
        console.error("A --reason is required: it is recorded in the ledger with every baseline seal.");
        return Ok(1);
    };
    let chunk = match int_option("chunk", chunk.as_deref(), 1, 100_000) {
        Ok(chunk) => chunk.unwrap_or(500),
        Err(message) => {
            console.error(message);
            return Ok(2);
        }
    };
    let mut options = BaselineOptions::new(model, reason);
    options.seal = text(seal);
    options.chunk = chunk;
    let report = match sentinel().await?.seal_missing(options).await {
        Ok(report) => report,
        Err(error) => return fail(console, error),
    };
    console.info(format!(
        "{} sealed, {} skipped, {} failed.",
        report.resealed, report.skipped, report.failed
    ));
    for result in &report.skipped_results {
        let tampered = result.status != VerificationStatus::Intact;
        console.line(format!(
            "  {}#{} [{}] {}{}",
            result.sealable_type,
            result.sealable_id,
            result.seal,
            result.status,
            if tampered { " (has ledger history)" } else { "" }
        ));
    }
    Ok(u8::from(report.failed > 0))
}

/// Check the Sentinel installation: keys, tables, models, anchors, schedule.
#[command("sentinel:check")]
pub async fn check(
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Warnings fail the run too.
    #[arg(long)]
    strict: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let report = match sentinel().await?.check().await {
        Ok(report) => report,
        Err(error) => return fail(console, error),
    };
    let failed = report.failed() || (strict && !report.warnings().is_empty());
    if json {
        console.line(report.to_json(strict));
        return Ok(u8::from(failed));
    }
    for check in &report.checks {
        let mark = match check.status {
            HealthStatus::Ok => "✔",
            HealthStatus::Warning => "!",
            HealthStatus::Failure => "✘",
        };
        console.line(format!("{mark} {}  {}", check.name, check.message));
    }
    console.new_line();
    if report.failed() {
        console.error("Sentinel is not set up correctly.");
    } else if report.warnings().is_empty() {
        console.info("Sentinel is set up correctly.");
    } else {
        console.warn("Sentinel works, with warnings.");
    }
    Ok(u8::from(failed))
}

/// The model the next steps of `sentinel:install` show.
const SNIPPET: &[&str] = &[
    "use laravel::prelude::*;",
    "use sentinel_for_rust_laravel::{Sealable, Seals};",
    "",
    "#[model]",
    "pub struct Invoice { /* … */ }",
    "",
    "impl Sealable for Invoice {",
    "    fn seals(seals: &mut Seals<Self>) {",
    "        seals.seal(\"financial\").attributes(&[\"customer_id\", \"currency\", \"amount\", \"status\"]);",
    "    }",
    "}",
];

/// Install Sentinel: show the key types, generate a key, print the next steps.
#[command("sentinel:install")]
pub async fn install(console: &mut Console) -> laravel::Result<u8> {
    // The migrations ship with the crate (SENTINEL_RUN_MIGRATIONS): there is nothing to publish.
    let config = SentinelConfig::current();
    console.line(format!("key_type (sealed models)  {}", config.key_type));
    console.line(format!(
        "actor_key_type (actors, key owners)  {}",
        config.actor_key_type
    ));
    console.warn("Both must be bigint: the Rust twin seals integer-keyed models only.");
    console.new_line();
    let code = install_key(&config, console).await?;
    console.new_line();
    console.info("Next steps");
    console.line("  1. laravel migrate");
    console.line("  2. Seal a model:");
    console.new_line();
    for line in SNIPPET {
        console.line(if line.is_empty() {
            String::new()
        } else {
            format!("     {line}")
        });
    }
    console.new_line();
    console.line("  3. laravel sentinel:seal-missing invoice --reason=\"Initial baseline\"");
    console.line("  4. laravel sentinel:check");
    Ok(code)
}

/// Generates the default ring's key when it has none, with the ring's own algorithm: environment
/// lines for a config ring, a hint for a database ring (its table may not exist yet).
async fn install_key(config: &SentinelConfig, console: &mut Console) -> laravel::Result<u8> {
    let ring = config.default_ring.clone();
    let settings = match config.validate().and_then(|()| config.ring(&ring).cloned()) {
        Ok(settings) => settings,
        Err(error) => {
            console.warn(format!("The key configuration is not valid yet: {error}"));
            return Ok(0);
        }
    };
    if settings.driver == "database" {
        console.warn("After migrating, generate the default ring's key: laravel sentinel:key:generate --database");
        return Ok(0);
    }
    match crate::stores::KeyStores::new(config.clone()).signing_key(&ring).await {
        Ok(_) => {
            console.info(format!("The default ring [{ring}] already has a signing key."));
            return Ok(0);
        }
        Err(SentinelError::NoSigningKey(_)) => {}
        Err(_) => {
            console.warn("After migrating, generate the default ring's key: laravel sentinel:key:generate");
            return Ok(0);
        }
    }
    console.info(format!(
        "A key for the default ring [{ring}] — add these lines to your environment:"
    ));
    let request = GenerateKey::new(ring.as_str(), settings.algorithm).for_config();
    match sentinel().await?.generate_key(request).await {
        Ok(key) => {
            console.warn("Treat these lines as secrets: add them to the environment — never commit or log them.");
            for line in key.env.as_deref().unwrap_or_default().lines() {
                console.line(line);
            }
            Ok(0)
        }
        Err(error) => fail(console, error),
    }
}

/// One ledger line of `sentinel:inspect` (PHP's `InspectCommand::history`).
fn history(entry: &crate::seals::ledger::LedgerRecord) -> String {
    let event = entry.event.map_or("unknown", |event| event.as_str());
    let was = entry
        .previous_status
        .map_or_else(String::new, |status| format!("  was {status}"));
    let reason = entry
        .reason
        .as_ref()
        .map_or_else(String::new, |reason| format!("  reason: {reason}"));
    format!(
        "  v{}  {event}  {}  {}:{}{was}{reason}",
        entry.version,
        iso(Some(entry.occurred_at)),
        entry.ring,
        entry.key_id
    )
}

fn iso(at: Option<Timestamp>) -> String {
    at.map_or_else(|| "—".to_owned(), crate::support::clock::iso)
}

/// Inspect the seals of one row.
#[command("sentinel:inspect")]
pub async fn inspect(
    /// The model's morph type.
    model: String,
    /// The row's key.
    id: String,
    /// Only this seal.
    #[arg(long)]
    seal: Option<String>,
    /// Print the canonical values (DANGEROUS: may print personal data).
    #[arg(long)]
    show_values: bool,
    /// Check that every sealed column exists.
    #[arg(long)]
    check_schema: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    match inspect_row(&model, &id, text(seal), show_values, check_schema, console).await {
        Ok(intact) => Ok(u8::from(!intact)),
        Err(SentinelError::Framework(error)) => Err(laravel::Error::msg(error.to_string())),
        Err(error) => {
            console.error(error.to_string());
            Ok(2)
        }
    }
}

async fn inspect_row(
    model: &str,
    id: &str,
    seal: Option<String>,
    show_values: bool,
    check_schema: bool,
    console: &mut Console,
) -> Result<bool, SentinelError> {
    let ops = crate::manager::sealables::require(model)?;
    let config = SentinelConfig::current();
    let inspection = (ops.inspect)(&config)?;
    let Some(key) = package_toolkit_for_rust_laravel::reference::parse_int_key(id) else {
        console.error(format!("[{model}] has no row [{id}]."));
        return Ok(false);
    };
    let schema = if check_schema {
        (ops.schema)(config.clone()).await?
    } else {
        Vec::new()
    };
    // The row can't load while its table lacks a column the model reads.
    if let Some((seal, columns)) = schema.iter().find(|(_, columns)| !columns.is_empty()) {
        console.line(format!("Schema  MISSING: {}", columns.join(", ")));
        return Err(SentinelError::InvalidSealDefinition(format!(
            "Seal [{seal}] of [{model}] covers the column [{}], which its table does not have.",
            columns[0]
        )));
    }
    let api = sentinel().await?;
    let target = ModelRef::new(model, key);
    if !(ops.exists)(key).await? {
        console.error(format!("[{model}] has no row [{id}]."));
        return Ok(false);
    }
    let names: Vec<String> = match seal {
        Some(seal) => {
            if !inspection.seals.iter().any(|known| known.name == seal) {
                return Err(SentinelError::InvalidSealDefinition(format!(
                    "[{model}] declares no seal [{seal}]."
                )));
            }
            vec![seal]
        }
        None => inspection.seals.iter().map(|seal| seal.name.clone()).collect(),
    };
    let mut intact = true;
    for name in names {
        let Some(seal) = inspection.seals.iter().find(|seal| seal.name == name) else {
            continue;
        };
        console.new_line();
        console.info(format!("Seal [{name}] of [{model}:{key}]"));
        if check_schema {
            console.line("Schema  every sealed column exists");
        }
        let record = api.current_seal(&target, Some(&name)).await?;
        let result = api
            .verify_in(VerificationContext::Command, &target, Some(&name))
            .await?;
        let reason = result
            .reason
            .as_ref()
            .map_or_else(String::new, |reason| format!(" ({reason})"));
        console.line(format!("Status  {}{reason}", result.status));
        let changed = match &result.changed_attributes {
            None => "unknown".to_owned(),
            Some(changed) if changed.is_empty() => "none".to_owned(),
            Some(changed) => changed.join(", "),
        };
        console.line(format!("Changed attributes  {changed}"));
        let stored = record.map_or_else(
            || "none".to_owned(),
            |record| {
                format!(
                    "v{} · {}:{} · {} · {}",
                    record.version,
                    record.ring,
                    record.key_id,
                    record.algorithm,
                    iso(Some(record.sealed_at))
                )
            },
        );
        console.line(format!("Stored seal  {stored}"));
        console.line(format!(
            "Ring / algorithms  {} · {}",
            seal.ring,
            seal.algorithms.join(", ")
        ));
        console.line(format!("Manifest  {}", seal.manifest.join(", ")));
        if show_values {
            console.warn("Printing canonical values — they may contain personal data.");
            for (field, value) in api.inspect_values(&target, Some(&name)).await?.unwrap_or_default() {
                console.line(format!("{field}  {value}"));
            }
        } else {
            console.line("Values  redacted (--show-values prints them)");
        }
        for entry in api.ledger_history(&target, Some(&name), 10).await? {
            console.line(history(&entry));
        }
        intact &= result.is_intact();
    }
    Ok(intact)
}
