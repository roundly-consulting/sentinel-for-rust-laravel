//! The seal engine: building documents from a row, sealing, tombstones and verification (PHP's
//! `Engine\{DocumentBuilder, Sealer, Verifier, Persister}`). Rows are always read back from the
//! database, so a write made outside the application shows up exactly as PHP reports it.

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, constant_time_equals};
use laravel::db::{self, Value, values};
use laravel::model::Model;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use super::ledger;
use super::ledger::RawEntry;
use super::{Compiled, Field, SealResult, Sealable, VerificationResult};
use crate::canonical::{self, Jv, Raw, SealMessage, SealType};
use crate::config::SentinelConfig;
use crate::enums::{
    Algorithm, KeyStatus, Purpose, SealEvent, TamperedWritePolicy, VerificationContext, VerificationStatus,
};
use crate::error::CanonicalError;
use crate::error::SentinelError;
use crate::events::{ModelSealed, SealRemoved, TamperDetected, fire};
use crate::key_types::HostKey;
use crate::keys::{SealingKey, signers};
use crate::models::Seal;
use crate::stores::KeyStores;
use crate::support::{actor_key, clock};

/// A column value as the canonical normalizer reads it.
pub(crate) fn raw(value: Value<'_>) -> Raw {
    match value {
        Value::Boolean(Some(flag)) => Raw::Bool(flag),
        Value::SmallInteger(Some(number)) => Raw::Int(i64::from(number)),
        Value::Integer(Some(number)) => Raw::Int(i64::from(number)),
        Value::BigInteger(Some(number)) => Raw::Int(number),
        Value::UnsignedInteger(Some(number)) => {
            i64::try_from(number).map_or_else(|_| Raw::Str(number.to_string()), Raw::Int)
        }
        Value::Real(Some(number)) => Raw::Float(f64::from(number)),
        Value::Double(Some(number)) => Raw::Float(number),
        Value::Text(Some(text)) => Raw::Str(text.into_owned()),
        Value::Binary(Some(bytes)) => Raw::Bytes(bytes.into_owned()),
        Value::Date(Some(date)) => Raw::Str(date.to_string()),
        Value::Time(Some(time)) => Raw::Str(time.to_string()),
        Value::DateTime(Some(at)) => laravel::time::tz::TimeZone::UTC
            .to_ambiguous_timestamp(at)
            .compatible()
            .map_or_else(|_| Raw::Str(at.to_string()), Raw::Time),
        Value::Timestamp(Some(at)) => Raw::Time(at),
        Value::Decimal(Some(decimal)) => Raw::Str(decimal.to_string()),
        Value::Json(Some(json)) => {
            serde_json::to_value(&json).map_or(Raw::Null, |json| Raw::Json(Jv::from_json(&json)))
        }
        Value::Uuid(Some(uuid)) => Raw::Str(uuid.to_string()),
        Value::Ulid(Some(ulid)) => Raw::Str(ulid.to_string()),
        _ => Raw::Null,
    }
}

/// The value of `column` of `model`, or `None` when the model has no such column.
pub(crate) fn column<M: Model>(model: &M, column: &str) -> Option<Raw> {
    M::META
        .columns
        .iter()
        .find(|field| field.name == column)
        .map(|field| raw((field.value)(model)))
}

/// The model's key as this build stores it ([`HostKey`]).
pub(crate) fn key_of<M: Model>(model: &M) -> Result<HostKey, SentinelError> {
    let key = match column(model, M::META.key.name()) {
        Some(Raw::Int(id)) => RefKey::Int(id),
        Some(Raw::Str(id)) => RefKey::String(id),
        _ => return Err(not_persisted::<M>("sealed")),
    };
    crate::support::host_key(&ModelRef::new(M::META.morph, key))
}

pub(crate) fn not_persisted<M: Model>(action: &'static str) -> SentinelError {
    SentinelError::NotPersisted {
        kind: M::META.morph.to_owned(),
        action,
    }
}

/// The model's row as stored now (optionally locked).
pub(crate) async fn reload<M: Sealable>(id: HostKey, lock: bool) -> Result<Option<M>, SentinelError> {
    let mut query = db::table(M::META.table).filter(db::col(M::META.key.name()).eq(id));
    if let Some(connection) = M::META.connection {
        query = query.connection(connection);
    }
    let query = if lock { query.lock_for_update() } else { query };
    Ok(query.first::<M>().await?)
}

fn context(config: &SentinelConfig) -> String {
    config.context.clone()
}

/// The canonical document of `model` for `seal`.
#[allow(clippy::too_many_arguments)] // the document's members, as PHP's DocumentBuilder takes them
pub(crate) fn build<M: Sealable>(
    config: &SentinelConfig,
    model: &M,
    id: HostKey,
    seal: &Compiled<M>,
    fields: &[Field<M>],
    key: (&str, &str, Algorithm),
    version: i64,
    previous: Option<String>,
    at: Timestamp,
) -> Result<SealMessage, CanonicalError> {
    let mut values = Vec::with_capacity(fields.len());
    for field in fields {
        let value = match (&field.resolver, &field.column) {
            (Some(resolver), _) => resolver(model),
            (None, Some(name)) => column(model, name).unwrap_or(Raw::Null),
            (None, None) => Raw::Null,
        };
        values.push(canonical::normalize(&field.name, field.kind, &value)?);
    }
    Ok(SealMessage {
        context: context(config),
        kind: M::META.morph.to_owned(),
        table: M::META.table.to_owned(),
        id: id.to_string(),
        scope: seal.scope.and_then(|scope| scope(model)).unwrap_or_default(),
        seal: seal.name.clone(),
        version: u64::try_from(version).unwrap_or_default(),
        previous,
        ring: key.0.to_owned(),
        key_id: key.1.to_owned(),
        algorithm: key.2,
        at,
        fields: values,
    })
}

fn seals_query(kind: &str, id: HostKey, seal: &str) -> db::Builder<Seal> {
    Seal::query()
        .filter(Seal::sealable_type.eq(kind))
        .filter(Seal::sealable_id.eq(id))
        .filter(Seal::seal.eq(seal))
}

pub(crate) async fn seal_row(kind: &str, id: HostKey, seal: &str, lock: bool) -> Result<Option<Seal>, SentinelError> {
    let query = seals_query(kind, id, seal);
    let query = if lock { query.lock_for_update() } else { query };
    Ok(query.first().await?)
}

/// The newest ledger entry of the seal, when the ledger is on.
pub(crate) async fn head(
    config: &SentinelConfig,
    kind: &str,
    id: HostKey,
    seal: &str,
) -> Result<Option<RawEntry>, SentinelError> {
    if !config.ledger.0 {
        return Ok(None);
    }
    ledger::head(kind, id, seal).await
}

/// `base64url(sha256(previous MAC))`, chaining a seal to the one it replaces.
fn previous_digest(row: Option<&Seal>, head: Option<&RawEntry>) -> Option<String> {
    let mac = row
        .map(|row| row.mac.clone())
        .or_else(|| head.and_then(|head| head.seal_mac.clone()))?;
    let bytes = base64url::decode(&mac).unwrap_or_else(|_| mac.clone().into_bytes());
    Some(base64url::encode(Digest::new(HashAlgorithm::Sha256).raw(&bytes)))
}

fn actor_columns(actor: Option<&ModelRef>) -> Result<(Option<String>, Option<crate::ActorKey>), SentinelError> {
    match actor {
        Some(actor) => Ok((Some(actor.kind.clone()), Some(actor_key(actor)?))),
        None => Ok((None, None)),
    }
}

/// What sealing records besides the row.
pub(crate) struct SealWrite<'a> {
    pub event: SealEvent,
    pub reason: Option<String>,
    pub actor: Option<&'a ModelRef>,
    pub previous_status: Option<VerificationStatus>,
    pub changed: Option<Vec<String>>,
}

impl SealWrite<'_> {
    pub(crate) const fn event(event: SealEvent) -> Self {
        Self {
            event,
            reason: None,
            actor: None,
            previous_status: None,
            changed: None,
        }
    }
}

/// Seals the stored row of `id` (PHP's `Sealer::seal`). Run inside a transaction.
#[allow(clippy::too_many_lines)] // one step-by-step port of PHP's `Sealer::seal`
pub(crate) async fn seal<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    write: SealWrite<'_>,
) -> Result<SealResult, SentinelError> {
    let config = stores.config();
    let kind = M::META.morph;
    let key = stores.signing_key(&seal.ring).await?;
    if !seal.allows(key.algorithm()) {
        return Err(SentinelError::AlgorithmNotAllowed {
            ring: seal.ring.clone(),
            algorithm: key.algorithm(),
        });
    }
    let model = reload::<M>(id, true).await?.ok_or_else(|| SentinelError::RowVanished {
        kind: kind.to_owned(),
        id,
    })?;
    let row = seal_row(kind, id, &seal.name, true).await?;
    let head = head(config, kind, id, &seal.name).await?;
    let row_version = row.as_ref().map_or(0, |row| row.version);
    let version = row_version.max(head.as_ref().map_or(0, |head| head.version)) + 1;
    let previous = previous_digest(row.as_ref(), head.as_ref());
    let at = clock::now();
    let message = build(
        config,
        &model,
        id,
        seal,
        &seal.fields,
        (&key.ring, &key.key_id, key.algorithm()),
        version,
        previous.clone(),
        at,
    )?;
    let mac = base64url::encode(signers::sign(&key, Purpose::Seal, &message.bytes()?)?);
    let attributes_mac = if message.has_computed() {
        Some(base64url::encode(signers::sign(
            &key,
            Purpose::Seal,
            &message.attribute_bytes()?,
        )?))
    } else {
        None
    };
    let tags = match (seal.field_tags, signers::hmac_root(&key)) {
        (true, Some(root)) if key.algorithm().is_hmac() => {
            let tags = canonical::field_tags(root, &key.ring, &key.key_id, &message)?;
            let map: serde_json::Map<String, serde_json::Value> = tags
                .into_iter()
                .map(|(name, tag)| (name, serde_json::Value::String(tag)))
                .collect();
            Some(serde_json::Value::Object(map))
        }
        _ => None,
    };
    let entry = if config.ledger.0 {
        Some(
            ledger::append(
                config,
                &key,
                ledger::Append {
                    kind,
                    id,
                    seal: &seal.name,
                    event: write.event,
                    version,
                    seal_mac: Some(mac.clone()),
                    previous: previous.clone(),
                    changed: write.changed.clone(),
                    previous_status: write.previous_status,
                    actor: write.actor,
                    reason: write.reason.clone(),
                    at,
                },
            )
            .await?,
        )
    } else {
        None
    };
    let manifest = serde_json::json!(seal.manifest());
    let (actor_type, actor_id) = actor_columns(write.actor)?;
    let now = clock::now();
    let conflict = || SentinelError::ConcurrentSeal {
        kind: kind.to_owned(),
        id,
        seal: seal.name.clone(),
    };
    if let Some(row) = &row {
        let affected = Seal::query()
            .filter(Seal::id.eq(row.id))
            .filter(Seal::version.eq(row_version))
            .update_values(values! {
                format: 1_i64,
                ring: key.ring.as_str(),
                key_id: key.key_id.as_str(),
                algorithm: key.algorithm().as_str(),
                version: version,
                previous_digest: previous.as_deref(),
                mac: mac.as_str(),
                attributes_mac: attributes_mac.as_deref(),
                manifest: manifest.clone(),
                field_tags: tags.clone(),
                event: write.event.as_str(),
                sealed_by_type: actor_type.as_deref(),
                sealed_by_id: actor_id,
                reason: write.reason.as_deref(),
                sealed_at: at,
                ledger_entry_id: entry,
                updated_at: now,
            })
            .await?;
        if affected != 1 {
            return Err(conflict());
        }
    } else {
        let inserted = db::table("sentinel_seals")
            .insert(values! {
                sealable_type: kind,
                sealable_id: id,
                seal: seal.name.as_str(),
                format: 1_i64,
                ring: key.ring.as_str(),
                key_id: key.key_id.as_str(),
                algorithm: key.algorithm().as_str(),
                version: version,
                previous_digest: previous.as_deref(),
                mac: mac.as_str(),
                attributes_mac: attributes_mac.as_deref(),
                manifest: manifest.clone(),
                field_tags: tags.clone(),
                event: write.event.as_str(),
                sealed_by_type: actor_type.as_deref(),
                sealed_by_id: actor_id,
                reason: write.reason.as_deref(),
                sealed_at: at,
                ledger_entry_id: entry,
                created_at: now,
                updated_at: now,
            })
            .await;
        match inserted {
            Ok(_) => {}
            Err(error) if db::is_unique_violation(&error) => return Err(conflict()),
            Err(error) => return Err(error.into()),
        }
    }
    fire(ModelSealed {
        sealable_type: kind.to_owned(),
        sealable_id: id,
        seal: seal.name.clone(),
        version,
        key_id: key.key_id.clone(),
        event: write.event,
        actor_type,
        actor_id,
    })
    .await;
    Ok(SealResult {
        sealable_type: kind.to_owned(),
        sealable_id: id,
        seal: seal.name.clone(),
        version,
        ring: key.ring.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm(),
        sealed_at: at,
        event: write.event,
        ledger_entry_id: entry,
    })
}

/// Whether the head entry is a verified tombstone (the history ended there).
pub(crate) async fn ends_history<M: Sealable>(
    stores: &KeyStores,
    seal: &Compiled<M>,
    id: HostKey,
    head: &RawEntry,
) -> Result<bool, SentinelError> {
    if !head.event().is_some_and(SealEvent::is_tombstone) {
        return Ok(false);
    }
    ledger::verify_entry(stores, head, Some((M::META.morph, id)), &seal.rings(), true).await
}

/// Removes a seal, recording a tombstone (`deleted` / `unsealed`) in the ledger.
pub(crate) async fn tombstone<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    write: SealWrite<'_>,
) -> Result<bool, SentinelError> {
    let config = stores.config();
    let kind = M::META.morph;
    let row = seal_row(kind, id, &seal.name, true).await?;
    let head = head(config, kind, id, &seal.name).await?;
    let ended = match &head {
        None => true,
        Some(head) => ends_history(stores, seal, id, head).await?,
    };
    if row.is_none() && ended {
        return Ok(false);
    }
    if config.ledger.0 {
        let key = stores.signing_key(&seal.ring).await?;
        let version = row
            .as_ref()
            .map_or(0, |row| row.version)
            .max(head.as_ref().map_or(0, |head| head.version))
            + 1;
        ledger::append(
            config,
            &key,
            ledger::Append {
                kind,
                id,
                seal: &seal.name,
                event: write.event,
                version,
                seal_mac: None,
                previous: previous_digest(row.as_ref(), head.as_ref()),
                changed: None,
                previous_status: write.previous_status,
                actor: write.actor,
                reason: write.reason.clone(),
                at: clock::now(),
            },
        )
        .await?;
    }
    if let Some(row) = &row {
        Seal::query().filter(Seal::id.eq(row.id)).delete().await?;
    }
    fire(SealRemoved {
        sealable_type: kind.to_owned(),
        sealable_id: id,
        seal: seal.name.clone(),
        event: write.event,
        previous_status: write.previous_status,
    })
    .await;
    Ok(row.is_some())
}

struct Outcome {
    kind: &'static str,
    id: HostKey,
    seal: String,
    context: VerificationContext,
    outdated_is_intact: bool,
    version: Option<i64>,
    ring: Option<String>,
    key_id: Option<String>,
    algorithm: Option<Algorithm>,
    sealed_at: Option<Timestamp>,
}

impl Outcome {
    fn result(&self, status: VerificationStatus, reason: Option<&str>) -> VerificationResult {
        self.full(status, reason, None, None)
    }

    fn full(
        &self,
        status: VerificationStatus,
        reason: Option<&str>,
        changed: Option<Vec<String>>,
        ledger_version: Option<i64>,
    ) -> VerificationResult {
        VerificationResult {
            status,
            reason: reason.map(str::to_owned),
            sealable_type: self.kind.to_owned(),
            sealable_id: self.id,
            seal: self.seal.clone(),
            version: self.version,
            ledger_version,
            ring: self.ring.clone(),
            key_id: self.key_id.clone(),
            algorithm: self.algorithm,
            sealed_at: self.sealed_at,
            changed_attributes: changed,
            context: self.context,
            outdated_is_intact: self.outdated_is_intact,
        }
    }
}

fn manifest_of(decoded: &serde_json::Value) -> Option<Vec<(String, String)>> {
    let pairs = decoded.as_array().filter(|pairs| !pairs.is_empty())?;
    let mut manifest = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let [name, tag] = pair.as_array()?.as_slice() else {
            return None;
        };
        let (name, tag) = (name.as_str()?, tag.as_str()?);
        let valid_name = name
            .strip_prefix("a:")
            .is_some_and(crate::support::identifiers::is_column)
            || name
                .strip_prefix("c:")
                .is_some_and(crate::support::identifiers::is_computed);
        if !valid_name || SealType::from_tag(tag).is_none() {
            return None;
        }
        manifest.push((name.to_owned(), tag.to_owned()));
    }
    Some(manifest)
}

fn stored_tags(decoded: Option<&serde_json::Value>) -> Option<Vec<(String, String)>> {
    Some(
        decoded?
            .as_object()?
            .iter()
            .filter_map(|(name, tag)| tag.as_str().map(|tag| (name.clone(), tag.to_owned())))
            .collect(),
    )
}

/// Tells the host: `TamperDetected` + a warning log.
pub(crate) async fn report(result: &VerificationResult) {
    fire(TamperDetected {
        sealable_type: result.sealable_type.clone(),
        sealable_id: result.sealable_id,
        seal: result.seal.clone(),
        status: result.status,
        reason: result.reason.clone(),
        changed_attributes: result.changed_attributes.clone(),
        context: result.context,
        key_id: result.key_id.clone(),
    })
    .await;
    tracing::warn!(
        sealable_type = %result.sealable_type,
        sealable_id = %result.sealable_id,
        seal = %result.seal,
        status = %result.status,
        reason = ?result.reason,
        changed_attributes = ?result.changed_attributes,
        context = %result.context,
        "Sentinel: a sealed model is not intact."
    );
}

/// Verifies the stored row of `id` against its seal (PHP's `Verifier::verify`).
pub(crate) async fn verify<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    context: VerificationContext,
    lock: bool,
    report_failure: bool,
) -> Result<VerificationResult, SentinelError> {
    verify_reporting(stores, id, seal, context, true, lock, report_failure).await
}

/// [`verify`], with the ledger cross-check also off when `check_ledger` is false (PHP's
/// `ScanSealsAction`: `$options->checkLedger && Settings::checkLedger()`).
pub(crate) async fn verify_reporting<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    context: VerificationContext,
    check_ledger: bool,
    lock: bool,
    report_failure: bool,
) -> Result<VerificationResult, SentinelError> {
    let config = stores.config();
    let check_ledger = check_ledger && config.check_ledger.0 && config.ledger.0;
    let result = evaluate(stores, id, seal, context, check_ledger, lock).await?;
    if report_failure && !result.is_intact() {
        report(&result).await;
    }
    Ok(result)
}

/// Verifies without a lock and without reporting, comparing with the ledger as told (PHP's
/// `Verifier::verify` with `report: false`).
pub(crate) async fn verify_with<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    context: VerificationContext,
    check_ledger: bool,
) -> Result<VerificationResult, SentinelError> {
    evaluate(stores, id, seal, context, check_ledger, false).await
}

/// The canonical `("field (tag)", value)` of every field of `seal` on `model` (PHP's
/// `Inspector::values`).
pub(crate) fn values<M: Sealable>(model: &M, seal: &Compiled<M>) -> Result<Vec<(String, String)>, SentinelError> {
    let mut values = Vec::with_capacity(seal.fields.len());
    for field in &seal.fields {
        let raw = match (&field.resolver, &field.column) {
            (Some(resolver), _) => resolver(model),
            (None, Some(name)) => column(model, name).unwrap_or(Raw::Null),
            (None, None) => Raw::Null,
        };
        let normalized = canonical::normalize(&field.name, field.kind, &raw)?;
        values.push((
            format!("{} ({})", field.name, normalized.tag),
            normalized.value.unwrap_or_else(|| "null".to_owned()),
        ));
    }
    Ok(values)
}

async fn evaluate<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    context: VerificationContext,
    check_ledger: bool,
    lock: bool,
) -> Result<VerificationResult, SentinelError> {
    let config = stores.config();
    let kind = M::META.morph;
    let mut outcome = Outcome {
        kind,
        id,
        seal: seal.name.clone(),
        context,
        outdated_is_intact: config.outdated_is_intact.0,
        version: None,
        ring: None,
        key_id: None,
        algorithm: None,
        sealed_at: None,
    };
    let Some(row) = seal_row(kind, id, &seal.name, lock).await? else {
        return unsealed(stores, id, seal, &outcome).await;
    };
    outcome.version = Some(row.version);
    outcome.ring = Some(row.ring.clone());
    outcome.key_id = Some(row.key_id.clone());
    let manifest = manifest_of(&row.manifest);
    let mac = base64url::decode(&row.mac).ok();
    let malformed = if row.format != 1 {
        Some("format")
    } else if manifest.as_ref().is_none_or(|manifest| !columns_exist::<M>(manifest)) {
        Some("manifest")
    } else if mac.is_none() {
        Some("mac")
    } else if row.version < 1 {
        Some("version")
    } else {
        None
    };
    if let Some(reason) = malformed {
        return Ok(outcome.result(VerificationStatus::Malformed, Some(reason)));
    }
    let (Some(manifest), Some(mac)) = (manifest, mac) else {
        return Ok(outcome.result(VerificationStatus::Malformed, Some("manifest")));
    };
    let key = match key(stores, seal, &mut outcome).await? {
        Ok(key) => key,
        Err(result) => return Ok(result),
    };
    outcome.algorithm = Some(key.algorithm());
    outcome.sealed_at = Some(row.sealed_at);
    if row.algorithm != key.algorithm().as_str() {
        return Ok(outcome.result(VerificationStatus::AlgorithmMismatch, None));
    }
    let Some(fields) = fields_of(seal, &manifest) else {
        return Ok(outcome.result(VerificationStatus::Unverifiable, Some("missing_computed")));
    };
    let Some(model) = reload::<M>(id, lock).await? else {
        return Ok(outcome.result(VerificationStatus::Unverifiable, Some("missing_attribute")));
    };
    let Ok(message) = build(
        config,
        &model,
        id,
        seal,
        &fields,
        (&row.ring, &row.key_id, key.algorithm()),
        row.version,
        row.previous_digest.clone(),
        row.sealed_at,
    ) else {
        return Ok(outcome.result(VerificationStatus::Tampered, Some("canonicalization")));
    };
    if !signers::verify(&key, Purpose::Seal, &message.bytes()?, &mac) {
        let kept = stored_tags(row.field_tags.as_ref());
        let changed = match (kept, signers::hmac_root(&key)) {
            (Some(tags), Some(root)) if key.algorithm().is_hmac() => {
                let current = canonical::field_tags(root, &key.ring, &key.key_id, &message)?;
                Some(canonical::changed_fields(&tags, &current))
            }
            _ => None,
        };
        if !only_computed_drifted(&row, &key, &message)? {
            return Ok(outcome.full(VerificationStatus::Tampered, Some("mac"), changed, None));
        }
        if check_ledger && let Some(stale) = ledger_finding(stores, id, seal, &row, &outcome).await? {
            return Ok(stale);
        }
        let computed: Vec<String> = changed
            .unwrap_or_default()
            .into_iter()
            .filter(|name| name.starts_with("c:"))
            .collect();
        let computed = if computed.is_empty() { None } else { Some(computed) };
        return Ok(outcome.full(VerificationStatus::Tampered, Some("computed"), computed, None));
    }
    if check_ledger && let Some(stale) = ledger_finding(stores, id, seal, &row, &outcome).await? {
        return Ok(stale);
    }
    if manifest != seal.manifest() {
        return Ok(outcome.result(VerificationStatus::Outdated, None));
    }
    Ok(outcome.result(VerificationStatus::Intact, None))
}

fn columns_exist<M: Model>(manifest: &[(String, String)]) -> bool {
    manifest
        .iter()
        .filter_map(|(name, _)| name.strip_prefix("a:"))
        .all(|column| M::META.columns.iter().any(|field| field.name == column))
}

fn fields_of<M>(seal: &Compiled<M>, manifest: &[(String, String)]) -> Option<Vec<Field<M>>> {
    let mut fields = Vec::with_capacity(manifest.len());
    for (name, tag) in manifest {
        let kind = SealType::from_tag(tag).unwrap_or(SealType::Auto);
        if let Some(column) = name.strip_prefix("a:") {
            fields.push(Field {
                name: name.clone(),
                kind,
                column: Some(column.to_owned()),
                resolver: None,
            });
            continue;
        }
        let resolver = seal.fields.iter().find(|field| field.name == *name)?.resolver?;
        fields.push(Field {
            name: name.clone(),
            kind,
            column: None,
            resolver: Some(resolver),
        });
    }
    Some(fields)
}

fn only_computed_drifted(row: &Seal, key: &SealingKey, message: &SealMessage) -> Result<bool, SentinelError> {
    let Some(raw) = &row.attributes_mac else {
        return Ok(false);
    };
    if !message.has_computed() {
        return Ok(false);
    }
    let Ok(mac) = base64url::decode(raw) else {
        return Ok(false);
    };
    Ok(signers::verify(key, Purpose::Seal, &message.attribute_bytes()?, &mac))
}

async fn unsealed<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    outcome: &Outcome,
) -> Result<VerificationResult, SentinelError> {
    let head = head(stores.config(), M::META.morph, id, &seal.name).await?;
    let version = head.as_ref().map(|head| head.version);
    if let Some(head) = &head {
        if !head.event().is_some_and(SealEvent::is_tombstone) {
            return Ok(outcome.full(VerificationStatus::Missing, Some("seal_deleted"), None, version));
        }
        if !ends_history(stores, seal, id, head).await? {
            return Ok(outcome.full(VerificationStatus::Tampered, Some("ledger_entry"), None, version));
        }
    }
    if seal.strict {
        let reason = if head
            .as_ref()
            .is_some_and(|head| head.event() == Some(SealEvent::Unsealed))
        {
            "unsealed"
        } else {
            "never_sealed"
        };
        return Ok(outcome.full(VerificationStatus::Missing, Some(reason), None, version));
    }
    Ok(outcome.full(VerificationStatus::Unsealed, None, None, version))
}

async fn key<M>(
    stores: &KeyStores,
    seal: &Compiled<M>,
    outcome: &mut Outcome,
) -> Result<Result<SealingKey, VerificationResult>, SentinelError> {
    let ring = outcome.ring.clone().unwrap_or_default();
    let key_id = outcome.key_id.clone().unwrap_or_default();
    if !seal.accepts_ring(&ring) {
        return Ok(Err(
            outcome.result(VerificationStatus::UnknownKey, Some("ring_not_accepted"))
        ));
    }
    let key = match stores.find(&ring, &key_id).await {
        Ok(key) => key,
        Err(SentinelError::UnknownRing(_)) => None,
        Err(error) => return Err(error),
    };
    let Some(key) = key else {
        return Ok(Err(outcome.result(VerificationStatus::UnknownKey, Some("not_found"))));
    };
    let ring_allows = stores
        .config()
        .ring(&ring)
        .is_ok_and(|settings| settings.allows(key.algorithm()));
    Ok(match key.status {
        KeyStatus::Pending => Err(outcome.result(VerificationStatus::UnknownKey, Some("pending"))),
        KeyStatus::Revoked => Err(outcome.result(VerificationStatus::RevokedKey, None)),
        KeyStatus::Retired => Err(outcome.result(VerificationStatus::RetiredKey, None)),
        _ if !seal.allows(key.algorithm()) || !ring_allows => {
            outcome.algorithm = Some(key.algorithm());
            Err(outcome.result(VerificationStatus::AlgorithmNotAllowed, None))
        }
        _ => Ok(key),
    })
}

async fn ledger_finding<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    row: &Seal,
    outcome: &Outcome,
) -> Result<Option<VerificationResult>, SentinelError> {
    let version = row.version;
    let top = ledger::top(M::META.morph, id, &seal.name, version).await?;
    let Some(top) = top else {
        return Ok(Some(outcome.result(VerificationStatus::Stale, Some("not_in_ledger"))));
    };
    if top.version > version {
        return Ok(Some(outcome.full(
            VerificationStatus::Stale,
            Some("newer_version"),
            None,
            Some(top.version),
        )));
    }
    let same = top
        .seal_mac
        .as_deref()
        .is_some_and(|mac| constant_time_equals(row.mac.as_bytes(), mac.as_bytes()));
    if !same {
        return Ok(Some(outcome.full(
            VerificationStatus::Stale,
            Some("ledger_mismatch"),
            None,
            Some(version),
        )));
    }
    if !ledger::verify_entry(stores, &top, Some((M::META.morph, id)), &seal.rings(), false).await? {
        return Ok(Some(outcome.full(
            VerificationStatus::Tampered,
            Some("ledger_entry"),
            None,
            Some(version),
        )));
    }
    Ok(None)
}

/// An `unverifiable` verdict made without reading the seal (a scan that hit an error).
pub(crate) fn unverifiable<M: Sealable>(
    stores: &KeyStores,
    id: HostKey,
    seal: &Compiled<M>,
    reason: &str,
) -> VerificationResult {
    VerificationResult {
        status: VerificationStatus::Unverifiable,
        reason: Some(reason.to_owned()),
        sealable_type: M::META.morph.to_owned(),
        sealable_id: id,
        seal: seal.name.clone(),
        version: None,
        ledger_version: None,
        ring: None,
        key_id: None,
        algorithm: None,
        sealed_at: None,
        changed_attributes: None,
        context: VerificationContext::Command,
        outdated_is_intact: stores.config().outdated_is_intact.0,
    }
}

/// Whether a verdict lets a write through: intact, outdated, or only computed fields drifted.
pub(crate) fn benign(result: &VerificationResult) -> bool {
    result.is_intact() || result.status == VerificationStatus::Outdated || result.only_computed_changed()
}

/// What `persist` does to a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Create,
    Update,
    Delete,
    SoftDelete,
}

fn tampered<M: Model>(id: HostKey, result: &VerificationResult) -> SentinelError {
    SentinelError::TamperedModel {
        kind: M::META.morph.to_owned(),
        id,
        status: result.status,
    }
}

fn changed_columns<M: Model>(before: &M, after: &M, columns: &[&str]) -> bool {
    columns.iter().any(|name| column(before, name) != column(after, name))
}

#[allow(clippy::too_many_lines)] // PHP's `Persister`: the checks before and the seals after each write
/// Runs a write of a sealed model the way PHP's `Persister` wraps `save()` / `delete()`: the
/// stored row is locked and verified first, the write runs, then the seals follow. Call it
/// inside a transaction.
pub(crate) async fn persist<M, F>(
    stores: &KeyStores,
    id: Option<HostKey>,
    operation: Operation,
    write: F,
) -> Result<Option<HostKey>, SentinelError>
where
    M: Sealable,
    F: AsyncFnOnce() -> Result<Option<HostKey>, SentinelError>,
{
    let config = stores.config();
    let seals = super::compile::<M>(config)?;
    let delete = operation == Operation::Delete;
    let soft_delete = operation == Operation::SoftDelete;
    let targets: Vec<&Compiled<M>> = seals.iter().filter(|seal| delete || seal.auto).collect();
    if !config.auto_seal.0 || targets.is_empty() {
        return write().await;
    }
    let mut previous: Vec<(String, Option<VerificationStatus>)> = Vec::new();
    let mut skip: Vec<String> = Vec::new();
    let before = match id {
        Some(id) if operation != Operation::Create => reload::<M>(id, true).await?,
        _ => None,
    };
    if let (Some(id), Some(_)) = (id, &before) {
        for seal in &targets {
            let verdict = verify(stores, id, seal, VerificationContext::Write, true, true).await?;
            if delete || soft_delete {
                previous.push((seal.name.clone(), Some(verdict.status)));
                if !benign(&verdict) {
                    skip.push(seal.name.clone());
                }
                continue;
            }
            if benign(&verdict) {
                if !verdict.is_intact() || verdict.status == VerificationStatus::Outdated {
                    let status = (!verdict.is_intact()).then_some(verdict.status);
                    previous.push((seal.name.clone(), status));
                }
                continue;
            }
            match seal.policy {
                TamperedWritePolicy::Refuse => return Err(tampered::<M>(id, &verdict)),
                TamperedWritePolicy::Skip => skip.push(seal.name.clone()),
                TamperedWritePolicy::Reseal => previous.push((seal.name.clone(), Some(verdict.status))),
            }
        }
    }
    let written = write().await?;
    let status_of = |name: &str| {
        previous
            .iter()
            .find(|(seal, _)| seal == name)
            .and_then(|(_, status)| *status)
    };
    match operation {
        // A soft delete writes deleted_at (and updated_at) itself: re-seal what covers them
        // (PHP's `Persister::afterDelete`); one on a row that isn't intact re-seals nothing.
        Operation::SoftDelete => {
            let Some(id) = id else { return Ok(written) };
            let touched: Vec<&str> = std::iter::once(M::DELETED_AT)
                .chain(M::META.updated_at.as_ref().map(|stamp| stamp.name))
                .collect();
            for seal in &targets {
                let columns = seal.columns();
                if skip.contains(&seal.name)
                    || !(touched.iter().any(|column| columns.contains(column)) || seal.has_computed())
                {
                    continue;
                }
                let write = SealWrite {
                    previous_status: status_of(&seal.name).filter(|status| *status != VerificationStatus::Intact),
                    ..SealWrite::event(SealEvent::Resealed)
                };
                self::seal(stores, id, seal, write).await?;
            }
        }
        Operation::Delete => {
            if let Some(id) = id {
                for seal in &targets {
                    let write = SealWrite {
                        previous_status: status_of(&seal.name),
                        ..SealWrite::event(SealEvent::Deleted)
                    };
                    tombstone(stores, id, seal, write).await?;
                }
            }
        }
        Operation::Create => {
            let Some(id) = written else { return Ok(written) };
            for seal in &targets {
                created(stores, id, seal).await?;
            }
        }
        Operation::Update => {
            let Some(id) = written else { return Ok(written) };
            let after = reload::<M>(id, true).await?;
            for seal in &targets {
                if skip.contains(&seal.name) {
                    continue;
                }
                let flagged = previous.iter().any(|(name, _)| *name == seal.name);
                let changed = match (&before, &after) {
                    (Some(before), Some(after)) => changed_columns(before, after, &seal.columns()),
                    _ => true,
                };
                if flagged || changed || seal.has_computed() {
                    let write = SealWrite {
                        previous_status: status_of(&seal.name),
                        ..SealWrite::event(SealEvent::Resealed)
                    };
                    self::seal(stores, id, seal, write).await?;
                }
            }
        }
    }
    Ok(written)
}

/// Seals a new row, unless a seal or an unfinished history says the id was used before.
async fn created<M: Sealable>(stores: &KeyStores, id: HostKey, seal: &Compiled<M>) -> Result<(), SentinelError> {
    let kind = M::META.morph;
    let head = head(stores.config(), kind, id, &seal.name).await?;
    let recreated = seal_row(kind, id, &seal.name, false).await?.is_some()
        || match &head {
            Some(head) => !ends_history(stores, seal, id, head).await?,
            None => false,
        };
    if !recreated {
        self::seal(stores, id, seal, SealWrite::event(SealEvent::Sealed)).await?;
        return Ok(());
    }
    let verdict = VerificationResult {
        status: VerificationStatus::Stale,
        reason: Some("entity_recreated".to_owned()),
        sealable_type: kind.to_owned(),
        sealable_id: id,
        seal: seal.name.clone(),
        version: None,
        ledger_version: None,
        ring: None,
        key_id: None,
        algorithm: None,
        sealed_at: None,
        changed_attributes: None,
        context: VerificationContext::Write,
        outdated_is_intact: stores.config().outdated_is_intact.0,
    };
    report(&verdict).await;
    match seal.policy {
        TamperedWritePolicy::Refuse => Err(tampered::<M>(id, &verdict)),
        TamperedWritePolicy::Skip => Ok(()),
        TamperedWritePolicy::Reseal => {
            let write = SealWrite {
                previous_status: Some(VerificationStatus::Stale),
                ..SealWrite::event(SealEvent::Sealed)
            };
            self::seal(stores, id, seal, write).await.map(|_| ())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use laravel::time::civil;

    use super::*;

    #[test]
    fn every_driver_value_reads_as_the_normalizer_expects() {
        let at: Timestamp = "2026-10-02T18:30:00Z".parse().unwrap();
        let cases: Vec<(Value<'_>, Raw)> = vec![
            (Value::Boolean(Some(true)), Raw::Bool(true)),
            (Value::SmallInteger(Some(-3)), Raw::Int(-3)),
            (Value::Integer(Some(7)), Raw::Int(7)),
            (Value::BigInteger(Some(9)), Raw::Int(9)),
            (Value::UnsignedInteger(Some(5)), Raw::Int(5)),
            (Value::UnsignedInteger(Some(u64::MAX)), Raw::Str(u64::MAX.to_string())),
            (Value::Real(Some(0.5)), Raw::Float(0.5)),
            (Value::Double(Some(1.25)), Raw::Float(1.25)),
            (Value::Text(Some(Cow::Borrowed("x"))), Raw::Str("x".to_owned())),
            (
                Value::Binary(Some(Cow::Borrowed(&[0_u8, 1][..]))),
                Raw::Bytes(vec![0, 1]),
            ),
            (
                Value::Date(Some(civil::date(2026, 10, 2))),
                Raw::Str("2026-10-02".to_owned()),
            ),
            (
                Value::Time(Some(civil::time(18, 30, 0, 0))),
                Raw::Str("18:30:00".to_owned()),
            ),
            (
                Value::DateTime(Some(civil::date(2026, 10, 2).at(18, 30, 0, 0))),
                Raw::Time(at),
            ),
            (Value::Timestamp(Some(at)), Raw::Time(at)),
            (Value::Text(None), Raw::Null),
        ];
        for (value, expected) in cases {
            assert_eq!(raw(value), expected);
        }
    }
}
