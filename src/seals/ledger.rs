//! The append-only ledger: entries, checkpoints, anchors and ledger verification (PHP's
//! `Engine\LedgerWriter`, `Ledger\{StoredEntry, CheckpointBuilder, LedgerVerifier, AnchorManager}`).

use std::collections::BTreeMap;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use laravel::db::{self, values};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::Serialize;

use crate::canonical::{self, AnchorMessage, CheckpointMessage, Jv, LedgerMessage, chain};
use crate::config::SentinelConfig;
use crate::enums::{Algorithm, KeyStatus, LedgerFindingKind, Purpose, SealEvent, VerificationStatus};
use crate::error::SentinelError;
use crate::events::{AnchorPublishFailed, LedgerCheckpointed, LedgerIntegrityViolated, fire};
use crate::keys::{SealingKey, signers};
use crate::stores::KeyStores;
use crate::support::{actor_key, clock, on_connection};

/// Retries of a checkpoint run that raced another one.
const CHECKPOINT_ATTEMPTS: u32 = 25;

/// A ledger row as stored, every column raw, so a damaged row is a finding and never a read error.
#[derive(Debug, Clone, db::FromRow)]
pub(crate) struct RawEntry {
    pub id: i64,
    pub sealable_type: String,
    pub sealable_id: crate::HostKey,
    pub seal: String,
    pub event: String,
    pub version: i64,
    pub ring: String,
    pub key_id: String,
    pub algorithm: String,
    pub seal_mac: Option<String>,
    pub previous_digest: Option<String>,
    pub changed: Option<serde_json::Value>,
    pub previous_status: Option<String>,
    pub actor_type: Option<String>,
    pub actor_id: Option<crate::ActorKey>,
    pub reason: Option<String>,
    pub entry_mac: String,
    pub occurred_at: Timestamp,
    pub checkpoint_id: Option<i64>,
}

impl RawEntry {
    pub(crate) fn event(&self) -> Option<SealEvent> {
        SealEvent::from_value(&self.event)
    }

    fn changed(&self) -> Result<Option<Vec<String>>, ()> {
        let Some(changed) = &self.changed else {
            return Ok(None);
        };
        if changed.is_null() {
            return Ok(None);
        }
        let list = changed.as_array().ok_or(())?;
        list.iter()
            .map(|name| name.as_str().map(str::to_owned).ok_or(()))
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    /// The entry's document (PHP's `StoredEntry::message`), or `None` for a damaged row.
    fn message(
        &self,
        context: &str,
        algorithm: Option<Algorithm>,
        owner: Option<(&str, crate::HostKey)>,
    ) -> Option<LedgerMessage> {
        let algorithm = algorithm.or_else(|| Algorithm::from_value(&self.algorithm))?;
        let event = self.event()?;
        let previous_status = match &self.previous_status {
            None => None,
            Some(status) => Some(VerificationStatus::from_value(status)?),
        };
        let changed = self.changed().ok()?;
        if self.actor_type.is_some() != self.actor_id.is_some() {
            return None;
        }
        Some(LedgerMessage {
            context: context.to_owned(),
            kind: owner.map_or_else(|| self.sealable_type.clone(), |(kind, _)| kind.to_owned()),
            id: owner.map_or(self.sealable_id, |(_, id)| id).to_string(),
            seal: self.seal.clone(),
            version: u64::try_from(self.version).ok()?,
            event,
            ring: self.ring.clone(),
            key_id: self.key_id.clone(),
            algorithm,
            seal_mac: self.seal_mac.clone(),
            previous: self.previous_digest.clone(),
            changed,
            previous_status,
            actor: self
                .actor_type
                .as_ref()
                .zip(self.actor_id)
                .map(|(kind, id)| format!("{kind}:{id}")),
            reason: self.reason.clone(),
            at: self.occurred_at,
        })
    }

    /// The raw columns, for the chain leaf of a damaged row (`sentinel.ledger-raw/1`).
    fn raw_document(&self) -> Vec<u8> {
        let text = |value: Option<String>| canonical::binary_safe(value.as_deref().map(str::as_bytes));
        let columns = [
            Some(self.sealable_type.clone()),
            Some(self.sealable_id.to_string()),
            Some(self.seal.clone()),
            Some(self.event.clone()),
            Some(self.version.to_string()),
            Some(self.ring.clone()),
            Some(self.key_id.clone()),
            Some(self.algorithm.clone()),
            self.seal_mac.clone(),
            self.previous_digest.clone(),
            self.changed.as_ref().map(ToString::to_string),
            self.previous_status.clone(),
            self.actor_type.clone(),
            self.actor_id.map(|id| id.to_string()),
            self.reason.clone(),
            Some(clock::database(self.occurred_at)),
        ];
        let mut list = vec![Jv::str("sentinel.ledger-raw/1")];
        list.extend(columns.into_iter().map(text));
        canonical::encode(&Jv::List(list)).map_or_default(String::into_bytes)
    }

    /// The entry's chain leaf.
    fn leaf(&self, context: &str) -> Vec<u8> {
        let document = self
            .message(context, None, None)
            .and_then(|message| message.bytes().ok())
            .unwrap_or_else(|| self.raw_document());
        chain::leaf(&document, &self.entry_mac)
    }
}

fn entries() -> db::Builder {
    db::table("sentinel_ledger")
}

/// A history entry of one model's seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerRecord {
    /// The entry id.
    pub id: i64,
    /// What happened (`None` for a damaged row).
    pub event: Option<SealEvent>,
    /// The version.
    pub version: i64,
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The changed fields.
    pub changed: Option<Vec<String>>,
    /// The verdict before the write.
    pub previous_status: Option<VerificationStatus>,
    /// Who (morph type).
    pub actor_type: Option<String>,
    /// Who (key).
    pub actor_id: Option<crate::ActorKey>,
    /// Why.
    pub reason: Option<String>,
    /// When.
    pub occurred_at: Timestamp,
    /// The checkpoint that holds it.
    pub checkpoint_id: Option<i64>,
}

impl From<RawEntry> for LedgerRecord {
    fn from(entry: RawEntry) -> Self {
        let changed = entry
            .changed
            .as_ref()
            .and_then(|changed| changed.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|name| name.as_str().map(str::to_owned))
                    .collect()
            });
        Self {
            id: entry.id,
            event: entry.event(),
            version: entry.version,
            changed,
            previous_status: entry
                .previous_status
                .as_deref()
                .and_then(VerificationStatus::from_value),
            ring: entry.ring,
            key_id: entry.key_id,
            actor_type: entry.actor_type,
            actor_id: entry.actor_id,
            reason: entry.reason,
            occurred_at: entry.occurred_at,
            checkpoint_id: entry.checkpoint_id,
        }
    }
}

/// The newest entry of one seal.
pub(crate) async fn head(kind: &str, id: crate::HostKey, seal: &str) -> Result<Option<RawEntry>, SentinelError> {
    Ok(entries()
        .filter(db::col("sealable_type").eq(kind))
        .filter(db::col("sealable_id").eq(id))
        .filter(db::col("seal").eq(seal))
        .order_by(db::col("version").desc())
        .first()
        .await?)
}

/// The entries of one seal at or above `version`, newest first.
pub(crate) async fn top(
    kind: &str,
    id: crate::HostKey,
    seal: &str,
    version: i64,
) -> Result<Option<RawEntry>, SentinelError> {
    Ok(entries()
        .filter(db::col("sealable_type").eq(kind))
        .filter(db::col("sealable_id").eq(id))
        .filter(db::col("seal").eq(seal))
        .filter(db::col("version").ge(version))
        .order_by(db::col("version").desc())
        .first()
        .await?)
}

/// The newest `limit` (1..=1000) entries of one seal.
pub(crate) async fn history(
    kind: &str,
    id: crate::HostKey,
    seal: &str,
    limit: usize,
) -> Result<Vec<LedgerRecord>, SentinelError> {
    let rows: Vec<RawEntry> = entries()
        .filter(db::col("sealable_type").eq(kind))
        .filter(db::col("sealable_id").eq(id))
        .filter(db::col("seal").eq(seal))
        .order_by(db::col("version").desc())
        .limit(limit.clamp(1, 1000) as u64)
        .get()
        .await?;
    Ok(rows.into_iter().map(LedgerRecord::from).collect())
}

/// An entry to append.
pub(crate) struct Append<'a> {
    pub kind: &'a str,
    pub id: crate::HostKey,
    pub seal: &'a str,
    pub event: SealEvent,
    pub version: i64,
    pub seal_mac: Option<String>,
    pub previous: Option<String>,
    pub changed: Option<Vec<String>>,
    pub previous_status: Option<VerificationStatus>,
    pub actor: Option<&'a ModelRef>,
    pub reason: Option<String>,
    pub at: Timestamp,
}

/// Appends an entry; returns its id.
pub(crate) async fn append(config: &SentinelConfig, key: &SealingKey, entry: Append<'_>) -> Result<i64, SentinelError> {
    let changed = entry.changed.map(|mut changed| {
        changed.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        changed
    });
    let actor_id = entry.actor.map(actor_key).transpose()?;
    let message = LedgerMessage {
        context: config.context.clone(),
        kind: entry.kind.to_owned(),
        id: entry.id.to_string(),
        seal: entry.seal.to_owned(),
        version: u64::try_from(entry.version).unwrap_or_default(),
        event: entry.event,
        ring: key.ring.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm(),
        seal_mac: entry.seal_mac.clone(),
        previous: entry.previous.clone(),
        changed: changed.clone(),
        previous_status: entry.previous_status,
        actor: entry.actor.map(|actor| format!("{}:{}", actor.kind, actor.id)),
        reason: entry.reason.clone(),
        at: entry.at,
    };
    let entry_mac = base64url::encode(signers::sign(key, Purpose::Ledger, &message.bytes()?)?);
    let inserted = db::table("sentinel_ledger")
        .insert_get_id(
            values! {
                sealable_type: entry.kind,
                sealable_id: entry.id,
                seal: entry.seal,
                event: entry.event.as_str(),
                version: entry.version,
                ring: key.ring.as_str(),
                key_id: key.key_id.as_str(),
                algorithm: key.algorithm().as_str(),
                seal_mac: entry.seal_mac.as_deref(),
                previous_digest: entry.previous.as_deref(),
                changed: changed.map(|changed| serde_json::json!(changed)),
                previous_status: entry.previous_status.map(VerificationStatus::as_str),
                actor_type: entry.actor.map(|actor| actor.kind.as_str()),
                actor_id: actor_id,
                reason: entry.reason.as_deref(),
                entry_mac: entry_mac.as_str(),
                occurred_at: entry.at,
            },
            "id",
        )
        .await;
    match inserted {
        Ok(id) => Ok(id),
        Err(error) if db::is_unique_violation(&error) => Err(SentinelError::ConcurrentSeal {
            kind: entry.kind.to_owned(),
            id: entry.id,
            seal: entry.seal.to_owned(),
        }),
        Err(error) => Err(error.into()),
    }
}

/// Whether an entry's MAC verifies with an accepted ring's key (PHP's `LedgerWriter::verify`);
/// `historic` also accepts a retired key.
pub(crate) async fn verify_entry(
    stores: &KeyStores,
    entry: &RawEntry,
    owner: Option<(&str, crate::HostKey)>,
    rings: &[String],
    historic: bool,
) -> Result<bool, SentinelError> {
    if !rings.contains(&entry.ring) {
        return Ok(false);
    }
    let key = match stores.find(&entry.ring, &entry.key_id).await {
        Ok(key) => key,
        Err(SentinelError::UnknownRing(_) | SentinelError::InvalidConfiguration { .. }) => return Ok(false),
        Err(error) => return Err(error),
    };
    let Some(key) = key else { return Ok(false) };
    let usable = key.can_verify() || (historic && key.status == KeyStatus::Retired);
    if !usable || entry.algorithm != key.algorithm().as_str() {
        return Ok(false);
    }
    let Some(bytes) = entry
        .message(&stores.config().context, Some(key.algorithm()), owner)
        .and_then(|message| message.bytes().ok())
    else {
        return Ok(false);
    };
    let Ok(mac) = base64url::decode(&entry.entry_mac) else {
        return Ok(false);
    };
    Ok(signers::verify(&key, Purpose::Ledger, &bytes, &mac))
}

/// A checkpoint as stored, every column raw.
#[derive(Debug, Clone, db::FromRow)]
struct RawCheckpoint {
    id: i64,
    seq: i64,
    first_entry_id: i64,
    last_entry_id: i64,
    entries: i64,
    root: String,
    previous_digest: Option<String>,
    ring: String,
    key_id: String,
    algorithm: String,
    mac: String,
    created_at: Timestamp,
}

fn checkpoints() -> db::Builder {
    db::table("sentinel_checkpoints")
}

/// The newest checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckpointRecord {
    /// The sequence.
    pub seq: i64,
    /// The chain root.
    pub root: String,
    /// When.
    pub created_at: Timestamp,
    /// The key id.
    pub key_id: String,
    /// How many entries.
    pub entries: i64,
}

/// A checkpoint run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckpointResult {
    /// The connection.
    pub connection: String,
    /// The sequence.
    pub seq: i64,
    /// How many entries.
    pub entries: i64,
    /// The chain root.
    pub root: String,
    /// What each anchor did.
    pub anchors: Vec<AnchorPublication>,
}

/// The name the ledger's connection goes by (anchors key on it).
pub(crate) fn connection_name() -> String {
    laravel::context::Context::current().map_or_else(
        || "default".to_owned(),
        |_| laravel::db::manager().default_connection_name(),
    )
}

/// The newest checkpoint.
pub(crate) async fn ledger_head() -> Result<Option<CheckpointRecord>, SentinelError> {
    let tail: Option<RawCheckpoint> = checkpoints().order_by(db::col("seq").desc()).first().await?;
    Ok(tail.map(|tail| CheckpointRecord {
        seq: tail.seq,
        root: tail.root,
        created_at: tail.created_at,
        key_id: tail.key_id,
        entries: tail.entries,
    }))
}

/// Checkpoints the pending entries in batches of `batch_size` (one batch per call), then
/// publishes the newest checkpoint to the anchors.
pub(crate) async fn checkpoint(
    stores: &KeyStores,
    batch_size: Option<usize>,
) -> Result<Option<CheckpointResult>, SentinelError> {
    let config = stores.config();
    let size = batch_size.unwrap_or(config.ledger_batch_size);
    if !(1..=100_000).contains(&size) {
        return Err(SentinelError::config(
            "ledger.batch_size",
            "must be between 1 and 100000",
        ));
    }
    let connection = connection_name();
    let mut attempt = 0;
    let made = loop {
        attempt += 1;
        let stores = stores.clone();
        // Boxed: the batch's future is ~17 KB on Laravel Rust 0.4 (clippy `large_futures`).
        let outcome =
            db::transaction(async move |_| Box::pin(batch(&stores, size)).await.map_err(laravel::Error::from)).await;
        match outcome {
            Ok(made) => break made,
            Err(error) => {
                let retry = db::is_unique_violation(&error);
                let error = SentinelError::lift(error);
                let retry = retry
                    || matches!(
                        error,
                        SentinelError::ConcurrentSeal { .. } | SentinelError::CheckpointConflict(_)
                    );
                if !retry {
                    return Err(error);
                }
                if attempt >= CHECKPOINT_ATTEMPTS {
                    return Err(SentinelError::CheckpointConflict(connection));
                }
            }
        }
    };
    let Some(made) = made else { return Ok(None) };
    fire(LedgerCheckpointed {
        connection: connection.clone(),
        seq: made.seq,
        entries: made.entries,
        root: made.root.clone(),
    })
    .await;
    let anchors = match payload_of(&made, &connection) {
        Some(payload) => publish(config, &payload, false).await?,
        None => Vec::new(),
    };
    Ok(Some(CheckpointResult {
        connection,
        seq: made.seq,
        entries: made.entries,
        root: made.root,
        anchors,
    }))
}

async fn batch(stores: &KeyStores, size: usize) -> Result<Option<RawCheckpoint>, SentinelError> {
    let config = stores.config();
    let tail: Option<RawCheckpoint> = checkpoints()
        .order_by(db::col("seq").desc())
        .lock_for_update()
        .first()
        .await?;
    let pending: Vec<RawEntry> = entries()
        .filter(db::col("checkpoint_id").is_null())
        .order_by(db::col("id"))
        .limit(size as u64)
        .lock_for_update()
        .get()
        .await?;
    if pending.is_empty() {
        return Ok(None);
    }
    let previous = tail.as_ref().map(|tail| tail.root.clone());
    let mut state = chain::start(previous.as_deref());
    let mut ids = Vec::with_capacity(pending.len());
    for entry in &pending {
        state = chain::next(&state, &entry.leaf(&config.context));
        ids.push(entry.id);
    }
    let first = ids.iter().copied().min().unwrap_or_default();
    let last = ids.iter().copied().max().unwrap_or_default();
    let key = stores.signing_key(&config.ledger_ring).await?;
    let at = clock::now();
    let seq = tail.as_ref().map_or(1, |tail| tail.seq + 1);
    let root = chain::root(&state);
    let count = i64::try_from(ids.len()).unwrap_or(i64::MAX);
    let message = CheckpointMessage {
        context: config.context.clone(),
        sequence: u64::try_from(seq).unwrap_or_default(),
        first_entry_id: u64::try_from(first).unwrap_or_default(),
        last_entry_id: u64::try_from(last).unwrap_or_default(),
        entries: u64::try_from(count).unwrap_or_default(),
        root: root.clone(),
        previous: previous.clone(),
        ring: key.ring.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm(),
        at,
    };
    let mac = base64url::encode(signers::sign(&key, Purpose::Ledger, &message.bytes()?)?);
    let id = db::table("sentinel_checkpoints")
        .insert_get_id(
            values! {
                seq: seq,
                first_entry_id: first,
                last_entry_id: last,
                entries: count,
                root: root.as_str(),
                previous_digest: previous.as_deref(),
                ring: key.ring.as_str(),
                key_id: key.key_id.as_str(),
                algorithm: key.algorithm().as_str(),
                mac: mac.as_str(),
                created_at: at,
            },
            "id",
        )
        .await?;
    let claimed = db::table("sentinel_ledger")
        .filter(db::col("id").is_in(ids.clone()))
        .filter(db::col("checkpoint_id").is_null())
        .update(values! { checkpoint_id: id })
        .await?;
    if claimed != ids.len() as u64 {
        return Err(SentinelError::CheckpointConflict(connection_name()));
    }
    Ok(Some(RawCheckpoint {
        id,
        seq,
        first_entry_id: first,
        last_entry_id: last,
        entries: count,
        root,
        previous_digest: previous,
        ring: key.ring.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm().as_str().to_owned(),
        mac,
        created_at: at,
    }))
}

/// A checkpoint as published outside the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorPayload {
    /// The connection.
    pub connection: String,
    /// The checkpoint sequence.
    pub seq: i64,
    /// Its root.
    pub root: String,
    /// When it was made.
    pub at: Timestamp,
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The checkpoint MAC.
    pub mac: String,
}

impl AnchorPayload {
    fn message(&self) -> AnchorMessage {
        AnchorMessage {
            connection: self.connection.clone(),
            sequence: u64::try_from(self.seq).unwrap_or_default(),
            root: self.root.clone(),
            at: self.at,
            ring: self.ring.clone(),
            key_id: self.key_id.clone(),
            algorithm: self.algorithm,
            mac: self.mac.clone(),
        }
    }

    /// The anchor's JSON text (`sentinel.anchor/1`).
    ///
    /// # Errors
    ///
    /// Never for a well-formed payload.
    pub fn encode(&self) -> Result<String, SentinelError> {
        Ok(String::from_utf8(self.message().bytes()?).unwrap_or_default())
    }

    /// Parses an anchor's JSON text (PHP's `AnchorCodec::decode`).
    ///
    /// # Errors
    ///
    /// [`SentinelError::CorruptRecord`] for anything that isn't a `sentinel.anchor/1` object.
    pub fn decode(json: &str) -> Result<Self, SentinelError> {
        let corrupt = |why: &str| SentinelError::CorruptRecord(format!("The ledger anchor is invalid: {why}."));
        let data: serde_json::Value = serde_json::from_str(json).map_err(|_| corrupt("not JSON"))?;
        let object = data.as_object().ok_or_else(|| corrupt("not an object"))?;
        let mut fields = BTreeMap::new();
        for member in ["v", "conn", "seq", "root", "at", "ring", "kid", "alg", "mac"] {
            let value = object
                .get(member)
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 255)
                .ok_or_else(|| corrupt(&format!("member [{member}] is missing or not a string")))?;
            fields.insert(member, value.to_owned());
        }
        let field = |name: &str| fields.get(name).cloned().unwrap_or_default();
        let algorithm = Algorithm::from_value(&field("alg"));
        let seq = field("seq");
        let valid_seq = seq.len() <= 19
            && seq.starts_with(|first: char| ('1'..='9').contains(&first))
            && seq.bytes().all(|byte| byte.is_ascii_digit());
        let (Some(algorithm), true, true) = (algorithm, valid_seq, field("v") == AnchorMessage::VERSION) else {
            return Err(corrupt("unknown version, sequence or algorithm"));
        };
        let at = field("at");
        let shaped = at.len() == 27 && at.ends_with('Z') && at.as_bytes().get(19) == Some(&b'.');
        let at = shaped
            .then(|| clock::parse_iso(&at))
            .flatten()
            .ok_or_else(|| corrupt("member [at] is not a UTC timestamp"))?;
        Ok(Self {
            connection: field("conn"),
            seq: seq
                .parse()
                .map_err(|_| corrupt("unknown version, sequence or algorithm"))?,
            root: field("root"),
            at,
            ring: field("ring"),
            key_id: field("kid"),
            algorithm,
            mac: field("mac"),
        })
    }
}

fn payload_of(checkpoint: &RawCheckpoint, connection: &str) -> Option<AnchorPayload> {
    Some(AnchorPayload {
        connection: connection.to_owned(),
        seq: checkpoint.seq,
        root: checkpoint.root.clone(),
        at: checkpoint.created_at,
        ring: checkpoint.ring.clone(),
        key_id: checkpoint.key_id.clone(),
        algorithm: Algorithm::from_value(&checkpoint.algorithm)?,
        mac: checkpoint.mac.clone(),
    })
}

/// What one anchor did with a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorPublication {
    /// The anchor.
    pub anchor: String,
    /// Whether it holds the checkpoint now.
    pub published: bool,
    /// What went wrong.
    pub error: Option<String>,
}

/// Where a cache anchor keeps a payload: the cache API has no "forever", so ten years.
const CACHE_LIFETIME: std::time::Duration = std::time::Duration::from_hours(87600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltinAnchor {
    Cache,
    Filesystem,
    Log,
}

/// A configured anchor: built in, or one a host registered.
enum ResolvedAnchor {
    Builtin(BuiltinAnchor),
    Custom(std::sync::Arc<dyn crate::drivers::Anchor>),
}

impl ResolvedAnchor {
    fn named(config: &SentinelConfig, name: &str) -> Result<Self, SentinelError> {
        Ok(match name {
            "cache" => Self::Builtin(BuiltinAnchor::Cache),
            "filesystem" => Self::Builtin(BuiltinAnchor::Filesystem),
            "log" => Self::Builtin(BuiltinAnchor::Log),
            _ => Self::Custom(config.drivers.build_anchor(name)?),
        })
    }

    fn write_only(&self) -> bool {
        match self {
            Self::Builtin(anchor) => *anchor == BuiltinAnchor::Log,
            Self::Custom(anchor) => anchor.write_only(),
        }
    }

    async fn latest(&self, config: &SentinelConfig, connection: &str) -> Result<Option<AnchorPayload>, AnchorError> {
        match self {
            Self::Builtin(anchor) => anchor.latest(config, connection).await,
            Self::Custom(anchor) => anchor
                .latest(connection)
                .await
                .map_err(|error| AnchorError::Unreachable(error.to_string())),
        }
    }

    async fn publish(&self, config: &SentinelConfig, payload: &AnchorPayload) -> Result<(), String> {
        match self {
            Self::Builtin(anchor) => anchor.publish(config, payload).await,
            Self::Custom(anchor) => anchor.publish(payload).await.map_err(|error| error.to_string()),
        }
    }
}

/// Reads the anchor `name` back for `connection`: `Err` with why when it can't be.
pub(crate) async fn anchor_latest(
    config: &SentinelConfig,
    name: &str,
    connection: &str,
) -> Result<Result<(), String>, SentinelError> {
    let anchor = ResolvedAnchor::named(config, name)?;
    Ok(match anchor.latest(config, connection).await {
        Ok(_) => Ok(()),
        Err(AnchorError::Invalid(error) | AnchorError::Unreachable(error)) => Err(error),
    })
}

async fn anchor_cache_get(config: &SentinelConfig, key: &str) -> laravel::Result<Option<String>> {
    match &config.anchor_cache_store {
        Some(store) => laravel::cache::store(store)?.get::<String>(key).await,
        None => laravel::cache::get::<String>(key).await,
    }
}

async fn anchor_cache_put(config: &SentinelConfig, key: &str, json: String) -> laravel::Result<()> {
    match &config.anchor_cache_store {
        Some(store) => laravel::cache::store(store)?.put(key, json, CACHE_LIFETIME).await,
        None => laravel::cache::put(key, json, CACHE_LIFETIME).await,
    }
}

impl BuiltinAnchor {
    fn directory(config: &SentinelConfig, connection: &str) -> String {
        let safe = !connection.is_empty()
            && connection.len() <= 64
            && connection
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            && connection != "."
            && connection != "..";
        let segment = if safe {
            connection.to_owned()
        } else {
            let hex = Digest::new(HashAlgorithm::Sha256).hex(connection.as_bytes());
            format!("conn-{}", &hex[..32.min(hex.len())])
        };
        format!("{}/{segment}", config.anchor_path.trim_matches('/'))
    }

    async fn latest(self, config: &SentinelConfig, connection: &str) -> Result<Option<AnchorPayload>, AnchorError> {
        let stored = match self {
            Self::Log => return Ok(None),
            Self::Cache => anchor_cache_get(config, &format!("{}:{connection}", config.anchor_cache_key))
                .await
                .map_err(|error| AnchorError::Unreachable(error.to_string()))?,
            Self::Filesystem => {
                let disk = laravel::storage::disk(&config.anchor_disk)
                    .map_err(|error| AnchorError::Unreachable(error.to_string()))?;
                let file = format!("{}/latest.json", Self::directory(config, connection));
                if !disk
                    .exists(&file)
                    .await
                    .map_err(|error| AnchorError::Unreachable(error.to_string()))?
                {
                    return Ok(None);
                }
                let bytes = disk
                    .get(&file)
                    .await
                    .map_err(|error| AnchorError::Unreachable(error.to_string()))?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
        };
        stored
            .map(|json| AnchorPayload::decode(&json).map_err(|error| AnchorError::Invalid(error.to_string())))
            .transpose()
    }

    async fn publish(self, config: &SentinelConfig, payload: &AnchorPayload) -> Result<(), String> {
        let json = payload.encode().map_err(|error| error.to_string())?;
        match self {
            Self::Log => {
                tracing::info!(
                    payload = %json,
                    conn = %payload.connection,
                    seq = payload.seq,
                    root = %payload.root,
                    kid = %payload.key_id,
                    "sentinel.anchor"
                );
                Ok(())
            }
            Self::Cache => {
                let key = format!("{}:{}", config.anchor_cache_key, payload.connection);
                anchor_cache_put(config, &key, json)
                    .await
                    .map_err(|error| format!("anchor [cache] could not write [{key}]: {error}"))
            }
            Self::Filesystem => {
                let disk = laravel::storage::disk(&config.anchor_disk).map_err(|error| error.to_string())?;
                let directory = Self::directory(config, &payload.connection);
                let numbered = format!("{directory}/{}.json", payload.seq);
                if disk.exists(&numbered).await.map_err(|error| error.to_string())? {
                    let held = disk.get(&numbered).await.map_err(|error| error.to_string())?;
                    if held.as_ref() != json.as_bytes() {
                        return Err(format!("anchor [filesystem] already holds another seq {}", payload.seq));
                    }
                } else {
                    disk.put(&numbered, json.clone())
                        .await
                        .map_err(|error| error.to_string())?;
                }
                disk.put(&format!("{directory}/latest.json"), json)
                    .await
                    .map_err(|error| error.to_string())
            }
        }
    }
}

enum AnchorError {
    Invalid(String),
    Unreachable(String),
}

/// Publishes a checkpoint to every configured anchor (PHP's `AnchorManager::publish`).
pub(crate) async fn publish(
    config: &SentinelConfig,
    payload: &AnchorPayload,
    only_lagging: bool,
) -> Result<Vec<AnchorPublication>, SentinelError> {
    let mut publications = Vec::new();
    for name in config.anchor_names() {
        let anchor = ResolvedAnchor::named(config, &name)?;
        let outcome: Result<bool, String> = async {
            let latest = match anchor.latest(config, &payload.connection).await {
                Ok(latest) => latest,
                Err(AnchorError::Invalid(error) | AnchorError::Unreachable(error)) => return Err(error),
            };
            if let Some(held) = &latest {
                guard(&name, held).await?;
            }
            let lagging = match &latest {
                None => !anchor.write_only(),
                Some(held) => held.seq < payload.seq,
            };
            if only_lagging && !lagging {
                return Ok(false);
            }
            if latest.as_ref().is_none_or(|held| held.seq < payload.seq) {
                anchor.publish(config, payload).await?;
            }
            Ok(true)
        }
        .await;
        match outcome {
            Ok(false) => {}
            Ok(true) => publications.push(AnchorPublication {
                anchor: name,
                published: true,
                error: None,
            }),
            Err(error) => {
                let error: String = error.chars().take(300).collect();
                fire(AnchorPublishFailed {
                    anchor: name.clone(),
                    connection: payload.connection.clone(),
                    seq: payload.seq,
                    error: error.clone(),
                })
                .await;
                tracing::warn!(anchor = %name, connection = %payload.connection, seq = payload.seq, error = %error, "Sentinel: an anchor did not accept the newest checkpoint.");
                publications.push(AnchorPublication {
                    anchor: name,
                    published: false,
                    error: Some(error),
                });
            }
        }
    }
    Ok(publications)
}

async fn guard(name: &str, held: &AnchorPayload) -> Result<(), String> {
    let local: Option<RawCheckpoint> = checkpoints()
        .filter(db::col("seq").eq(held.seq))
        .first()
        .await
        .map_err(|error| error.to_string())?;
    match local {
        None => {
            let tail = checkpoints()
                .order_by(db::col("seq").desc())
                .first()
                .await
                .map_err(|error| error.to_string())?
                .map_or(0, |tail: RawCheckpoint| tail.seq);
            Err(format!("anchor [{name}] holds seq {}, the database {tail}", held.seq))
        }
        Some(local) if local.root != held.root => Err(format!(
            "anchor [{name}] holds seq {} with another root than the database",
            held.seq
        )),
        Some(_) => Ok(()),
    }
}

/// One ledger verification finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerFinding {
    /// What.
    pub kind: LedgerFindingKind,
    /// The checkpoint sequence.
    pub seq: Option<i64>,
    /// The entry.
    pub entry_id: Option<i64>,
    /// The morph type.
    pub sealable_type: Option<String>,
    /// The key.
    pub sealable_id: Option<crate::HostKey>,
    /// The seal.
    pub seal: Option<String>,
    /// Details.
    pub detail: String,
    /// The connection.
    pub connection: Option<String>,
}

impl LedgerFinding {
    /// Whether it's a violation (not a warning).
    pub const fn is_violation(&self) -> bool {
        self.kind.is_violation()
    }
}

/// What ledger verification found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerReport {
    /// Checkpoints checked.
    pub checkpoints: u64,
    /// Entries checked.
    pub entries: u64,
    /// Anchors checked.
    pub anchors_checked: u64,
    /// Everything found.
    pub findings: Vec<LedgerFinding>,
}

impl LedgerReport {
    /// No findings at all.
    pub const fn clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// The violations (warnings left out).
    pub fn violations(&self) -> Vec<&LedgerFinding> {
        self.findings.iter().filter(|finding| finding.is_violation()).collect()
    }

    /// Whether any finding is of these kinds.
    pub fn has(&self, kinds: &[LedgerFindingKind]) -> bool {
        self.findings.iter().any(|finding| kinds.contains(&finding.kind))
    }
}

/// Options of a ledger verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerVerifyOptions {
    /// Also check every seal head against its row and seal (the default).
    pub entities: bool,
    /// The page size (1000 by default).
    pub chunk: usize,
    /// An anchor payload the operator kept elsewhere.
    pub manual_anchor: Option<AnchorPayload>,
}

impl Default for LedgerVerifyOptions {
    fn default() -> Self {
        Self {
            entities: true,
            chunk: 1000,
            manual_anchor: None,
        }
    }
}

struct Run<'a> {
    config: &'a SentinelConfig,
    connection: String,
    findings: Vec<LedgerFinding>,
    checkpoints: u64,
    entries: u64,
    anchors: u64,
    rings: BTreeMap<(String, String), Vec<String>>,
}

impl Run<'_> {
    fn add(&mut self, kind: LedgerFindingKind, detail: String, seq: Option<i64>, entry: Option<&RawEntry>) {
        self.findings.push(LedgerFinding {
            kind,
            seq,
            entry_id: entry.map(|entry| entry.id),
            sealable_type: entry.map(|entry| entry.sealable_type.clone()),
            sealable_id: entry.map(|entry| entry.sealable_id),
            seal: entry.map(|entry| entry.seal.clone()),
            detail,
            connection: Some(self.connection.clone()),
        });
    }

    fn rings_for(&mut self, entry: &RawEntry) -> Vec<String> {
        let key = (entry.sealable_type.clone(), entry.seal.clone());
        if let Some(rings) = self.rings.get(&key) {
            return rings.clone();
        }
        let rings = crate::manager::sealables::find(&entry.sealable_type)
            .and_then(|registered| (registered.rings)(self.config, &entry.seal))
            .unwrap_or_else(|| self.config.ledger_rings());
        self.rings.insert(key, rings.clone());
        rings
    }
}

/// Verifies the ledger of every connection in `ledger_connections` (PHP: a null connection in
/// `LedgerVerifyOptions`), one after the other, into one report.
pub(crate) async fn verify(stores: &KeyStores, options: &LedgerVerifyOptions) -> Result<LedgerReport, SentinelError> {
    let mut report = LedgerReport {
        checkpoints: 0,
        entries: 0,
        anchors_checked: 0,
        findings: Vec::new(),
    };
    let mut manual_matched = false;
    for connection in &stores.config().ledger_connections {
        let connection = connection.as_deref().filter(|name| !name.trim().is_empty());
        let name = on_connection(connection, || async { connection_name() }).await;
        let mut scoped = options.clone();
        scoped.manual_anchor = options.manual_anchor.clone().filter(|manual| manual.connection == name);
        manual_matched |= scoped.manual_anchor.is_some();
        let one = on_connection(connection, || verify_one(stores, &scoped)).await?;
        report.checkpoints += one.checkpoints;
        report.entries += one.entries;
        report.anchors_checked += one.anchors_checked;
        report.findings.extend(one.findings);
    }
    if let Some(manual) = &options.manual_anchor
        && !manual_matched
    {
        report.findings.push(LedgerFinding {
            kind: LedgerFindingKind::AnchorInvalid,
            seq: Some(manual.seq),
            entry_id: None,
            sealable_type: None,
            sealable_id: None,
            seal: None,
            detail: "manual anchor names an unverified connection".to_owned(),
            connection: Some(manual.connection.clone()),
        });
    }
    Ok(report)
}

/// Verifies the ledger of the current connection: checkpoints, the chain, entry MACs, anchors,
/// the backlog, orphans and (with `entities`) every head against its row and seal.
async fn verify_one(stores: &KeyStores, options: &LedgerVerifyOptions) -> Result<LedgerReport, SentinelError> {
    let config = stores.config();
    let mut run = Run {
        config,
        connection: connection_name(),
        findings: Vec::new(),
        checkpoints: 0,
        entries: 0,
        anchors: 0,
        rings: BTreeMap::new(),
    };
    let chunk = options.chunk.max(1);
    let tail = verify_checkpoints(stores, &mut run, chunk).await?;
    for name in config.anchor_names() {
        let anchor = ResolvedAnchor::named(config, &name)?;
        let latest = anchor.latest(config, &run.connection).await;
        check_anchor(stores, &name, latest, tail.as_ref(), &mut run).await?;
    }
    if let Some(manual) = &options.manual_anchor {
        check_anchor(stores, "manual", Ok(Some(manual.clone())), tail.as_ref(), &mut run).await?;
    }
    pending(stores, &mut run, chunk).await?;
    orphans(stores, &mut run, chunk).await?;
    if options.entities {
        heads(stores, &mut run, chunk).await?;
    }
    let violations: Vec<LedgerFindingKind> = run
        .findings
        .iter()
        .filter(|finding| finding.is_violation())
        .map(|finding| finding.kind)
        .collect();
    if !violations.is_empty() {
        fire(LedgerIntegrityViolated {
            connection: run.connection.clone(),
            findings: violations,
        })
        .await;
    }
    Ok(LedgerReport {
        checkpoints: run.checkpoints,
        entries: run.entries,
        anchors_checked: run.anchors,
        findings: run.findings,
    })
}

async fn verify_checkpoints(
    stores: &KeyStores,
    run: &mut Run<'_>,
    chunk: usize,
) -> Result<Option<RawCheckpoint>, SentinelError> {
    let mut previous: Option<RawCheckpoint> = None;
    let mut expected = 1;
    let mut after = i64::MIN;
    loop {
        let page: Vec<RawCheckpoint> = checkpoints()
            .filter(db::col("seq").gt(after))
            .order_by(db::col("seq"))
            .limit(chunk as u64)
            .get()
            .await?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        for checkpoint in page {
            let seq = checkpoint.seq;
            run.checkpoints += 1;
            if seq != expected {
                run.add(
                    LedgerFindingKind::CheckpointGap,
                    format!("expected seq {expected}"),
                    Some(seq),
                    None,
                );
            }
            if checkpoint.previous_digest.as_deref() != previous.as_ref().map(|previous| previous.root.as_str()) {
                run.add(
                    LedgerFindingKind::ChainBroken,
                    "previous_digest does not match the previous checkpoint root".to_owned(),
                    Some(seq),
                    None,
                );
            }
            if let Some(problem) = checkpoint_problem(stores, &checkpoint).await? {
                run.add(LedgerFindingKind::CheckpointInvalid, problem, Some(seq), None);
            }
            recompute(stores, &checkpoint, run, chunk).await?;
            expected = seq + 1;
            previous = Some(checkpoint);
        }
    }
    Ok(previous)
}

async fn recompute(
    stores: &KeyStores,
    checkpoint: &RawCheckpoint,
    run: &mut Run<'_>,
    chunk: usize,
) -> Result<(), SentinelError> {
    let mut state = chain::start(checkpoint.previous_digest.as_deref());
    let mut ids = Vec::new();
    let mut after = 0;
    loop {
        let page: Vec<RawEntry> = entries()
            .filter(db::col("checkpoint_id").eq(checkpoint.id))
            .filter(db::col("id").gt(after))
            .order_by(db::col("id"))
            .limit(chunk as u64)
            .get()
            .await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        for entry in page {
            state = chain::next(&state, &entry.leaf(&run.config.context));
            ids.push(entry.id);
            check_entry(stores, &entry, run, Some(checkpoint.seq)).await?;
        }
    }
    let matches = !ids.is_empty()
        && i64::try_from(ids.len()).ok() == Some(checkpoint.entries)
        && ids.iter().min() == Some(&checkpoint.first_entry_id)
        && ids.iter().max() == Some(&checkpoint.last_entry_id)
        && chain::root(&state) == checkpoint.root;
    if !matches {
        run.add(
            LedgerFindingKind::CheckpointMismatch,
            "the entries no longer hash to the checkpoint root".to_owned(),
            Some(checkpoint.seq),
            None,
        );
    }
    Ok(())
}

async fn check_entry(
    stores: &KeyStores,
    entry: &RawEntry,
    run: &mut Run<'_>,
    seq: Option<i64>,
) -> Result<(), SentinelError> {
    run.entries += 1;
    let rings = run.rings_for(entry);
    if !verify_entry(stores, entry, None, &rings, true).await? {
        run.add(
            LedgerFindingKind::EntryInvalid,
            "the entry MAC does not verify".to_owned(),
            seq,
            Some(entry),
        );
    }
    Ok(())
}

/// The ledger key of a ring, or why it can't be used.
async fn ledger_key(stores: &KeyStores, ring: &str, key_id: &str) -> Result<Result<SealingKey, String>, SentinelError> {
    if !stores.config().ledger_rings().iter().any(|name| name == ring) {
        return Ok(Err("ring_not_accepted".to_owned()));
    }
    let key = match stores.find(ring, key_id).await {
        Ok(key) => key,
        Err(SentinelError::UnknownRing(_) | SentinelError::InvalidConfiguration { .. }) => None,
        Err(error) => return Err(error),
    };
    Ok(match key {
        None => Err("not_found".to_owned()),
        Some(key) if key.status == KeyStatus::Pending => Err("pending".to_owned()),
        Some(key) if key.status == KeyStatus::Revoked => Err("revoked_key".to_owned()),
        Some(key) => Ok(key),
    })
}

async fn checkpoint_problem(stores: &KeyStores, checkpoint: &RawCheckpoint) -> Result<Option<String>, SentinelError> {
    let key = match ledger_key(stores, &checkpoint.ring, &checkpoint.key_id).await? {
        Ok(key) => key,
        Err(problem) => return Ok(Some(problem)),
    };
    if checkpoint.algorithm != key.algorithm().as_str() {
        return Ok(Some("algorithm_mismatch".to_owned()));
    }
    let Ok(mac) = base64url::decode(&checkpoint.mac) else {
        return Ok(Some("malformed".to_owned()));
    };
    let message = CheckpointMessage {
        context: stores.config().context.clone(),
        sequence: u64::try_from(checkpoint.seq).unwrap_or_default(),
        first_entry_id: u64::try_from(checkpoint.first_entry_id).unwrap_or_default(),
        last_entry_id: u64::try_from(checkpoint.last_entry_id).unwrap_or_default(),
        entries: u64::try_from(checkpoint.entries).unwrap_or_default(),
        root: checkpoint.root.clone(),
        previous: checkpoint.previous_digest.clone(),
        ring: key.ring.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm(),
        at: checkpoint.created_at,
    };
    Ok((!signers::verify(&key, Purpose::Ledger, &message.bytes()?, &mac)).then(|| "mac".to_owned()))
}

#[allow(clippy::too_many_lines)] // one step-by-step port of PHP's `LedgerVerifier::checkAnchor`
async fn check_anchor(
    stores: &KeyStores,
    name: &str,
    latest: Result<Option<AnchorPayload>, AnchorError>,
    tail: Option<&RawCheckpoint>,
    run: &mut Run<'_>,
) -> Result<(), SentinelError> {
    let payload = match latest {
        Ok(Some(payload)) => payload,
        Ok(None) => return Ok(()),
        Err(AnchorError::Invalid(error)) => {
            run.anchors += 1;
            run.add(
                LedgerFindingKind::AnchorInvalid,
                format!("anchor [{name}]: {error}"),
                None,
                None,
            );
            return Ok(());
        }
        Err(AnchorError::Unreachable(error)) => {
            run.add(
                LedgerFindingKind::AnchorUnreachable,
                format!("anchor [{name}]: {error}"),
                None,
                None,
            );
            return Ok(());
        }
    };
    run.anchors += 1;
    let key = if payload.connection == run.connection {
        ledger_key(stores, &payload.ring, &payload.key_id).await?
    } else {
        Err("connection".to_owned())
    };
    let key = match key {
        Ok(key) if key.algorithm() == payload.algorithm => key,
        Ok(_) => {
            run.add(
                LedgerFindingKind::AnchorInvalid,
                format!("anchor [{name}]: algorithm_mismatch"),
                Some(payload.seq),
                None,
            );
            return Ok(());
        }
        Err(problem) => {
            run.add(
                LedgerFindingKind::AnchorInvalid,
                format!("anchor [{name}]: {problem}"),
                Some(payload.seq),
                None,
            );
            return Ok(());
        }
    };
    let tail_seq = tail.map_or(0, |tail| tail.seq);
    let local: Option<RawCheckpoint> = checkpoints().filter(db::col("seq").eq(payload.seq)).first().await?;
    let local = match local {
        None if payload.seq > tail_seq => {
            run.add(
                LedgerFindingKind::AnchorAhead,
                format!("anchor [{name}] holds seq {}, the database {tail_seq}", payload.seq),
                Some(payload.seq),
                None,
            );
            return Ok(());
        }
        Some(local) if local.root == payload.root => local,
        _ => {
            run.add(
                LedgerFindingKind::AnchorMismatch,
                format!("anchor [{name}]: the checkpoint root differs"),
                Some(payload.seq),
                None,
            );
            return Ok(());
        }
    };
    let message = CheckpointMessage {
        context: run.config.context.clone(),
        sequence: u64::try_from(payload.seq).unwrap_or_default(),
        first_entry_id: u64::try_from(local.first_entry_id).unwrap_or_default(),
        last_entry_id: u64::try_from(local.last_entry_id).unwrap_or_default(),
        entries: u64::try_from(local.entries).unwrap_or_default(),
        root: payload.root.clone(),
        previous: local.previous_digest.clone(),
        ring: payload.ring.clone(),
        key_id: payload.key_id.clone(),
        algorithm: key.algorithm(),
        at: payload.at,
    };
    let valid = base64url::decode(&payload.mac).is_ok_and(|mac| {
        message
            .bytes()
            .is_ok_and(|bytes| signers::verify(&key, Purpose::Ledger, &bytes, &mac))
    });
    if !valid {
        run.add(
            LedgerFindingKind::AnchorInvalid,
            format!("anchor [{name}]: mac"),
            Some(payload.seq),
            None,
        );
    }
    Ok(())
}

async fn pending(stores: &KeyStores, run: &mut Run<'_>, chunk: usize) -> Result<(), SentinelError> {
    let seconds = run.config.backlog_warning_seconds;
    let threshold = clock::now()
        .checked_sub(laravel::time::SignedDuration::from_secs(seconds))
        .unwrap_or(Timestamp::MIN);
    let mut stale = 0;
    let mut after = 0;
    loop {
        let page: Vec<RawEntry> = entries()
            .filter(db::col("checkpoint_id").is_null())
            .filter(db::col("id").gt(after))
            .order_by(db::col("id"))
            .limit(chunk as u64)
            .get()
            .await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        for entry in page {
            check_entry(stores, &entry, run, None).await?;
            if entry.occurred_at < threshold {
                stale += 1;
            }
        }
    }
    if stale > 0 {
        run.add(
            LedgerFindingKind::Backlog,
            format!(
                "{stale} entries are older than {seconds}s and not checkpointed (is sentinel:checkpoint scheduled?)"
            ),
            None,
            None,
        );
    }
    Ok(())
}

async fn orphans(stores: &KeyStores, run: &mut Run<'_>, chunk: usize) -> Result<(), SentinelError> {
    let mut after = 0;
    loop {
        let page: Vec<RawEntry> = entries()
            .filter(db::col("checkpoint_id").is_not_null())
            .filter(db::col("id").gt(after))
            .order_by(db::col("id"))
            .limit(chunk as u64)
            .get()
            .await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        let claimed: Vec<i64> = page.iter().filter_map(|entry| entry.checkpoint_id).collect();
        let existing: Vec<i64> = db::table("sentinel_checkpoints")
            .filter(db::col("id").is_in(claimed))
            .pluck("id")
            .await?;
        for entry in page {
            let Some(checkpoint) = entry.checkpoint_id else {
                continue;
            };
            if existing.contains(&checkpoint) {
                continue;
            }
            run.add(
                LedgerFindingKind::OrphanEntry,
                format!("the entry claims checkpoint {checkpoint}, which does not exist"),
                None,
                Some(&entry),
            );
            check_entry(stores, &entry, run, None).await?;
        }
    }
    Ok(())
}

async fn heads(stores: &KeyStores, run: &mut Run<'_>, chunk: usize) -> Result<(), SentinelError> {
    let mut after = 0;
    loop {
        let page: Vec<RawEntry> = entries()
            .filter(db::col("id").gt(after))
            .order_by(db::col("id"))
            .limit(chunk as u64)
            .get()
            .await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        for entry in page {
            let newer = db::table("sentinel_ledger")
                .filter(db::col("sealable_type").eq(entry.sealable_type.as_str()))
                .filter(db::col("sealable_id").eq(entry.sealable_id))
                .filter(db::col("seal").eq(entry.seal.as_str()))
                .filter(db::col("version").gt(entry.version))
                .exists()
                .await?;
            if newer {
                continue;
            }
            let rings = run.rings_for(&entry);
            if entry.event().is_some_and(SealEvent::is_tombstone)
                && verify_entry(stores, &entry, None, &rings, true).await?
            {
                continue;
            }
            let Some(registered) = crate::manager::sealables::find(&entry.sealable_type) else {
                run.add(
                    LedgerFindingKind::EntityDeleted,
                    "the model class cannot be resolved".to_owned(),
                    None,
                    Some(&entry),
                );
                continue;
            };
            if !(registered.exists)(entry.sealable_id).await? {
                run.add(
                    LedgerFindingKind::EntityDeleted,
                    format!("the row is gone without a tombstone (ledger at v{})", entry.version),
                    None,
                    Some(&entry),
                );
                continue;
            }
            let at_version: Option<i64> = db::table("sentinel_seals")
                .filter(db::col("sealable_type").eq(entry.sealable_type.as_str()))
                .filter(db::col("sealable_id").eq(entry.sealable_id))
                .filter(db::col("seal").eq(entry.seal.as_str()))
                .value("version")
                .await?;
            match at_version {
                None => run.add(
                    LedgerFindingKind::SealMissing,
                    format!("the seal row is gone (ledger at v{})", entry.version),
                    None,
                    Some(&entry),
                ),
                Some(version) if version < entry.version => run.add(
                    LedgerFindingKind::SealRolledBack,
                    format!("the seal row is at v{version}, the ledger at v{}", entry.version),
                    None,
                    Some(&entry),
                ),
                Some(_) => {}
            }
        }
    }
    Ok(())
}
