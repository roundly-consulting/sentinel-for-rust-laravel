//! Idempotency keys (draft-ietf-httpapi-idempotency-key-header-07): key parsing, fingerprints,
//! stored responses and the database store's state machine (PHP's `Idempotency` namespace).

use bytes::Bytes;
use crypto_for_rust_laravel::codec::{base64, base64url};
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, constant_time_equals};
use crypto_for_rust_laravel::random;
use laravel::db::{self, values};
use laravel::time::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical::{Jv, binary_safe, encode};
use crate::config::{IdempotencyConfig, SentinelConfig};
use crate::enums::{IdempotencyOutcome, IdempotencyRejection};
use crate::error::SentinelError;
use crate::http::sf::{self, Bare};
use crate::keys::cipher;
use crate::models::IdempotencyKey;
use crate::support::{clock, on_connection};

/// The shortest TTL of a callback key.
pub const MIN_TTL: i64 = 60;
/// The longest TTL of a callback key (30 days).
pub const MAX_TTL: i64 = 2_592_000;
/// The longest lease of a callback key.
pub const MAX_LEASE: i64 = 86_400;
const PROCESSING: &str = "processing";
const COMPLETED: &str = "completed";
const STORE: &str = "database";

fn rejection(rejection: IdempotencyRejection) -> SentinelError {
    SentinelError::Idempotency {
        rejection,
        retry_after: None,
    }
}

/// Parses an `Idempotency-Key` value: an RFC 9651 string, or (when accepted) a bare token of
/// visible ASCII, within the configured length.
///
/// # Errors
///
/// [`IdempotencyRejection::Invalid`].
pub fn parse_key(config: &IdempotencyConfig, value: &str) -> Result<String, SentinelError> {
    let value = value.trim_matches(' ');
    let key = match sf::parse_item(value) {
        Ok(item) => match item.value {
            Bare::String(key) => Some(key),
            _ => None,
        },
        Err(_) => None,
    };
    let key = key.or_else(|| {
        (config.accept_unquoted
            && !value.is_empty()
            && value.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
            && !value.starts_with('"'))
        .then(|| value.to_owned())
    });
    match key {
        Some(key) if key.len() >= config.min_length && key.len() <= config.max_length => Ok(key),
        _ => Err(rejection(IdempotencyRejection::Invalid)),
    }
}

fn digest_of(parts: &Jv) -> String {
    base64url::encode(Digest::new(HashAlgorithm::Sha256).raw(encode(parts).unwrap_or_default().as_bytes()))
}

fn bytes_digest(bytes: &[u8]) -> String {
    base64url::encode(Digest::new(HashAlgorithm::Sha256).raw(bytes))
}

/// The stored digest of a key: `sentinel.idem/1` over scope, route and key.
pub fn key_digest(scope: &str, route: &str, key: &[u8]) -> String {
    digest_of(&Jv::List(vec![
        Jv::str("sentinel.idem/1"),
        binary_safe(Some(scope.as_bytes())),
        binary_safe(Some(route.as_bytes())),
        binary_safe(Some(key)),
    ]))
}

/// The fingerprint of a request: method, path, query, content type and the body's digest.
pub fn request_fingerprint(method: &str, path: &str, query: &str, content_type: &str, body: &[u8]) -> String {
    let path = if path.is_empty() { "/" } else { path };
    digest_of(&Jv::List(vec![
        Jv::str("sentinel.idem-fp/1"),
        binary_safe(Some(method.to_ascii_uppercase().as_bytes())),
        binary_safe(Some(path.as_bytes())),
        binary_safe(Some(query.as_bytes())),
        binary_safe(Some(content_type.as_bytes())),
        Jv::Str(bytes_digest(body)),
    ]))
}

/// The fingerprint of a callback run (`run()`).
pub fn call_fingerprint(fingerprint: Option<&str>) -> String {
    digest_of(&Jv::List(vec![
        Jv::str("sentinel.idem-fp/1"),
        Jv::str("call"),
        binary_safe(Some(fingerprint.unwrap_or_default().as_bytes())),
    ]))
}

/// A stored response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseSnapshot {
    /// The status.
    pub status: u16,
    /// Replayed headers, names lowercase, in order.
    pub headers: Vec<(String, Vec<Vec<u8>>)>,
    /// The body.
    pub body: Vec<u8>,
    /// Whether it can be replayed.
    pub replayable: bool,
}

fn json_string(value: &str) -> String {
    // PHP's json_encode with unescaped slashes and Unicode, but escaped U+2028/U+2029.
    let mut out = encode(&Jv::str(value)).unwrap_or_default();
    if out.contains(['\u{2028}', '\u{2029}']) {
        out = out.replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029");
    }
    out
}

impl ResponseSnapshot {
    /// A snapshot of a response; one larger than `max_bytes` isn't replayable.
    pub fn of(status: u16, headers: &http::HeaderMap, body: &[u8], replayed: &[String], max_bytes: usize) -> Self {
        if body.len() > max_bytes {
            return Self::unreplayable(status);
        }
        let mut kept: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
        for (name, value) in headers {
            let name = name.as_str().to_ascii_lowercase();
            if name == "set-cookie" || !replayed.iter().any(|kept| kept.eq_ignore_ascii_case(&name)) {
                continue;
            }
            match kept.iter_mut().find(|(kept, _)| *kept == name) {
                Some((_, values)) => values.push(value.as_bytes().to_vec()),
                None => kept.push((name, vec![value.as_bytes().to_vec()])),
            }
        }
        Self {
            status,
            headers: kept,
            body: body.to_vec(),
            replayable: true,
        }
    }

    /// A snapshot of a callback's JSON result.
    ///
    /// # Errors
    ///
    /// A value that doesn't serialize.
    pub fn for_value<T: Serialize>(value: &T) -> Result<Self, SentinelError> {
        Ok(Self {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(value)?,
            replayable: true,
        })
    }

    /// A completed but unreplayable result.
    pub const fn unreplayable(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            replayable: false,
        }
    }

    /// The stored JSON (`{"v":1,…}`), byte for byte PHP's.
    pub fn to_json(&self) -> String {
        let body_utf8 = std::str::from_utf8(&self.body).ok();
        let text_headers = self
            .headers
            .iter()
            .all(|(_, values)| values.iter().all(|value| std::str::from_utf8(value).is_ok()));
        let headers = if self.headers.is_empty() {
            "[]".to_owned()
        } else {
            let members: Vec<String> = self
                .headers
                .iter()
                .map(|(name, values)| {
                    let values: Vec<String> = values
                        .iter()
                        .map(|value| {
                            if text_headers {
                                json_string(&String::from_utf8_lossy(value))
                            } else {
                                json_string(&base64::encode(value))
                            }
                        })
                        .collect();
                    format!("{}:[{}]", json_string(name), values.join(","))
                })
                .collect();
            format!("{{{}}}", members.join(","))
        };
        let body = body_utf8.map_or_else(|| json_string(&base64::encode(&self.body)), json_string);
        format!(
            "{{\"v\":1,\"status\":{},\"headers\":{headers},\"header_encoding\":\"{}\",\"encoding\":\"{}\",\"body\":{body}}}",
            self.status,
            if text_headers { "utf8" } else { "base64" },
            if body_utf8.is_some() { "utf8" } else { "base64" },
        )
    }

    /// Reads the stored JSON.
    ///
    /// # Errors
    ///
    /// A malformed record.
    pub fn from_json(json: &str) -> Result<Self, SentinelError> {
        let corrupt =
            |problem: &str| SentinelError::CorruptRecord(format!("An idempotency record is unusable: {problem}."));
        let data: serde_json::Value =
            serde_json::from_str(json).map_err(|_| corrupt("the stored response is not JSON"))?;
        let malformed = || corrupt("the stored response is malformed");
        let (Some(1), Some(status), Some(body)) = (
            data.get("v").and_then(serde_json::Value::as_i64),
            data.get("status").and_then(serde_json::Value::as_u64),
            data.get("body").and_then(serde_json::Value::as_str),
        ) else {
            return Err(malformed());
        };
        let base64_headers = data.get("header_encoding").and_then(serde_json::Value::as_str) == Some("base64");
        let mut headers = Vec::new();
        match data.get("headers") {
            Some(serde_json::Value::Object(members)) => {
                for (name, values) in members {
                    let serde_json::Value::Array(values) = values else {
                        return Err(malformed());
                    };
                    let mut decoded = Vec::new();
                    for value in values.iter().filter_map(serde_json::Value::as_str) {
                        decoded.push(if base64_headers {
                            base64::decode(value).map_err(|_| malformed())?
                        } else {
                            value.as_bytes().to_vec()
                        });
                    }
                    headers.push((name.clone(), decoded));
                }
            }
            Some(serde_json::Value::Array(items)) if items.is_empty() => {}
            _ => return Err(malformed()),
        }
        let body = if data.get("encoding").and_then(serde_json::Value::as_str) == Some("base64") {
            base64::decode(body).map_err(|_| malformed())?
        } else {
            body.as_bytes().to_vec()
        };
        Ok(Self {
            status: u16::try_from(status).map_err(|_| malformed())?,
            headers,
            body,
            replayable: true,
        })
    }

    /// The replayed response, marked with `replay_header: true`.
    pub fn to_response(&self, replay_header: &str) -> http::Response<Bytes> {
        let mut response = http::Response::new(Bytes::from(self.body.clone()));
        *response.status_mut() = http::StatusCode::from_u16(self.status).unwrap_or(http::StatusCode::OK);
        for (name, values) in &self.headers {
            if let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) {
                for value in values {
                    if let Ok(value) = http::HeaderValue::from_bytes(value) {
                        response.headers_mut().append(name.clone(), value);
                    }
                }
            }
        }
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(replay_header.to_ascii_lowercase().as_bytes()),
            http::HeaderValue::from_str("true"),
        ) {
            response.headers_mut().insert(name, value);
        }
        response
    }
}

/// One idempotent request. Its `Debug` redacts the claim token.
#[derive(Clone, PartialEq, Eq)]
pub struct IdempotentRequest {
    /// The key digest.
    pub key_digest: String,
    /// The scope.
    pub scope: String,
    /// The request fingerprint.
    pub fingerprint: String,
    /// Seconds the key lives.
    pub ttl: i64,
    /// The claim token, once owned.
    pub owner_token: Option<String>,
    /// Seconds the claim holds (the configured lock otherwise).
    pub lease: Option<i64>,
}

impl std::fmt::Debug for IdempotentRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdempotentRequest")
            .field("key_digest", &self.key_digest)
            .field("scope", &self.scope)
            .field("fingerprint", &self.fingerprint)
            .field("ttl", &self.ttl)
            .field("owner_token", &self.owner_token.as_ref().map(|_| "[redacted]"))
            .field("lease", &self.lease)
            .finish()
    }
}

impl IdempotentRequest {
    fn identity(&self, store: &str) -> String {
        encode(&Jv::Object(vec![
            ("key".to_owned(), Jv::str(&self.key_digest)),
            ("scope".to_owned(), Jv::str(&self.scope)),
            ("store".to_owned(), Jv::str(store)),
            ("v".to_owned(), Jv::str("sentinel.idempotent-response/1")),
        ]))
        .unwrap_or_default()
    }
}

/// Seals a snapshot for storage (encrypted unless `encrypt` is off).
///
/// # Errors
///
/// No `APP_KEY`.
pub fn seal(snapshot: &ResponseSnapshot, request: &IdempotentRequest, encrypt: bool) -> Result<String, SentinelError> {
    seal_in(STORE, snapshot, request, encrypt)
}

/// Seals a snapshot for the store `store` (`database`, `cache`): the payload is bound to it, so
/// one store's record never opens in another.
///
/// # Errors
///
/// No `APP_KEY`.
pub fn seal_in(
    store: &str,
    snapshot: &ResponseSnapshot,
    request: &IdempotentRequest,
    encrypt: bool,
) -> Result<String, SentinelError> {
    let json = snapshot.to_json();
    if encrypt {
        cipher::encrypt(
            cipher::IDEMPOTENT_RESPONSE,
            json.as_bytes(),
            request.identity(store).as_bytes(),
        )
    } else {
        Ok(json)
    }
}

/// Opens a stored snapshot; `None` when it can't be (another key, tampering, a plain record while
/// encryption is on).
pub fn open(payload: &str, request: &IdempotentRequest, encrypt: bool) -> Option<ResponseSnapshot> {
    open_in(STORE, payload, request, encrypt)
}

/// Opens a snapshot sealed for the store `store`.
pub fn open_in(store: &str, payload: &str, request: &IdempotentRequest, encrypt: bool) -> Option<ResponseSnapshot> {
    if payload.starts_with('{') {
        return if encrypt {
            None
        } else {
            ResponseSnapshot::from_json(payload).ok()
        };
    }
    let plaintext = cipher::decrypt(cipher::IDEMPOTENT_RESPONSE, payload, request.identity(store).as_bytes())
        .ok()
        .flatten()?;
    ResponseSnapshot::from_json(std::str::from_utf8(&plaintext).ok()?).ok()
}

/// What `begin` decided. Its `Debug` redacts the claim token.
#[derive(Clone, PartialEq, Eq)]
pub struct IdempotencyDecision {
    /// The outcome.
    pub outcome: IdempotencyOutcome,
    /// The stored response, for a replay.
    pub replay: Option<ResponseSnapshot>,
    /// The claim token, when the caller may proceed.
    pub owner_token: Option<String>,
    /// Seconds to wait, when in progress.
    pub retry_after: Option<u64>,
    /// When the key was first seen.
    pub first_seen_at: Option<Timestamp>,
}

impl std::fmt::Debug for IdempotencyDecision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdempotencyDecision")
            .field("outcome", &self.outcome)
            .field("replay", &self.replay)
            .field("owner_token", &self.owner_token.as_ref().map(|_| "[redacted]"))
            .field("retry_after", &self.retry_after)
            .field("first_seen_at", &self.first_seen_at)
            .finish()
    }
}

impl IdempotencyDecision {
    const fn of(outcome: IdempotencyOutcome) -> Self {
        Self {
            outcome,
            replay: None,
            owner_token: None,
            retry_after: None,
            first_seen_at: None,
        }
    }

    /// The rejection this decision answers with, if it isn't proceed or replay.
    pub fn rejection(&self) -> Option<SentinelError> {
        let rejection = match self.outcome {
            IdempotencyOutcome::Proceed if self.owner_token.is_some() => return None,
            IdempotencyOutcome::Replay if self.replay.is_some() => return None,
            IdempotencyOutcome::Reused => IdempotencyRejection::Reused,
            IdempotencyOutcome::InProgress => {
                return Some(SentinelError::Idempotency {
                    rejection: IdempotencyRejection::InProgress,
                    retry_after: Some(self.retry_after.unwrap_or(1)),
                });
            }
            _ => IdempotencyRejection::Unavailable,
        };
        Some(rejection_error(rejection))
    }
}

fn rejection_error(rejection: IdempotencyRejection) -> SentinelError {
    SentinelError::Idempotency {
        rejection,
        retry_after: None,
    }
}

fn plus(at: Timestamp, seconds: i64) -> Timestamp {
    at.checked_add(SignedDuration::from_secs(seconds)).unwrap_or(at)
}

/// Claims a key (or decides replay, reuse, in progress, unavailable) in the configured store.
///
/// # Errors
///
/// A store that can't be used, or its failure.
pub async fn begin(config: &SentinelConfig, request: &IdempotentRequest) -> Result<IdempotencyDecision, SentinelError> {
    store(config)?.begin(request).await
}

async fn database_begin(
    encrypt: bool,
    lock_seconds: i64,
    request: &IdempotentRequest,
) -> Result<IdempotencyDecision, SentinelError> {
    let now = clock::now();
    let token = random::token(43)?;
    let lease = request.lease.unwrap_or(lock_seconds);
    for _ in 0..3 {
        let inserted = db::table("sentinel_idempotency_keys")
            .insert_or_ignore(values! {
                key_digest: request.key_digest.as_str(),
                scope: request.scope.as_str(),
                fingerprint: request.fingerprint.as_str(),
                status: PROCESSING,
                owner_token: token.as_str(),
                locked_until: plus(now, lease),
                replayable: true,
                expires_at: plus(now, request.ttl),
                created_at: now,
                updated_at: now,
            })
            .await?;
        if inserted == 1 {
            return Ok(IdempotencyDecision {
                owner_token: Some(token),
                first_seen_at: Some(now),
                ..IdempotencyDecision::of(IdempotencyOutcome::Proceed)
            });
        }
        let request = request.clone();
        let token = token.clone();
        let decision = db::transaction(async move |_| decide(&request, now, &token, lease, encrypt).await).await?;
        if let Some(decision) = decision {
            return Ok(decision);
        }
    }
    Ok(IdempotencyDecision {
        retry_after: Some(1),
        ..IdempotencyDecision::of(IdempotencyOutcome::InProgress)
    })
}

async fn decide(
    request: &IdempotentRequest,
    now: Timestamp,
    token: &str,
    lease: i64,
    encrypt: bool,
) -> laravel::Result<Option<IdempotencyDecision>> {
    let Some(row) = IdempotencyKey::query()
        .filter(IdempotencyKey::key_digest.eq(request.key_digest.as_str()))
        .lock_for_update()
        .first()
        .await?
    else {
        return Ok(None);
    };
    let completed = row.status == COMPLETED;
    let created_at = row.created_at.unwrap_or(row.locked_until);
    let expired = row.expires_at <= now && (completed || row.locked_until <= now);
    let take_over = |expires_at: Timestamp, created_at: Timestamp| async move {
        let swapped = IdempotencyKey::query()
            .filter(IdempotencyKey::id.eq(row.id))
            .filter(IdempotencyKey::owner_token.eq(row.owner_token.as_str()))
            .update_values(values! {
                scope: request.scope.as_str(),
                fingerprint: request.fingerprint.as_str(),
                status: PROCESSING,
                owner_token: token,
                locked_until: plus(now, lease),
                response: Option::<String>::None,
                response_status: Option::<i64>::None,
                replayable: true,
                completed_at: Option::<Timestamp>::None,
                expires_at: expires_at,
                created_at: created_at,
                updated_at: now,
            })
            .await?;
        Ok::<_, laravel::Error>(if swapped == 1 {
            IdempotencyDecision {
                owner_token: Some(token.to_owned()),
                first_seen_at: Some(created_at),
                ..IdempotencyDecision::of(IdempotencyOutcome::Proceed)
            }
        } else {
            IdempotencyDecision {
                retry_after: Some(1),
                ..IdempotencyDecision::of(IdempotencyOutcome::InProgress)
            }
        })
    };
    if expired {
        return take_over(plus(now, request.ttl), now).await.map(Some);
    }
    let seen = Some(created_at);
    if !constant_time_equals(row.fingerprint.as_bytes(), request.fingerprint.as_bytes()) {
        return Ok(Some(IdempotencyDecision {
            first_seen_at: seen,
            ..IdempotencyDecision::of(IdempotencyOutcome::Reused)
        }));
    }
    if completed {
        let snapshot = if row.replayable {
            row.response
                .as_deref()
                .and_then(|payload| open(payload, request, encrypt))
        } else {
            None
        };
        return Ok(Some(match snapshot {
            Some(snapshot) => IdempotencyDecision {
                replay: Some(snapshot),
                first_seen_at: seen,
                ..IdempotencyDecision::of(IdempotencyOutcome::Replay)
            },
            None => IdempotencyDecision {
                first_seen_at: seen,
                ..IdempotencyDecision::of(IdempotencyOutcome::Unavailable)
            },
        }));
    }
    if row.locked_until > now {
        let wait = row.locked_until.as_microsecond() - now.as_microsecond();
        let seconds =
            u64::try_from(wait.div_euclid(1_000_000) + i64::from(wait.rem_euclid(1_000_000) > 0)).unwrap_or(1);
        return Ok(Some(IdempotencyDecision {
            retry_after: Some(seconds.max(1)),
            first_seen_at: seen,
            ..IdempotencyDecision::of(IdempotencyOutcome::InProgress)
        }));
    }
    take_over(row.expires_at, created_at).await.map(Some)
}

/// Stores the response of an owned request in the configured store: `false` when the claim was
/// lost.
///
/// # Errors
///
/// No `APP_KEY`, a store that can't be used, or its failure.
pub async fn complete(
    config: &SentinelConfig,
    request: &IdempotentRequest,
    snapshot: &ResponseSnapshot,
) -> Result<bool, SentinelError> {
    store(config)?.complete(request, snapshot).await
}

fn lost(request: &IdempotentRequest) {
    tracing::warn!(
        scope = %request.scope,
        "Sentinel: an idempotent request finished after losing its key to another request."
    );
}

async fn database_complete(
    encrypt: bool,
    request: &IdempotentRequest,
    snapshot: &ResponseSnapshot,
) -> Result<bool, SentinelError> {
    let Some(token) = &request.owner_token else {
        return Ok(false);
    };
    let now = clock::now();
    let response = if snapshot.replayable {
        Some(seal(snapshot, request, encrypt)?)
    } else {
        None
    };
    let affected = IdempotencyKey::query()
        .filter(IdempotencyKey::key_digest.eq(request.key_digest.as_str()))
        .filter(IdempotencyKey::owner_token.eq(token.as_str()))
        .filter(IdempotencyKey::status.eq(PROCESSING))
        .update_values(values! {
            status: COMPLETED,
            response: response,
            response_status: Some(i64::from(snapshot.status)),
            replayable: snapshot.replayable,
            completed_at: Some(now),
            updated_at: now,
        })
        .await?;
    if affected != 1 {
        lost(request);
        return Ok(false);
    }
    Ok(true)
}

/// Gives an owned key back (the handler failed) in the configured store: the next request may
/// proceed.
///
/// # Errors
///
/// A store that can't be used, or its failure.
pub async fn release(request: &IdempotentRequest) -> Result<(), SentinelError> {
    store(&SentinelConfig::current())?.release(request).await
}

async fn database_release(request: &IdempotentRequest) -> Result<(), SentinelError> {
    if let Some(token) = &request.owner_token {
        IdempotencyKey::query()
            .filter(IdempotencyKey::key_digest.eq(request.key_digest.as_str()))
            .filter(IdempotencyKey::owner_token.eq(token.as_str()))
            .filter(IdempotencyKey::status.eq(PROCESSING))
            .delete()
            .await?;
    }
    Ok(())
}

/// Forgets a key digest in the configured store; `true` when it was there.
///
/// # Errors
///
/// A store that can't be used, or its failure.
pub async fn forget(key_digest: &str) -> Result<bool, SentinelError> {
    store(&SentinelConfig::current())?.forget(key_digest).await
}

async fn database_forget(key_digest: &str) -> Result<bool, SentinelError> {
    Ok(IdempotencyKey::query()
        .filter(IdempotencyKey::key_digest.eq(key_digest))
        .delete()
        .await?
        > 0)
}

fn expired(now: Timestamp) -> laravel::db::Condition {
    IdempotencyKey::expires_at.le(now) & (IdempotencyKey::status.eq(COMPLETED) | IdempotencyKey::locked_until.le(now))
}

/// Deletes expired keys of the configured store; returns how many (a cache store expires its
/// own entries: always 0).
///
/// # Errors
///
/// A store that can't be used, or its failure.
pub async fn prune(now: Timestamp) -> Result<u64, SentinelError> {
    store(&SentinelConfig::current())?.prune(now).await
}

/// Counts expired keys of the configured store.
///
/// # Errors
///
/// A store that can't be used, or its failure.
pub async fn count_expired(now: Timestamp) -> Result<u64, SentinelError> {
    store(&SentinelConfig::current())?.count_expired(now).await
}

/// Where idempotency records live (PHP's `Contracts\IdempotencyStore`). The built-in stores are
/// `database` and `cache`; a host registers its own with [`crate::Drivers::idempotency_store`]
/// and names it in `SENTINEL_IDEMPOTENCY_STORE`.
#[package_toolkit_for_rust_laravel::async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Claims the key, or decides replay, reuse, in progress or unavailable.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn begin(&self, request: &IdempotentRequest) -> Result<IdempotencyDecision, SentinelError>;

    /// Stores the response of an owned request: `false` when the claim was lost.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn complete(&self, request: &IdempotentRequest, snapshot: &ResponseSnapshot) -> Result<bool, SentinelError>;

    /// Gives an owned key back.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn release(&self, request: &IdempotentRequest) -> Result<(), SentinelError>;

    /// Forgets a key digest: `true` when it was there.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn forget(&self, key_digest: &str) -> Result<bool, SentinelError>;

    /// Deletes expired records; returns how many.
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn prune(&self, now: Timestamp) -> Result<u64, SentinelError>;

    /// Counts expired records (a dry-run prune).
    ///
    /// # Errors
    ///
    /// The store's failure.
    async fn count_expired(&self, _now: Timestamp) -> Result<u64, SentinelError> {
        Ok(0)
    }
}

/// The `database` store: `sentinel_idempotency_keys`, on `SENTINEL_DB_CONNECTION`.
#[derive(Debug, Clone)]
pub struct DatabaseIdempotencyStore {
    encrypt: bool,
    lock_seconds: i64,
    connection: Option<String>,
}

impl DatabaseIdempotencyStore {
    /// The store over `config`.
    pub fn new(config: &SentinelConfig) -> Self {
        Self {
            encrypt: config.idempotency.encrypt,
            lock_seconds: config.idempotency.lock_seconds,
            connection: crate::support::key_connection(config.connection.as_deref()),
        }
    }
}

#[package_toolkit_for_rust_laravel::async_trait]
impl IdempotencyStore for DatabaseIdempotencyStore {
    async fn begin(&self, request: &IdempotentRequest) -> Result<IdempotencyDecision, SentinelError> {
        on_connection(self.connection.as_deref(), || {
            database_begin(self.encrypt, self.lock_seconds, request)
        })
        .await
    }

    async fn complete(&self, request: &IdempotentRequest, snapshot: &ResponseSnapshot) -> Result<bool, SentinelError> {
        on_connection(self.connection.as_deref(), || {
            database_complete(self.encrypt, request, snapshot)
        })
        .await
    }

    async fn release(&self, request: &IdempotentRequest) -> Result<(), SentinelError> {
        on_connection(self.connection.as_deref(), || database_release(request)).await
    }

    async fn forget(&self, key_digest: &str) -> Result<bool, SentinelError> {
        on_connection(self.connection.as_deref(), || database_forget(key_digest)).await
    }

    async fn prune(&self, now: Timestamp) -> Result<u64, SentinelError> {
        let query = IdempotencyKey::query().filter(expired(now));
        Ok(on_connection(self.connection.as_deref(), || query.delete()).await?)
    }

    async fn count_expired(&self, now: Timestamp) -> Result<u64, SentinelError> {
        let query = IdempotencyKey::query().filter(expired(now));
        Ok(on_connection(self.connection.as_deref(), || query.count()).await?)
    }
}

/// A record of the `cache` store (PHP's `IdempotencyRecord`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRecord {
    scope: String,
    fingerprint: String,
    completed: bool,
    owner_token: String,
    locked_until: Timestamp,
    response: Option<String>,
    response_status: Option<u16>,
    replayable: bool,
    completed_at: Option<Timestamp>,
    expires_at: Timestamp,
    created_at: Timestamp,
}

impl CachedRecord {
    fn owned(request: &IdempotentRequest, token: &str, now: Timestamp, lease: i64) -> Self {
        Self {
            scope: request.scope.clone(),
            fingerprint: request.fingerprint.clone(),
            completed: false,
            owner_token: token.to_owned(),
            locked_until: plus(now, lease),
            response: None,
            response_status: None,
            replayable: true,
            completed_at: None,
            expires_at: plus(now, request.ttl),
            created_at: now,
        }
    }

    fn expired(&self, now: Timestamp) -> bool {
        self.expires_at <= now && (self.completed || self.locked_until <= now)
    }

    fn keep_until(&self) -> Timestamp {
        if !self.completed && self.locked_until > self.expires_at {
            self.locked_until
        } else {
            self.expires_at
        }
    }

    fn owned_by(&self, request: &IdempotentRequest) -> bool {
        !self.completed
            && request
                .owner_token
                .as_deref()
                .is_some_and(|token| constant_time_equals(self.owner_token.as_bytes(), token.as_bytes()))
    }
}

fn retry_after(until: Timestamp, now: Timestamp) -> u64 {
    let wait = until.as_microsecond() - now.as_microsecond();
    let seconds = wait.div_euclid(1_000_000) + i64::from(wait.rem_euclid(1_000_000) > 0);
    u64::try_from(seconds).unwrap_or(1).max(1)
}

/// PHP's `StateMachine::begin`: the decision on a stored record, and the record to store.
fn transition(
    record: Option<CachedRecord>,
    request: &IdempotentRequest,
    now: Timestamp,
    token: &str,
    lease: i64,
    open: impl Fn(&str) -> Option<ResponseSnapshot>,
) -> (IdempotencyDecision, Option<CachedRecord>) {
    let record = match record {
        Some(record) if !record.expired(now) => record,
        _ => {
            return (
                IdempotencyDecision {
                    owner_token: Some(token.to_owned()),
                    first_seen_at: Some(now),
                    ..IdempotencyDecision::of(IdempotencyOutcome::Proceed)
                },
                Some(CachedRecord::owned(request, token, now, lease)),
            );
        }
    };
    let seen = Some(record.created_at);
    if !constant_time_equals(record.fingerprint.as_bytes(), request.fingerprint.as_bytes()) {
        return (
            IdempotencyDecision {
                first_seen_at: seen,
                ..IdempotencyDecision::of(IdempotencyOutcome::Reused)
            },
            None,
        );
    }
    if record.completed {
        let snapshot = if record.replayable {
            record.response.as_deref().and_then(open)
        } else {
            None
        };
        let outcome = if snapshot.is_some() {
            IdempotencyOutcome::Replay
        } else {
            IdempotencyOutcome::Unavailable
        };
        return (
            IdempotencyDecision {
                replay: snapshot,
                first_seen_at: seen,
                ..IdempotencyDecision::of(outcome)
            },
            None,
        );
    }
    if record.locked_until > now {
        return (
            IdempotencyDecision {
                retry_after: Some(retry_after(record.locked_until, now)),
                first_seen_at: seen,
                ..IdempotencyDecision::of(IdempotencyOutcome::InProgress)
            },
            None,
        );
    }
    // The owner's lease ran out (it crashed or is too slow): take the key over.
    let leased = CachedRecord {
        completed: false,
        owner_token: token.to_owned(),
        locked_until: plus(now, lease),
        response: None,
        response_status: None,
        replayable: true,
        completed_at: None,
        ..record
    };
    (
        IdempotencyDecision {
            owner_token: Some(token.to_owned()),
            first_seen_at: seen,
            ..IdempotencyDecision::of(IdempotencyOutcome::Proceed)
        },
        Some(leased),
    )
}

/// The `cache` store (PHP's `CacheIdempotencyStore`): one entry per key digest, changed under a
/// cache lock; entries expire with the record, so `prune` has nothing to do.
#[derive(Debug, Clone)]
pub struct CacheIdempotencyStore {
    store: String,
    encrypt: bool,
    lock_seconds: i64,
}

const CACHE: &str = "cache";

impl CacheIdempotencyStore {
    /// The store over `config` (`SENTINEL_IDEMPOTENCY_CACHE_STORE`, else the default cache store).
    ///
    /// # Errors
    ///
    /// A cache store without atomic locks (`discard`) or one that isn't configured.
    pub fn new(config: &SentinelConfig) -> Result<Self, SentinelError> {
        Ok(Self {
            store: lockable_store("idempotency.cache_store", config.idempotency_cache_store.as_deref())?,
            encrypt: config.idempotency.encrypt,
            lock_seconds: config.idempotency.lock_seconds,
        })
    }

    /// The cache key of a record (PHP's `CacheIdempotencyStore::key`).
    pub fn key(key_digest: &str) -> String {
        format!("sentinel:idem:{key_digest}")
    }

    fn cache(&self) -> laravel::Result<laravel::cache::Repository> {
        laravel::cache::store(&self.store)
    }

    async fn load(&self, key_digest: &str) -> laravel::Result<Result<Option<CachedRecord>, ()>> {
        let stored: Option<serde_json::Value> = self.cache()?.get(&Self::key(key_digest)).await?;
        Ok(match stored {
            None => Ok(None),
            Some(value) => serde_json::from_value(value).map(Some).map_err(|_| ()),
        })
    }

    async fn save(&self, key_digest: &str, record: &CachedRecord, now: Timestamp) -> laravel::Result<()> {
        let ttl = (record.keep_until().as_second() - now.as_second()).max(1);
        self.cache()?.put(&Self::key(key_digest), record, seconds(ttl)).await
    }

    async fn locked<T, F, Fut>(&self, key_digest: &str, callback: F) -> Result<Option<T>, SentinelError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = laravel::Result<T>>,
    {
        let lock = self
            .cache()?
            .lock(&format!("{}:lock", Self::key(key_digest)), seconds(10));
        match lock.block(seconds(5)).get(callback).await {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is::<laravel::cache::LockTimeout>() => Ok(None),
            Err(error) => Err(SentinelError::lift(error)),
        }
    }
}

fn seconds(seconds: i64) -> std::time::Duration {
    std::time::Duration::from_secs(u64::try_from(seconds).unwrap_or(1))
}

/// The name of a cache store with atomic locks (PHP's `LockableCache::locks`).
pub(crate) fn lockable_store(key: &str, name: Option<&str>) -> Result<String, SentinelError> {
    package_toolkit_for_rust_laravel::app::ensure_running("Sentinel's cache stores")?;
    let config = laravel::config();
    let name = name
        .filter(|name| !name.trim().is_empty())
        .map_or_else(|| config.cache.default.clone(), str::to_owned);
    match config.cache.stores.get(&name) {
        Some(store) if store.driver() != "discard" => Ok(name),
        _ => Err(SentinelError::config(
            key,
            "must name a cache store that supports atomic locks (memory, database, redis or failover)",
        )),
    }
}

#[package_toolkit_for_rust_laravel::async_trait]
impl IdempotencyStore for CacheIdempotencyStore {
    async fn begin(&self, request: &IdempotentRequest) -> Result<IdempotencyDecision, SentinelError> {
        let token = random::token(43)?;
        let lease = request.lease.unwrap_or(self.lock_seconds);
        let decided = self
            .locked(&request.key_digest, || async {
                let Ok(record) = self.load(&request.key_digest).await? else {
                    // An edited entry fails closed, as in the database store: never run the
                    // handler twice on a guess.
                    return Ok(IdempotencyDecision::of(IdempotencyOutcome::Unavailable));
                };
                let now = clock::now();
                let (decision, record) = transition(record, request, now, &token, lease, |payload| {
                    open_in(CACHE, payload, request, self.encrypt)
                });
                if let Some(record) = record {
                    self.save(&request.key_digest, &record, now).await?;
                }
                Ok(decision)
            })
            .await?;
        Ok(decided.unwrap_or_else(|| IdempotencyDecision {
            retry_after: Some(1),
            ..IdempotencyDecision::of(IdempotencyOutcome::InProgress)
        }))
    }

    async fn complete(&self, request: &IdempotentRequest, snapshot: &ResponseSnapshot) -> Result<bool, SentinelError> {
        let response = if snapshot.replayable {
            Some(seal_in(CACHE, snapshot, request, self.encrypt)?)
        } else {
            None
        };
        let completed = self
            .locked(&request.key_digest, || async {
                let Ok(Some(record)) = self.load(&request.key_digest).await? else {
                    return Ok(false);
                };
                if !record.owned_by(request) {
                    return Ok(false);
                }
                let now = clock::now();
                let done = CachedRecord {
                    completed: true,
                    response,
                    response_status: Some(snapshot.status),
                    replayable: snapshot.replayable,
                    completed_at: Some(now),
                    ..record
                };
                self.save(&request.key_digest, &done, now).await?;
                Ok(true)
            })
            .await?
            == Some(true);
        if !completed {
            lost(request);
        }
        Ok(completed)
    }

    async fn release(&self, request: &IdempotentRequest) -> Result<(), SentinelError> {
        self.locked(&request.key_digest, || async {
            if let Ok(Some(record)) = self.load(&request.key_digest).await?
                && record.owned_by(request)
            {
                self.cache()?.forget(&Self::key(&request.key_digest)).await?;
            }
            Ok(())
        })
        .await?;
        Ok(())
    }

    async fn forget(&self, key_digest: &str) -> Result<bool, SentinelError> {
        let cache = self.cache()?;
        let existed = cache.has(&Self::key(key_digest)).await?;
        cache.forget(&Self::key(key_digest)).await?;
        Ok(existed)
    }

    async fn prune(&self, _now: Timestamp) -> Result<u64, SentinelError> {
        Ok(0)
    }
}

/// The configured idempotency store (`SENTINEL_IDEMPOTENCY_STORE`).
///
/// # Errors
///
/// A cache store without locks, or a name no driver is registered under.
pub fn store(config: &SentinelConfig) -> Result<std::sync::Arc<dyn IdempotencyStore>, SentinelError> {
    Ok(match config.idempotency_store.trim() {
        "database" => std::sync::Arc::new(DatabaseIdempotencyStore::new(config)),
        "cache" => std::sync::Arc::new(CacheIdempotencyStore::new(config)?),
        custom => config.drivers.build_idempotency_store(custom, config)?,
    })
}

/// The result of an idempotent callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotentResult<T> {
    /// The callback's value (replayed or fresh).
    pub value: T,
    /// Whether it was replayed.
    pub replayed: bool,
    /// When the key was first seen.
    pub first_seen_at: Timestamp,
}

/// An idempotent callback's key and options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentCall {
    /// The caller's key.
    pub key: String,
    /// Whose key it is.
    pub scope: String,
    /// What the call is (a different fingerprint with the same key is a reuse).
    pub fingerprint: Option<String>,
    /// Seconds the key lives (60..=2592000).
    pub ttl: Option<i64>,
    /// Seconds the claim holds (1..=86400).
    pub lease: Option<i64>,
}

impl IdempotentCall {
    /// A call keyed by `key` in `scope`.
    pub fn new(key: impl Into<String>, scope: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            scope: scope.into(),
            fingerprint: None,
            ttl: None,
            lease: None,
        }
    }

    /// Fingerprints what the call does.
    #[must_use]
    pub fn fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    /// Keeps the key for `seconds`.
    #[must_use]
    pub const fn ttl(mut self, seconds: i64) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// Holds the claim for `seconds`.
    #[must_use]
    pub const fn lease(mut self, seconds: i64) -> Self {
        self.lease = Some(seconds);
        self
    }

    pub(crate) fn check(&self) -> Result<(), SentinelError> {
        let bad = self.key.is_empty()
            || self.key.len() > 255
            || self.scope.is_empty()
            || self.scope.len() > 255
            || self.ttl.is_some_and(|ttl| !(MIN_TTL..=MAX_TTL).contains(&ttl))
            || self.lease.is_some_and(|lease| !(1..=MAX_LEASE).contains(&lease));
        if bad {
            Err(rejection(IdempotencyRejection::Invalid))
        } else {
            Ok(())
        }
    }
}

/// Runs `callback` at most once per key: a repeat replays the stored value.
///
/// # Errors
///
/// An invalid call, a reused or busy key, an unreplayable result, or the callback's own error.
pub async fn run<T, F>(
    config: &SentinelConfig,
    call: &IdempotentCall,
    callback: F,
) -> Result<IdempotentResult<T>, SentinelError>
where
    T: Serialize + DeserializeOwned,
    F: AsyncFnOnce() -> Result<T, SentinelError>,
{
    call.check()?;
    let request = IdempotentRequest {
        key_digest: key_digest(&call.scope, "run", call.key.as_bytes()),
        scope: call.scope.clone(),
        fingerprint: call_fingerprint(call.fingerprint.as_deref()),
        ttl: call.ttl.unwrap_or(config.idempotency.ttl),
        owner_token: None,
        lease: call.lease,
    };
    let decision = begin(config, &request).await?;
    let first_seen_at = decision.first_seen_at.unwrap_or_else(clock::now);
    if let (IdempotencyOutcome::Replay, Some(replay)) = (decision.outcome, &decision.replay) {
        let value = serde_json::from_slice(&replay.body).map_err(|_| {
            SentinelError::CorruptRecord("An idempotency record is unusable: the stored result is not JSON.".to_owned())
        })?;
        return Ok(IdempotentResult {
            value,
            replayed: true,
            first_seen_at,
        });
    }
    if let Some(error) = decision.rejection() {
        return Err(error);
    }
    let owned = IdempotentRequest {
        owner_token: decision.owner_token,
        ..request
    };
    let value = match callback().await {
        Ok(value) => value,
        Err(error) => {
            release(&owned).await?;
            return Err(error);
        }
    };
    let Ok(snapshot) = ResponseSnapshot::for_value(&value) else {
        complete(config, &owned, &ResponseSnapshot::unreplayable(200)).await?;
        return Err(SentinelError::CorruptRecord(
            "An idempotent result must be JSON-encodable to be replayed; the callback ran and its key is now completed without a replayable result.".to_owned(),
        ));
    };
    if let Err(error) = complete(config, &owned, &snapshot).await {
        let _ = complete(config, &owned, &ResponseSnapshot::unreplayable(200)).await;
        return Err(error);
    }
    Ok(IdempotentResult {
        value,
        replayed: false,
        first_seen_at,
    })
}
