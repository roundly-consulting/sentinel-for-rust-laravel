//! The middleware: `verify_signature` (RFC 9421 inbound) and `ensure_idempotency`
//! (`Idempotency-Key`).

use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use laravel::db;
use laravel::http::{Next, Request, Response, middleware};

use crate::config::SentinelConfig;
use crate::enums::{IdempotencyOutcome, IdempotencyRejection};
use crate::error::SentinelError;
use crate::events::{HttpSignatureRejected, IdempotencyRejected, IdempotentRequestReplayed, fire};
use crate::http::components::Message;
use crate::http::problem::Problem;
use crate::http::signatures::{self, VerifiedSignature};
use crate::idempotency::{self, IdempotentRequest, MAX_TTL, MIN_TTL, ResponseSnapshot};
use crate::stores::KeyStores;
use crate::support::clock;

/// The largest request body a signature or an idempotency fingerprint reads (16 MiB); a larger
/// one is refused with `413 Content Too Large`.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Which signature profile `verify_signature` checks (the default profile when unnamed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile(pub Option<String>);

impl Profile {
    /// The `signatures.profiles.<name>` profile.
    pub fn named(name: impl Into<String>) -> Self {
        Self(Some(name.into()))
    }
}

/// The scope an idempotency key belongs to, set by the host's auth middleware
/// (`user:<guard>:<id>`). Without it the scope is the verified signature's key, else the IP; a
/// request with a logged-in user but no scope is refused (`IdempotencyScopeMissing`), since
/// Sentinel can't read a user whose type it doesn't know and the IP would mix users' keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyScope(pub String);

impl IdempotencyScope {
    /// `user:<guard>:<id>`, PHP's scope for a logged-in user.
    pub fn user(guard: &str, id: impl std::fmt::Display) -> Self {
        Self(format!("user:{guard}:{id}"))
    }
}

/// How `ensure_idempotency` treats a request without a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Idempotency {
    /// Refuse (400) a request without a key.
    pub required: bool,
    /// Seconds a key lives (the configured TTL otherwise).
    pub ttl: Option<i64>,
}

impl Idempotency {
    /// Requests without a key pass through.
    pub const fn optional() -> Self {
        Self {
            required: false,
            ttl: None,
        }
    }

    /// Requests without a key are refused.
    pub const fn required() -> Self {
        Self {
            required: true,
            ttl: None,
        }
    }

    /// Keeps keys for `seconds` (60..=2592000).
    #[must_use]
    pub const fn ttl(mut self, seconds: i64) -> Self {
        self.ttl = Some(seconds);
        self
    }
}

/// Reads the request body (bounded), hands back the request with the body restored. A body that
/// can't be read in full (past [`MAX_BODY_BYTES`] or the route's limit) comes back empty and
/// flagged, and the middleware answers `413 Content Too Large`.
async fn buffer(request: Request) -> (Request, Bytes, bool) {
    let (parts, body) = request.into_http().into_parts();
    match Limited::new(body, MAX_BODY_BYTES).collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            let request = Request::from_http(http::Request::from_parts(parts, bytes.clone().into()));
            (request, bytes, false)
        }
        Err(_) => (
            Request::from_http(http::Request::from_parts(parts, Bytes::new().into())),
            Bytes::new(),
            true,
        ),
    }
}

fn respond(response: http::Response<Bytes>) -> Response {
    let (parts, body) = response.into_parts();
    Response::from_http(http::Response::from_parts(parts, body.into()))
}

fn route(request: &Request) -> String {
    let method = request.method().as_str().to_ascii_uppercase();
    request.current_route().map_or_else(
        || format!("{method} {}", request.path()),
        |route| format!("{method} {}", route.uri()),
    )
}

/// Verifies the request's HTTP message signature (`profile`), refusing it with a 401 problem
/// (and an `Accept-Signature` advertisement). The verified signature is a request extension
/// ([`VerifiedSignature`]).
#[middleware]
pub async fn verify_signature(request: Request, next: Next, profile: Profile) -> laravel::Result<Response> {
    let config = SentinelConfig::current();
    let settings = signatures::profile(&config, profile.0.as_deref())?.clone();
    let (request, body, unavailable) = buffer(request).await;
    if unavailable {
        // Past what can be buffered: never run the handler with an empty body.
        laravel::abort!(413);
    }
    let message = Message::incoming(&request, body, unavailable);
    let stores = KeyStores::new(config.clone());
    let now = clock::seconds(clock::now());
    match signatures::verify(&stores, &message, &settings, now).await {
        Ok(signature) => {
            let (mut parts, body) = request.into_http().into_parts();
            parts.extensions.insert(signature);
            Ok(next
                .run(Request::from_http(http::Request::from_parts(parts, body)))
                .await)
        }
        Err(SentinelError::SignatureRejected { reason, key_id }) => {
            fire(HttpSignatureRejected {
                reason,
                key_id,
                method: message.method.clone(),
                path: message.path.clone(),
            })
            .await;
            let advertisement = config
                .advertise
                .0
                .then(|| signatures::advertisement(&message, &settings));
            let problem = Problem::signature(reason, laravel::config().app.debug, advertisement);
            Ok(respond(problem.response(&config)))
        }
        Err(error) => Err(error.into()),
    }
}

/// The verified signature of a request that passed [`verify_signature`].
pub fn verified_signature(request: &Request) -> Option<&VerifiedSignature> {
    request.extension::<VerifiedSignature>()
}

async fn scope(request: &Request) -> Result<String, SentinelError> {
    if let Some(scope) = request.extension::<IdempotencyScope>() {
        return Ok(scope.0.clone());
    }
    // PHP scopes a logged-in user as `user:<guard>:<id>` on its own; here only the host knows the
    // user's type, so a user without the host's scope fails closed instead of sharing the IP's.
    if request.authenticated().await.map_err(SentinelError::lift)? {
        return Err(SentinelError::IdempotencyScopeMissing);
    }
    Ok(scope_of_guest(request))
}

fn scope_of_guest(request: &Request) -> String {
    if let Some(signature) = request.extension::<VerifiedSignature>() {
        return format!("sig:{}:{}", signature.ring, signature.key_id);
    }
    format!("ip:{}", request.ip())
}

async fn reject(config: &SentinelConfig, method: &str, route: &str, error: SentinelError) -> laravel::Result<Response> {
    let SentinelError::Idempotency { rejection, retry_after } = error else {
        return Err(error.into());
    };
    fire(IdempotencyRejected {
        method: method.to_owned(),
        route: route.to_owned(),
        status: rejection.status(),
        reason: rejection,
    })
    .await;
    Ok(respond(Problem::idempotency(rejection, retry_after).response(config)))
}

const fn storable(config: &SentinelConfig, status: u16) -> bool {
    if status >= 500 {
        config.idempotency.store_server_errors
    } else if status >= 400 {
        config.idempotency.store_client_errors
    } else {
        true
    }
}

/// Buffers a response for storage: a streamed or oversized body is stored unreplayable.
async fn snapshot(config: &SentinelConfig, response: Response) -> (Response, ResponseSnapshot) {
    let status = response.status().as_u16();
    let max = config.idempotency.max_response_bytes;
    let (parts, body) = response.into_http().into_parts();
    let known = http_body::Body::size_hint(&body)
        .upper()
        .is_some_and(|upper| usize::try_from(upper).is_ok_and(|upper| upper <= max));
    if !known {
        return (
            Response::from_http(http::Response::from_parts(parts, body)),
            ResponseSnapshot::unreplayable(status),
        );
    }
    let bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return (
                Response::from_http(http::Response::from_parts(parts, Bytes::new().into())),
                ResponseSnapshot::unreplayable(status),
            );
        }
    };
    let snapshot = ResponseSnapshot::of(
        status,
        &parts.headers,
        &bytes,
        &config.idempotency.replayed_headers,
        max,
    );
    (
        Response::from_http(http::Response::from_parts(parts, bytes.into())),
        snapshot,
    )
}

/// Guards POST/PATCH (`idempotency.methods`) with the `Idempotency-Key` header: the first request
/// runs and its response is stored; a repeat gets the stored response with `Idempotent-Replayed:
/// true`; a reused key is 422, one in progress 409 + `Retry-After`, a malformed or missing
/// (required) one 400.
#[middleware]
pub async fn ensure_idempotency(request: Request, next: Next, mode: Idempotency) -> laravel::Result<Response> {
    let config = SentinelConfig::current();
    let method = request.method().as_str().to_ascii_uppercase();
    if !config
        .idempotency
        .methods
        .iter()
        .any(|guarded| guarded.eq_ignore_ascii_case(&method))
    {
        return Ok(next.run(request).await);
    }
    let ttl = match mode.ttl {
        Some(ttl) if !(MIN_TTL..=MAX_TTL).contains(&ttl) => {
            return Err(SentinelError::config("sentinel.idempotent", "a TTL of 60–2592000 seconds").into());
        }
        Some(ttl) => ttl,
        None => config.idempotency.ttl,
    };
    let route = route(&request);
    let lines: Vec<&str> = request
        .headers()
        .get_all(config.idempotency.header.as_str())
        .iter()
        .map(|value| value.to_str().unwrap_or("\u{0}"))
        .collect();
    let key = match lines.as_slice() {
        [] if mode.required => {
            let error = SentinelError::Idempotency {
                rejection: IdempotencyRejection::Missing,
                retry_after: None,
            };
            return reject(&config, &method, &route, error).await;
        }
        [] => return Ok(next.run(request).await),
        [line] => match idempotency::parse_key(&config.idempotency, line) {
            Ok(key) => key,
            Err(error) => return reject(&config, &method, &route, error).await,
        },
        _ => {
            let error = SentinelError::Idempotency {
                rejection: IdempotencyRejection::Invalid,
                retry_after: None,
            };
            return reject(&config, &method, &route, error).await;
        }
    };
    let scope = scope(&request).await?;
    let (request, body, unavailable) = buffer(request).await;
    if unavailable {
        laravel::abort!(413);
    }
    let content_type = request.header("content-type").unwrap_or_default().to_owned();
    let idempotent = IdempotentRequest {
        key_digest: idempotency::key_digest(&scope, &route, key.as_bytes()),
        fingerprint: idempotency::request_fingerprint(
            &method,
            request.uri().path(),
            request.uri().query().unwrap_or_default(),
            &content_type,
            &body,
        ),
        scope,
        ttl,
        owner_token: None,
        lease: None,
    };
    let decision = idempotency::begin(&config, &idempotent).await?;
    if let (IdempotencyOutcome::Replay, Some(replay)) = (decision.outcome, &decision.replay) {
        fire(IdempotentRequestReplayed {
            method: method.clone(),
            route: route.clone(),
            status: replay.status,
        })
        .await;
        return Ok(respond(replay.to_response(&config.idempotency.replay_header)));
    }
    if let Some(error) = decision.rejection() {
        return reject(&config, &method, &route, error).await;
    }
    let owned = IdempotentRequest {
        owner_token: decision.owner_token,
        ..idempotent
    };
    if config.idempotency.transactional {
        transactional(config, request, next, owned).await
    } else {
        let response = next.run(request).await;
        if !storable(&config, response.status().as_u16()) {
            idempotency::release(&owned).await?;
            return Ok(response);
        }
        let (response, snapshot) = snapshot(&config, response).await;
        idempotency::complete(&config, &owned, &snapshot).await?;
        Ok(response)
    }
}

/// The handler and the idempotency record commit together: a response that isn't stored rolls
/// the handler's writes back, and so does a claim lost meanwhile.
async fn transactional(
    config: SentinelConfig,
    request: Request,
    next: Next,
    owned: IdempotentRequest,
) -> laravel::Result<Response> {
    // The response leaves a rolled-back transaction through this slot.
    let slot: Arc<Mutex<Option<(Response, bool)>>> = Arc::new(Mutex::new(None));
    let kept = Arc::clone(&slot);
    let settings = config.clone();
    let claim = owned.clone();
    // The handler and the record share the idempotency table's connection (PHP:
    // `(new IdempotencyKey)->getConnection()->transaction(…)`).
    let connection = match crate::support::tables_connection() {
        Some(name) => db::connection(&name)?,
        None => db::manager().default_connection()?,
    };
    let outcome = connection
        .transaction(async move |_| {
            let response = next.run(request).await;
            if !storable(&settings, response.status().as_u16()) {
                *kept.lock().unwrap_or_else(PoisonError::into_inner) = Some((response, true));
                return Err(laravel::Error::msg("sentinel: response not stored"));
            }
            let (response, snapshot) = snapshot(&settings, response).await;
            if !idempotency::complete(&settings, &claim, &snapshot).await? {
                let lost = Problem::idempotency(IdempotencyRejection::InProgress, Some(1)).response(&settings);
                *kept.lock().unwrap_or_else(PoisonError::into_inner) = Some((respond(lost), false));
                return Err(laravel::Error::msg("sentinel: idempotency claim lost"));
            }
            Ok(response)
        })
        .await;
    let signal = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    match (outcome, signal) {
        (Ok(response), _) => Ok(response),
        (Err(_), Some((response, release))) => {
            if release {
                idempotency::release(&owned).await?;
            }
            Ok(response)
        }
        (Err(error), None) => {
            idempotency::release(&owned).await?;
            Err(error)
        }
    }
}
