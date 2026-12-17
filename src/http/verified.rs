//! Request-time integrity: the `verify_seals` middleware (PHP's `sentinel.verified`), the
//! [`Intact`] validation rule (PHP's `IntactSeal`), and single-use signed URLs (PHP's
//! `Sentinel::nonces()->singleUseUrl()` + `sentinel.single-use`).

use std::fmt;
use std::marker::PhantomData;
use std::pin::Pin;

use bytes::Bytes;
use laravel::db;
use laravel::http::{Next, Request, Response, middleware};
use laravel::routing::RouteHandler;
use laravel::validation::{Field, InputValue, Message, RuleError, ValidationRule};

use crate::canonical::Jv;
use crate::config::SentinelConfig;
use crate::enums::VerificationContext;
use crate::error::SentinelError;
use crate::http::problem::Problem;
use crate::lang;
use crate::nonces::route_purpose;
use crate::seals::{Sealable, VerificationResult};
use crate::support::{identifiers, php_json};
use crate::traits::sentinel;

type Lookup = fn(String) -> Pin<Box<dyn Future<Output = Result<Option<crate::HostKey>, SentinelError>> + Send>>;

/// The row key a route parameter names: the model's route key column (its key by default).
fn lookup<M: Sealable>(
    value: String,
) -> Pin<Box<dyn Future<Output = Result<Option<crate::HostKey>, SentinelError>> + Send>> {
    Box::pin(async move {
        let key = M::META.key.name();
        let mut query = db::table(M::META.table);
        if let Some(connection) = M::META.connection {
            query = query.connection(connection);
        }
        let query = if M::META.route_key == key {
            match crate::key_types::host_key_text(&value) {
                Some(id) => query.filter(db::col(key).eq(id)),
                None => return Ok(None),
            }
        } else {
            query.filter(db::col(M::META.route_key).eq(value))
        };
        let row: Option<M> = query.first().await?;
        Ok(row.and_then(|row| crate::seals::engine::key_of(&row).ok()))
    })
}

#[derive(Clone)]
struct Guarded {
    parameter: String,
    morph: &'static str,
    seal: Option<String>,
    lookup: Lookup,
}

/// The route parameters `verify_seals` checks, each bound to a sealable model type.
///
/// PHP checks every type-hinted sealable route parameter by reflection when given none; a Rust
/// route declares them: `VerifySeals::new().model::<Invoice>("invoice")` checks every seal of the
/// `{invoice}` row, `.seal::<Invoice>("invoice", "financial")` one seal (PHP's
/// `sentinel.verified:invoice@financial`).
#[derive(Clone, Default)]
pub struct VerifySeals {
    guarded: Vec<Guarded>,
}

impl fmt::Debug for VerifySeals {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guarded: Vec<String> = self
            .guarded
            .iter()
            .map(|guarded| match &guarded.seal {
                Some(seal) => format!("{}@{seal} ({})", guarded.parameter, guarded.morph),
                None => format!("{} ({})", guarded.parameter, guarded.morph),
            })
            .collect();
        formatter
            .debug_struct("VerifySeals")
            .field("guarded", &guarded)
            .finish()
    }
}

impl VerifySeals {
    /// Nothing guarded yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies every seal of the `M` row the route parameter `parameter` names.
    #[must_use]
    pub fn model<M: Sealable>(self, parameter: &str) -> Self {
        self.guard::<M>(parameter, None)
    }

    /// Verifies the seal `seal` of the `M` row the route parameter `parameter` names.
    #[must_use]
    pub fn seal<M: Sealable>(self, parameter: &str, seal: &str) -> Self {
        self.guard::<M>(parameter, Some(seal.to_owned()))
    }

    fn guard<M: Sealable>(mut self, parameter: &str, seal: Option<String>) -> Self {
        crate::register::<M>();
        self.guarded.push(Guarded {
            parameter: parameter.to_owned(),
            morph: M::META.morph,
            seal,
            lookup: lookup::<M>,
        });
        self
    }
}

fn shown(parameter: &str) -> &str {
    let valid = !parameter.is_empty()
        && parameter.len() <= 64
        && parameter
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if valid { parameter } else { "(invalid)" }
}

/// PHP's `SealingMisconfiguredException::middlewareParameter`.
fn not_bound(parameter: &str) -> SentinelError {
    SentinelError::InvalidSealDefinition(format!(
        "sentinel.verified names the route parameter [{}], which is not a bound sealable model; route-model binding must run first.",
        shown(parameter)
    ))
}

/// The answer to a model that isn't intact: `verified_status` (409) with
/// `sentinel::messages.tampered`, as JSON (PHP's pretty error body) when the client wants JSON.
fn refused(config: &SentinelConfig, request: &Request) -> Response {
    let message = lang::line("messages.tampered", &[]);
    let (body, content_type) = if request.expects_json() {
        let body = php_json::pretty(&Jv::Object(vec![("message".to_owned(), Jv::Str(message))]));
        (body, "application/json")
    } else {
        (message, "text/plain; charset=utf-8")
    };
    let mut response = http::Response::new(Bytes::from(body));
    *response.status_mut() = http::StatusCode::from_u16(config.verified_status).unwrap_or(http::StatusCode::CONFLICT);
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(content_type));
    let (parts, body) = response.into_parts();
    Response::from_http(http::Response::from_parts(parts, body.into()))
}

/// Verifies the sealed models of the route before the handler runs (context `middleware`): a row
/// that isn't intact is refused with `verified_status` (409), or only reported under
/// `SENTINEL_VERIFIED_REACTION=report`. A guarded parameter the route lacks fails closed (500); one
/// that names no row is a 404, as PHP's route-model binding answers.
#[middleware]
pub async fn verify_seals(request: Request, next: Next, seals: VerifySeals) -> laravel::Result<Response> {
    let config = SentinelConfig::current();
    let aborts = config.verified_reaction.trim() != "report";
    let api = sentinel().await?;
    for guarded in &seals.guarded {
        let value = request
            .route(&guarded.parameter)
            .map(str::to_owned)
            .ok_or_else(|| not_bound(&guarded.parameter))?;
        // No row: what PHP's route-model binding answers before the middleware runs.
        let Some(id) = (guarded.lookup)(value).await? else {
            laravel::abort!(404);
        };
        let model = package_toolkit_for_rust_laravel::reference::ModelRef::new(guarded.morph, id);
        let results: Vec<VerificationResult> = match &guarded.seal {
            Some(seal) => vec![
                api.verify_in(VerificationContext::Middleware, &model, Some(seal))
                    .await?,
            ],
            None => {
                api.verify_all_in(VerificationContext::Middleware, &model)
                    .await?
                    .results
            }
        };
        // `report`: the verification already fired TamperDetected and logged the finding.
        if aborts && results.iter().any(|result| !result.is_intact()) {
            return Ok(refused(&config, &request));
        }
    }
    Ok(next.run(request).await)
}

/// A validation rule: the submitted value names an `M` row whose seal is intact (PHP's
/// `IntactSeal`). A value that names no row fails with `validation.exists`; a row that isn't
/// intact with `sentinel::validation.intact_seal`.
pub struct Intact<M> {
    seal: Option<String>,
    column: Option<String>,
    model: PhantomData<fn() -> M>,
}

impl<M> fmt::Debug for Intact<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Intact")
            .field("seal", &self.seal)
            .field("column", &self.column)
            .finish()
    }
}

impl<M: Sealable> Default for Intact<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Sealable> Intact<M> {
    /// The model's default seal, looked up by its key.
    pub const fn new() -> Self {
        Self {
            seal: None,
            column: None,
            model: PhantomData,
        }
    }

    /// Checks the seal `seal` instead.
    #[must_use]
    pub fn seal(mut self, seal: &str) -> Self {
        self.seal = Some(seal.to_owned());
        self
    }

    /// Looks the row up by `column` instead of the key.
    #[must_use]
    pub fn column(mut self, column: &str) -> Self {
        self.column = Some(column.to_owned());
        self
    }

    async fn find(&self, value: &InputValue) -> Result<Option<crate::HostKey>, SentinelError> {
        let text = match (value.as_str(), value.as_number()) {
            (Some(text), _) => text.to_owned(),
            (None, Some(number)) => number.as_str().to_owned(),
            (None, None) => return Ok(None),
        };
        let column = self.column.as_deref().unwrap_or(M::META.key.name());
        if !identifiers::is_column(column) {
            return Err(SentinelError::config("rules.intact.column", "must be a column name"));
        }
        let mut query = db::table(M::META.table);
        if let Some(connection) = M::META.connection {
            query = query.connection(connection);
        }
        let query = if column == M::META.key.name() {
            match crate::key_types::host_key_text(&text) {
                Some(id) => query.filter(db::col(column).eq(id)),
                None => return Ok(None),
            }
        } else {
            query.filter(db::col(column).eq(text))
        };
        let row: Option<M> = query.first().await?;
        Ok(row.and_then(|row| crate::seals::engine::key_of(&row).ok()))
    }
}

impl<M: Sealable> ValidationRule for Intact<M> {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = field.value else { return Ok(()) };
        let lift = |error: SentinelError| RuleError::Failed(laravel::Error::from(error));
        let Some(id) = self.find(value).await.map_err(lift)? else {
            // The built-in `exists` wording (0.3 keeps `Message::rule` crate-private); a `.message()` on the
            // rule still overrides it.
            return Err(field.reject(Message::new("The selected :attribute is invalid.")));
        };
        crate::register::<M>();
        let model = package_toolkit_for_rust_laravel::reference::ModelRef::new(M::META.morph, id);
        let result = sentinel()
            .await
            .map_err(RuleError::Failed)?
            .verify_in(VerificationContext::Rule, &model, self.seal.as_deref())
            .await
            .map_err(lift)?;
        if result.is_intact() {
            Ok(())
        } else {
            Err(field.reject(lang::line("validation.intact_seal", &[])))
        }
    }
}

/// A single-use signed URL to `handler` (PHP's `Sentinel::nonces()->singleUseUrl()`): a
/// temporary signed URL carrying a `_nonce` issued for the route's purpose, valid for `ttl`
/// seconds (`nonces.ttl` otherwise). Guard the route with [`consume_single_use_url`].
///
/// # Errors
///
/// An invalid TTL, a route that can't be signed, or the nonce store's failure.
pub async fn single_use_url<H, T>(
    handler: H,
    parameters: Vec<(String, String)>,
    ttl: Option<i64>,
) -> Result<String, SentinelError>
where
    H: RouteHandler<T>,
{
    let purpose = route_purpose(std::any::type_name::<H>());
    let nonce = sentinel().await?.issue_nonce(&purpose, ttl, None).await?;
    let mut parameters = parameters;
    parameters.push(("_nonce".to_owned(), nonce.value));
    Ok(laravel::url::temporary_signed_route(
        handler,
        nonce.expires_at,
        parameters,
    )?)
}

/// Lets a [`single_use_url`] through once: the URL's signature must be valid and its `_nonce`
/// unused, consumed atomically (of racing requests, exactly one passes); anything else is a 403
/// `nonce_rejected` problem.
#[middleware]
pub async fn consume_single_use_url(request: Request, next: Next) -> laravel::Result<Response> {
    let nonce = request.uri().query().and_then(|query| {
        // A nonce is base64url: nothing in it is ever percent-encoded.
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("_nonce="))
            .map(str::to_owned)
    });
    let purpose = request.current_route().map(|route| route_purpose(route.handler()));
    let accepted = match (purpose, nonce) {
        (Some(purpose), Some(nonce)) if request.has_valid_signature() => {
            sentinel().await?.consume_nonce(&purpose, &nonce, None).await?
        }
        _ => false,
    };
    if !accepted {
        let config = SentinelConfig::current();
        let (parts, body) = Problem::nonce().response(&config).into_parts();
        return Ok(Response::from_http(http::Response::from_parts(parts, body.into())));
    }
    Ok(next.run(request).await)
}
