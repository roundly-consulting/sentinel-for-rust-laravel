//! RFC 9421 HTTP message signatures: signing outgoing requests and verifying incoming ones
//! (PHP's `MessageSigner` and `SignatureVerifier`).

use bytes::Bytes;
use crypto_for_rust_laravel::codec::hex;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::random;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::config::{SentinelConfig, SignatureProfile};
use crate::enums::{Algorithm, DigestAlgorithm, Purpose, SignatureRejection};
use crate::error::SentinelError;
use crate::http::components::{self, Message, digest};
use crate::http::sf::{self, Bare, Dictionary, Item, Member, Parameters};
use crate::keys::{SealingKey, signers};
use crate::stores::KeyStores;

/// The longest nonce accepted.
pub const MAX_NONCE_LENGTH: usize = 256;

/// Per-call signing options; unset ones come from `signatures.outbound`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningOptions {
    /// The components to cover.
    pub components: Option<Vec<String>>,
    /// The label.
    pub label: Option<String>,
    /// `expires` after `created`, in seconds (1..=86400).
    pub expires_in: Option<i64>,
    /// The `tag` parameter.
    pub tag: Option<String>,
    /// Include `alg`.
    pub include_alg: Option<bool>,
    /// The `Content-Digest` algorithm.
    pub digest: Option<DigestAlgorithm>,
    /// The key ring.
    pub ring: Option<String>,
    /// Add a random nonce (on by default).
    pub nonce: bool,
}

impl Default for SigningOptions {
    fn default() -> Self {
        Self {
            components: None,
            label: None,
            expires_in: None,
            tag: None,
            include_alg: None,
            digest: None,
            ring: None,
            nonce: true,
        }
    }
}

impl SigningOptions {
    /// The defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Covers these components.
    #[must_use]
    pub fn components<I: IntoIterator<Item = S>, S: Into<String>>(mut self, components: I) -> Self {
        self.components = Some(components.into_iter().map(Into::into).collect());
        self
    }

    /// Uses this label.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Expires after `seconds`.
    #[must_use]
    pub const fn expires_in(mut self, seconds: i64) -> Self {
        self.expires_in = Some(seconds);
        self
    }

    /// Adds a `tag`.
    #[must_use]
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Includes (or omits) `alg`.
    #[must_use]
    pub const fn include_alg(mut self, include: bool) -> Self {
        self.include_alg = Some(include);
        self
    }

    /// Uses this digest algorithm.
    #[must_use]
    pub const fn digest(mut self, digest: DigestAlgorithm) -> Self {
        self.digest = Some(digest);
        self
    }

    /// Signs with a key of this ring.
    #[must_use]
    pub fn ring(mut self, ring: impl Into<String>) -> Self {
        self.ring = Some(ring.into());
        self
    }

    /// Adds (or omits) a nonce.
    #[must_use]
    pub const fn nonce(mut self, nonce: bool) -> Self {
        self.nonce = nonce;
        self
    }
}

fn option_error(option: &'static str, expectation: &'static str) -> SentinelError {
    SentinelError::InvalidSigningOption { option, expectation }
}

/// Signs `request` with the key `key_id`, adding `Content-Digest`, `Signature-Input` and
/// `Signature` (existing signatures under other labels are kept).
///
/// # Errors
///
/// Invalid options, an unknown key, a key that can't sign or isn't allowed.
#[allow(clippy::too_many_lines)] // one step-by-step port of PHP's `SignatureSigner::sign`
pub async fn sign(
    stores: &KeyStores,
    mut request: http::Request<Bytes>,
    key_id: &str,
    options: &SigningOptions,
) -> Result<http::Request<Bytes>, SentinelError> {
    let config = stores.config();
    let outbound = &config.outbound;
    let ring = match &options.ring {
        Some(ring) if config.rings.0.contains_key(ring) => ring.clone(),
        Some(_) => return Err(option_error("ring", "must name a configured key ring")),
        None => outbound.ring.clone(),
    };
    let requested = match &options.components {
        None => outbound.components.clone(),
        Some(list) => {
            let mut unique: Vec<String> = Vec::new();
            for component in list {
                if !unique.contains(component) {
                    unique.push(component.clone());
                }
            }
            if unique.is_empty() || components::validate_list("components", &unique).is_err() {
                return Err(option_error(
                    "components",
                    "must be a non-empty list of lowercase, supported component names",
                ));
            }
            unique
        }
    };
    let expires_in = match options.expires_in {
        Some(seconds) if (1..=86_400).contains(&seconds) => Some(seconds),
        Some(_) => return Err(option_error("expiresIn", "must be between 1 and 86400 seconds")),
        None => outbound.expires_in,
    };
    let tag = match &options.tag {
        Some(tag) if components::is_tag(tag) => Some(tag.clone()),
        Some(_) => return Err(option_error("tag", "must be 1–255 printable ASCII characters")),
        None => outbound.tag.clone(),
    };
    let label = match &options.label {
        Some(label) if components::is_label(label) => label.clone(),
        Some(_) => {
            return Err(option_error(
                "label",
                "must be a signature label ([a-z*][a-z0-9_-.*], at most 64 characters)",
            ));
        }
        None => outbound.label.clone(),
    };
    let key = stores
        .find(&ring, key_id)
        .await?
        .ok_or_else(|| SentinelError::UnknownKey {
            ring: ring.clone(),
            key_id: key_id.to_owned(),
        })?;
    if !key.can_sign() {
        return Err(SentinelError::NoSigningKey(ring));
    }
    if !key.algorithm().is_http_registered() || !config.ring(&ring)?.allows(key.algorithm()) {
        return Err(SentinelError::AlgorithmNotAllowed {
            ring,
            algorithm: key.algorithm(),
        });
    }
    let view = Message::outgoing(&request);
    let body = request.body().clone();
    let mut covered = Vec::new();
    for component in &requested {
        if component == "content-digest" && !body.is_empty() {
            let value = digest::header(&body, options.digest.unwrap_or(outbound.digest));
            request.headers_mut().insert(
                "content-digest",
                http::HeaderValue::from_str(&value).map_err(|_| option_error("digest", "must be a digest"))?,
            );
        }
        let absent = match component.as_str() {
            "@query" => view.query.is_empty(),
            "content-digest" => body.is_empty(),
            name if name.starts_with('@') => false,
            name => !request.headers().contains_key(name),
        };
        if !absent {
            covered.push(Item {
                value: Bare::String(component.clone()),
                parameters: Parameters::default(),
            });
        }
    }
    let created = crate::support::clock::seconds(crate::support::clock::now());
    let mut parameters = Parameters::default();
    parameters.set("created", Bare::Integer(created));
    if let Some(expires_in) = expires_in {
        parameters.set("expires", Bare::Integer(created + expires_in));
    }
    parameters.set("keyid", Bare::String(key_id.to_owned()));
    if options.nonce {
        parameters.set("nonce", Bare::String(random::token(32)?));
    }
    if options.include_alg.unwrap_or(outbound.include_alg) {
        parameters.set("alg", Bare::String(key.algorithm().as_str().to_owned()));
    }
    if let Some(tag) = tag {
        parameters.set("tag", Bare::String(tag));
    }
    let base = components::base(&Message::outgoing(&request), &covered, &parameters)?;
    let signature = signers::sign(&key, Purpose::Http, base.as_bytes())?;
    let mut inputs = existing(&request, "signature-input")?;
    let mut signatures = existing(&request, "signature")?;
    set(&mut inputs, &label, Member::InnerList(covered, parameters));
    set(
        &mut signatures,
        &label,
        Member::Item(Item {
            value: Bare::Bytes(signature),
            parameters: Parameters::default(),
        }),
    );
    let headers = request.headers_mut();
    for (name, dictionary) in [("signature-input", inputs), ("signature", signatures)] {
        let value = sf::serialize_dictionary(&dictionary)?;
        headers.insert(
            name,
            http::HeaderValue::from_str(&value).map_err(|_| option_error("label", "must serialize"))?,
        );
    }
    Ok(request)
}

fn existing(request: &http::Request<Bytes>, name: &str) -> Result<Dictionary, SentinelError> {
    let lines: Vec<&str> = request
        .headers()
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        sf::parse_dictionary(&lines.join(", "))
    }
}

fn set(dictionary: &mut Dictionary, key: &str, member: Member) {
    if let Some(entry) = dictionary.iter_mut().find(|(name, _)| name == key) {
        entry.1 = member;
    } else {
        dictionary.push((key.to_owned(), member));
    }
}

/// A verified signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedSignature {
    /// The label.
    pub label: String,
    /// The ring of the key.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// `created`.
    pub created: i64,
    /// `expires`.
    pub expires: Option<i64>,
    /// The nonce.
    pub nonce: Option<String>,
    /// The tag.
    pub tag: Option<String>,
    /// The covered components.
    pub components: Vec<String>,
    /// The key owner's morph type.
    pub owner_type: Option<String>,
    /// The key owner's key.
    pub owner_id: Option<String>,
}

/// A verified signature, with where and until when its nonce must be remembered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    /// The signature.
    pub signature: VerifiedSignature,
    /// The nonce scope (`http:` + 40 hex).
    pub scope: String,
    /// Remember the nonce until (seconds since the epoch).
    pub until: i64,
}

/// A request signature verified with its nonce NOT yet recorded, what
/// [`verify_request_signature_deferred`](crate::SentinelApi::verify_request_signature_deferred)
/// returns. Everything was checked, including that the nonce is unused; hand it to
/// [`commit_signature_nonce`](crate::SentinelApi::commit_signature_nonce) once the request is
/// accepted, before acting on it. Until then an identical copy verifies too. Only the verifier
/// builds one (a hand-built one would commit under whatever it claims).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeferredSignature {
    /// The signature.
    pub signature: VerifiedSignature,
    /// The signing key's nonce scope, as on the eager path.
    pub nonce_scope: String,
    /// When the nonce's record would expire (`created + max_age + clock_skew + 1`, seconds since
    /// the epoch): a commit from then on is `too_old`.
    pub nonce_until: i64,
    /// The request method (for the rejection event).
    pub method: String,
    /// The request path (for the rejection event).
    pub path: String,
}

impl DeferredSignature {
    /// Whether the signature carries a nonce for the commit to record.
    pub const fn has_nonce(&self) -> bool {
        self.signature.nonce.is_some()
    }
}

/// Verifies `message` like [`verify`] (a nonce already recorded is `replayed`) but leaves the
/// nonce unrecorded, for [`commit_nonce`].
///
/// # Errors
///
/// [`SentinelError::SignatureRejected`] with the PHP twin's reason, or a nonce store failure.
pub async fn verify_deferred(
    stores: &KeyStores,
    message: &Message,
    profile: &SignatureProfile,
    now: i64,
) -> Result<DeferredSignature, SentinelError> {
    let authenticated = authenticate(stores, message, profile, now).await?;
    if let Some(nonce) = &authenticated.signature.nonce
        && crate::nonces::seen(&authenticated.scope, nonce).await?
    {
        return Err(rejected(
            SignatureRejection::Replayed,
            Some(authenticated.signature.key_id.as_str()),
        ));
    }
    Ok(DeferredSignature {
        signature: authenticated.signature,
        nonce_scope: authenticated.scope,
        nonce_until: authenticated.until,
        method: message.method.clone(),
        path: message.path.clone(),
    })
}

/// Records the nonce of a [`DeferredSignature`], once: of any number of concurrent commits of one
/// nonce exactly one succeeds, the others are `replayed`. A commit from `nonce_until` on is
/// `too_old` (an already-expired record could not keep a second late commit out). A signature
/// without a nonce passes.
///
/// # Errors
///
/// [`SentinelError::SignatureRejected`] (`replayed`, `too_old`), or a nonce store failure.
pub async fn commit_nonce(deferred: &DeferredSignature, now: i64) -> Result<VerifiedSignature, SentinelError> {
    let signature = &deferred.signature;
    let Some(nonce) = &signature.nonce else {
        return Ok(signature.clone());
    };
    let key_id = Some(signature.key_id.as_str());
    if now >= deferred.nonce_until {
        return Err(rejected(SignatureRejection::TooOld, key_id));
    }
    let until = Timestamp::from_second(deferred.nonce_until).unwrap_or(Timestamp::MAX);
    if !crate::nonces::remember(&deferred.nonce_scope, nonce, until).await? {
        return Err(rejected(SignatureRejection::Replayed, key_id));
    }
    Ok(signature.clone())
}

/// `http:` + the first 40 hex digits of `sha256(ring \0 kid)`.
pub fn nonce_scope(ring: &str, key_id: &str) -> String {
    let digest = hex::encode(Digest::new(HashAlgorithm::Sha256).raw(format!("{ring}\0{key_id}")));
    format!("http:{}", &digest[..40])
}

fn rejected(reason: SignatureRejection, key_id: Option<&str>) -> SentinelError {
    SentinelError::rejected(reason, key_id.map(str::to_owned))
}

struct Selected {
    label: String,
    items: Vec<Item>,
    parameters: Parameters,
    signature: Vec<u8>,
}

fn select(message: &Message, profile: &SignatureProfile) -> Result<Selected, SentinelError> {
    let (Some(inputs), Some(signatures)) = (message.header("signature-input"), message.header("signature")) else {
        return Err(rejected(SignatureRejection::Missing, None));
    };
    let parsed = sf::parse_dictionary(&inputs.join(", "))
        .and_then(|inputs| sf::parse_dictionary(&signatures.join(", ")).map(|signatures| (inputs, signatures)));
    let Ok((inputs, signatures)) = parsed else {
        return Err(rejected(SignatureRejection::Malformed, None));
    };
    let label = if let Some(label) = &profile.label {
        label.clone()
    } else if inputs.len() == 1 {
        inputs[0].0.clone()
    } else if let Some(tag) = &profile.tag {
        inputs
            .iter()
            .find(|(_, member)| {
                matches!(member, Member::InnerList(_, parameters)
                    if parameters.get("tag") == Some(&Bare::String(tag.clone())))
            })
            .map(|(label, _)| label.clone())
            .ok_or_else(|| rejected(SignatureRejection::Ambiguous, None))?
    } else {
        return Err(rejected(SignatureRejection::Ambiguous, None));
    };
    let (Some(input), Some(signature)) = (sf::lookup(&inputs, &label), sf::lookup(&signatures, &label)) else {
        return Err(rejected(SignatureRejection::Missing, None));
    };
    match (input, signature) {
        (
            Member::InnerList(items, parameters),
            Member::Item(Item {
                value: Bare::Bytes(bytes),
                ..
            }),
        ) => Ok(Selected {
            label,
            items: items.clone(),
            parameters: parameters.clone(),
            signature: bytes.clone(),
        }),
        _ => Err(rejected(SignatureRejection::Malformed, None)),
    }
}

fn string_parameter(
    parameters: &Parameters,
    name: &str,
    required: bool,
    key_id: Option<&str>,
) -> Result<Option<String>, SentinelError> {
    match parameters.get(name) {
        Some(Bare::String(value)) => Ok(Some(value.clone())),
        None if required => Err(rejected(SignatureRejection::MissingParameter, key_id)),
        None => Ok(None),
        Some(_) => Err(rejected(SignatureRejection::Malformed, key_id)),
    }
}

fn integer_parameter(
    parameters: &Parameters,
    name: &str,
    required: bool,
    key_id: Option<&str>,
) -> Result<Option<i64>, SentinelError> {
    match parameters.get(name) {
        Some(Bare::Integer(value)) => Ok(Some(*value)),
        None if required => Err(rejected(SignatureRejection::MissingParameter, key_id)),
        None => Ok(None),
        Some(_) => Err(rejected(SignatureRejection::Malformed, key_id)),
    }
}

/// Verifies `message` against `profile` at `now` (seconds). Nonces are not remembered here: the
/// caller remembers [`Authenticated::scope`] + nonce until [`Authenticated::until`].
///
/// # Errors
///
/// [`SentinelError::SignatureRejected`] with the PHP twin's reason, in its order.
pub async fn authenticate(
    stores: &KeyStores,
    message: &Message,
    profile: &SignatureProfile,
    now: i64,
) -> Result<Authenticated, SentinelError> {
    let selected = select(message, profile)?;
    let covered = components::covered(&selected.items)?;
    let parameters = &selected.parameters;
    let key_id = string_parameter(parameters, "keyid", true, None)?
        .ok_or_else(|| rejected(SignatureRejection::MissingParameter, None))?;
    let id = Some(key_id.as_str());
    let created = integer_parameter(parameters, "created", true, id)?
        .ok_or_else(|| rejected(SignatureRejection::MissingParameter, id))?;
    let expires = integer_parameter(parameters, "expires", false, id)?;
    let nonce = string_parameter(parameters, "nonce", profile.require_nonce && message.is_request, id)?;
    let tag = string_parameter(parameters, "tag", false, id)?;
    let alg = string_parameter(parameters, "alg", false, id)?;
    if profile.tag.is_some() && tag != profile.tag {
        return Err(rejected(SignatureRejection::TagMismatch, id));
    }
    if nonce.as_ref().is_some_and(|nonce| nonce.len() > MAX_NONCE_LENGTH) {
        return Err(rejected(SignatureRejection::Malformed, id));
    }
    coverage(message, profile, &covered, id)?;
    window(profile, created, expires, now, id)?;
    let key = key(stores, profile, &key_id, alg.as_deref()).await?;
    if covered.iter().any(|component| component == "content-digest") || message.header("content-digest").is_some() {
        let rejection = if message.body_unavailable {
            Some(SignatureRejection::DigestMismatch)
        } else {
            digest::verify(&message.header("content-digest").unwrap_or_default(), &message.body)
        };
        if let Some(rejection) = rejection {
            return Err(rejected(rejection, id));
        }
    }
    let base = components::base(message, &selected.items, parameters)?;
    if !signers::verify(&key, Purpose::Http, base.as_bytes(), &selected.signature) {
        return Err(rejected(SignatureRejection::InvalidSignature, id));
    }
    Ok(Authenticated {
        scope: nonce_scope(&key.ring, &key.key_id),
        until: created + profile.max_age + profile.clock_skew + 1,
        signature: VerifiedSignature {
            label: selected.label,
            ring: key.ring.clone(),
            key_id,
            algorithm: key.algorithm(),
            created,
            expires,
            nonce,
            tag,
            components: covered,
            owner_type: key.owner_type.clone(),
            owner_id: key.owner_id.clone(),
        },
    })
}

/// Verifies `message` against `profile` at `now` (seconds) and remembers its nonce: a second
/// verify of the same signature is [`SignatureRejection::Replayed`].
///
/// # Errors
///
/// [`SentinelError::SignatureRejected`] with the PHP twin's reason, or a database failure.
pub async fn verify(
    stores: &KeyStores,
    message: &Message,
    profile: &SignatureProfile,
    now: i64,
) -> Result<VerifiedSignature, SentinelError> {
    let authenticated = authenticate(stores, message, profile, now).await?;
    if let Some(nonce) = &authenticated.signature.nonce {
        let until = Timestamp::from_second(authenticated.until).unwrap_or(Timestamp::MAX);
        if !crate::nonces::remember(&authenticated.scope, nonce, until).await? {
            return Err(rejected(
                SignatureRejection::Replayed,
                Some(authenticated.signature.key_id.as_str()),
            ));
        }
    }
    Ok(authenticated.signature)
}

fn coverage(
    message: &Message,
    profile: &SignatureProfile,
    covered: &[String],
    key_id: Option<&str>,
) -> Result<(), SentinelError> {
    if message.method_overridden {
        return Err(rejected(SignatureRejection::Malformed, key_id));
    }
    let mut required: Vec<String> = if message.is_request {
        profile.components.clone()
    } else {
        let mut required: Vec<String> = profile
            .components
            .iter()
            .filter(|component| !components::REQUEST_DERIVED.contains(&component.as_str()))
            .cloned()
            .collect();
        required.push("@status".to_owned());
        required
    };
    if message.is_request && profile.require_query && !message.query.is_empty() {
        required.push("@query".to_owned());
    }
    if profile.require_content_digest && (!message.body.is_empty() || message.body_unavailable) {
        required.push("content-digest".to_owned());
    }
    if required.iter().any(|component| !covered.contains(component)) {
        return Err(rejected(SignatureRejection::MissingComponent, key_id));
    }
    Ok(())
}

fn window(
    profile: &SignatureProfile,
    created: i64,
    expires: Option<i64>,
    now: i64,
    key_id: Option<&str>,
) -> Result<(), SentinelError> {
    let rejection = if created > now + profile.clock_skew {
        Some(SignatureRejection::NotYetValid)
    } else if created < now - profile.max_age - profile.clock_skew {
        Some(SignatureRejection::TooOld)
    } else if expires.is_some_and(|expires| expires < now - profile.clock_skew) {
        Some(SignatureRejection::Expired)
    } else {
        None
    };
    rejection.map_or(Ok(()), |reason| Err(rejected(reason, key_id)))
}

async fn key(
    stores: &KeyStores,
    profile: &SignatureProfile,
    key_id: &str,
    alg: Option<&str>,
) -> Result<SealingKey, SentinelError> {
    let id = Some(key_id);
    let key = match stores.find(&profile.ring, key_id).await {
        Ok(Some(key)) => key,
        Ok(None) | Err(SentinelError::UnknownRing(_)) => return Err(rejected(SignatureRejection::UnknownKey, id)),
        Err(error) => return Err(error),
    };
    let ring = stores.config().ring(&profile.ring)?;
    let algorithm = key.algorithm();
    let rejection = match key.status {
        crate::enums::KeyStatus::Pending | crate::enums::KeyStatus::Retired => Some(SignatureRejection::UnknownKey),
        crate::enums::KeyStatus::Revoked => Some(SignatureRejection::RevokedKey),
        _ if alg.is_some_and(|alg| !Algorithm::from_value(alg).is_some_and(Algorithm::is_http_registered))
            || !algorithm.is_http_registered() =>
        {
            Some(SignatureRejection::UnsupportedAlgorithm)
        }
        _ if alg.is_some_and(|alg| alg != algorithm.as_str()) => Some(SignatureRejection::AlgorithmMismatch),
        _ if !profile.allows(algorithm) || !ring.allows(algorithm) => Some(SignatureRejection::AlgorithmNotAllowed),
        _ if key.can_sign() && !profile.accept_signing_keys => Some(SignatureRejection::UnknownKey),
        _ => None,
    };
    rejection.map_or(Ok(key), |reason| Err(rejected(reason, id)))
}

/// The `Accept-Signature` advertisement for a 401 (what the profile expects).
pub fn advertisement(message: &Message, profile: &SignatureProfile) -> String {
    let mut wanted = profile.components.clone();
    if profile.require_query && !message.query.is_empty() {
        wanted.push("@query".to_owned());
    }
    if profile.require_content_digest && (!message.body.is_empty() || message.body_unavailable) {
        wanted.push("content-digest".to_owned());
    }
    let mut unique: Vec<String> = Vec::new();
    for component in wanted {
        if !unique.contains(&component) {
            unique.push(component);
        }
    }
    let mut parameters = Parameters::default();
    parameters.set("created", Bare::Boolean(true));
    if profile.require_nonce {
        parameters.set("nonce", Bare::Boolean(true));
    }
    if let Some(tag) = &profile.tag {
        parameters.set("tag", Bare::String(tag.clone()));
    }
    let items = unique
        .into_iter()
        .map(|component| Item {
            value: Bare::String(component),
            parameters: Parameters::default(),
        })
        .collect();
    let label = profile.label.clone().unwrap_or_else(|| "sig1".to_owned());
    sf::serialize_dictionary(&vec![(label, Member::InnerList(items, parameters))]).unwrap_or_default()
}

/// Whether the settings let a profile name through (`[a-z][a-z0-9_-]{0,63}`, configured).
pub fn profile<'a>(config: &'a SentinelConfig, name: Option<&str>) -> Result<&'a SignatureProfile, SentinelError> {
    config.profile(name)
}
