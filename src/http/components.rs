//! RFC 9421 components and signature bases, and RFC 9530 `Content-Digest` (PHP's
//! `ComponentResolver`, `SignatureBase`, `ContentDigest` and the message views).

use bytes::Bytes;
use crypto_for_rust_laravel::hash::{Digest, constant_time_equals};

use crate::enums::{DigestAlgorithm, SignatureRejection};
use crate::error::SentinelError;
use crate::http::sf::{self, Bare, Item, Member, Parameters};

/// The request-derived components.
pub const REQUEST_DERIVED: &[&str] = &["@method", "@target-uri", "@authority", "@scheme", "@path", "@query"];

/// An HTTP message as signatures see it.
#[derive(Debug, Clone, Default)]
pub struct Message {
    /// A request (not a response).
    pub is_request: bool,
    /// The method.
    pub method: String,
    /// The method was overridden (`X-HTTP-Method-Override`, `_method`): never verified.
    pub method_overridden: bool,
    /// The scheme, lowercase.
    pub scheme: String,
    /// The authority, lowercase, without a default port.
    pub authority: String,
    /// The path (`/` when empty).
    pub path: String,
    /// The query, without `?`.
    pub query: String,
    /// The status (responses).
    pub status: Option<u16>,
    /// Header lines, names lowercase, in order.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Bytes,
    /// The body couldn't be read (a stream or an upload).
    pub body_unavailable: bool,
}

fn default_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" => Some("80"),
        "https" => Some("443"),
        _ => None,
    }
}

/// `host[:port]` without the scheme's default port (`[v6]:port` too).
pub fn strip_default_port(authority: &str, scheme: &str) -> String {
    let authority = authority.to_ascii_lowercase();
    let Some(default) = default_port(scheme) else {
        return authority;
    };
    let split = if authority.starts_with('[') {
        authority.find("]:").map(|at| at + 1)
    } else {
        authority.rfind(':').filter(|at| !authority[..*at].contains(':'))
    };
    match split {
        Some(at) => {
            let port = &authority[at + 1..];
            if !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.trim_start_matches('0') == default
            {
                authority[..at].to_owned()
            } else {
                authority
            }
        }
        None => authority,
    }
}

impl Message {
    /// An outgoing request: the authority comes from the `Host` header, else the URI.
    pub fn outgoing(request: &http::Request<Bytes>) -> Self {
        let uri = request.uri();
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let host_header = request
            .headers()
            .get_all(http::header::HOST)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        let authority = if host_header.trim().is_empty() {
            let host = uri.host().unwrap_or_default().to_ascii_lowercase();
            match uri.port_u16() {
                Some(port) if Some(port.to_string().as_str()) != default_port(&scheme) => format!("{host}:{port}"),
                _ => host,
            }
        } else {
            strip_default_port(host_header.trim(), &scheme)
        };
        let path = if uri.path().is_empty() { "/" } else { uri.path() };
        Self {
            is_request: true,
            method: request.method().as_str().to_owned(),
            method_overridden: false,
            scheme,
            authority,
            path: path.to_owned(),
            query: uri.query().unwrap_or_default().to_owned(),
            status: None,
            headers: header_lines(request.headers()),
            body: request.body().clone(),
            body_unavailable: false,
        }
    }

    /// An incoming request, with its buffered body (`body_unavailable` when it couldn't be read).
    ///
    /// The method counts as overridden when `X-HTTP-Method-Override` or a `_method` query value
    /// changed (or would change) a POST, as Laravel's method spoofing does: such a request is
    /// never verified.
    pub fn incoming(request: &laravel::http::Request, body: Bytes, body_unavailable: bool) -> Self {
        let origin = request.origin();
        let (scheme, authority) = origin.split_once("://").unwrap_or(("http", origin.as_str()));
        let scheme = scheme.to_ascii_lowercase();
        let method = request.method().as_str().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let header_override = request
            .headers()
            .get("x-http-method-override")
            .and_then(|value| value.to_str().ok())
            .map(str::to_ascii_uppercase);
        let query_override = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(name, _)| *name == "_method")
            .map(|(_, value)| value.to_ascii_uppercase());
        let method_overridden = [header_override, query_override]
            .into_iter()
            .flatten()
            .any(|spoofed| !spoofed.is_empty() && spoofed != "POST" && (method == "POST" || method == spoofed));
        let path = request.uri().path();
        Self {
            is_request: true,
            method,
            method_overridden,
            authority: strip_default_port(authority, &scheme),
            scheme,
            path: if path.is_empty() {
                "/".to_owned()
            } else {
                path.to_owned()
            },
            query,
            status: None,
            headers: header_lines(request.headers()),
            body,
            body_unavailable,
        }
    }

    /// A response to `request` (for response signatures).
    pub fn response(status: u16, headers: &http::HeaderMap, body: Bytes) -> Self {
        Self {
            is_request: false,
            status: Some(status),
            headers: header_lines(headers),
            body,
            ..Self::default()
        }
    }

    /// The lines of a header, or `None` when absent.
    pub fn header(&self, name: &str) -> Option<Vec<&str>> {
        let lines: Vec<&str> = self
            .headers
            .iter()
            .filter(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
            .collect();
        (!lines.is_empty()).then_some(lines)
    }
}

/// Header lines with lowercase names (values that aren't visible ASCII are read as Latin-1, as PHP
/// keeps raw bytes).
pub fn header_lines(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let text = value.to_str().map_or_else(
                |_| value.as_bytes().iter().map(|byte| char::from(*byte)).collect(),
                str::to_owned,
            );
            (name.as_str().to_owned(), text)
        })
        .collect()
}

fn rejected(reason: SignatureRejection) -> SentinelError {
    SentinelError::rejected(reason, None)
}

/// Whether a component is supported: any header field, and the derived ones but `@request-target`.
pub fn supported(component: &str) -> bool {
    !component.starts_with('@') || REQUEST_DERIVED.contains(&component) || component == "@status"
}

fn is_field_name(component: &str) -> bool {
    !component.is_empty()
        && component
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+.^_`|~-".contains(&byte))
}

/// A component's value in `message`.
///
/// # Errors
///
/// A malformed, unsupported or absent component.
pub fn value(message: &Message, component: &str) -> Result<String, SentinelError> {
    if component.starts_with('@') {
        return derived(message, component);
    }
    if !is_field_name(component) {
        return Err(rejected(SignatureRejection::Malformed));
    }
    let lines = message
        .header(component)
        .ok_or_else(|| rejected(SignatureRejection::MissingComponent))?;
    Ok(lines.into_iter().map(fold).collect::<Vec<_>>().join(", "))
}

/// Replaces obs-fold (`\r?\n[ \t]+`) with one space and trims spaces and tabs.
fn fold(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        let newline = match character {
            '\r' if chars.peek() == Some(&'\n') => {
                chars.next();
                true
            }
            '\n' => true,
            _ => false,
        };
        if newline && matches!(chars.peek(), Some(' ' | '\t')) {
            while matches!(chars.peek(), Some(' ' | '\t')) {
                chars.next();
            }
            out.push(' ');
        } else if newline {
            if character == '\r' {
                out.push('\r');
            }
            out.push('\n');
        } else {
            out.push(character);
        }
    }
    out.trim_matches([' ', '\t']).to_owned()
}

fn derived(message: &Message, component: &str) -> Result<String, SentinelError> {
    if !supported(component) {
        return Err(rejected(SignatureRejection::UnsupportedComponent));
    }
    let value = match component {
        "@method" => Some(message.method.clone()),
        "@authority" => Some(message.authority.clone()),
        "@scheme" => Some(message.scheme.clone()),
        "@path" => Some(message.path.clone()),
        "@query" => Some(format!("?{}", message.query)),
        "@target-uri" => message.is_request.then(|| {
            let query = if message.query.is_empty() {
                String::new()
            } else {
                format!("?{}", message.query)
            };
            format!("{}://{}{}{query}", message.scheme, message.authority, message.path)
        }),
        _ => message.status.map(|status| status.to_string()),
    };
    value.ok_or_else(|| rejected(SignatureRejection::UnsupportedComponent))
}

/// The covered components of a `Signature-Input` member: lowercase, parameterless, supported,
/// unique.
///
/// # Errors
///
/// A component that breaks those rules.
pub fn covered(items: &[Item]) -> Result<Vec<String>, SentinelError> {
    let mut components: Vec<String> = Vec::with_capacity(items.len());
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    for item in items {
        let Bare::String(name) = &item.value else {
            return Err(rejected(SignatureRejection::Malformed));
        };
        if name.is_empty() || name.to_lowercase() != *name {
            return Err(rejected(SignatureRejection::Malformed));
        }
        if !item.parameters.is_empty() || !supported(name) {
            return Err(rejected(SignatureRejection::UnsupportedComponent));
        }
        if !seen.insert(name.as_str()) {
            return Err(rejected(SignatureRejection::Malformed));
        }
        components.push(name.clone());
    }
    Ok(components)
}

/// The signature base (RFC 9421 §2.5).
///
/// # Errors
///
/// A component that can't be resolved.
pub fn base(message: &Message, items: &[Item], parameters: &Parameters) -> Result<String, SentinelError> {
    let mut lines = Vec::with_capacity(items.len() + 1);
    for component in covered(items)? {
        lines.push(format!("\"{component}\": {}", value(message, &component)?));
    }
    lines.push(format!(
        "\"@signature-params\": {}",
        sf::serialize_inner_list(items, parameters)?
    ));
    Ok(lines.join("\n"))
}

/// `[a-z*][a-z0-9_-.*]{0,63}`
pub fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && matches!(bytes[0], b'a'..=b'z' | b'*')
        && bytes[1..]
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*'))
}

/// 1–255 printable ASCII characters.
pub fn is_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 255 && tag.bytes().all(|byte| (0x20..=0x7E).contains(&byte))
}

/// Checks a configured component list (lowercase, supported, no `@status`).
///
/// # Errors
///
/// A component that breaks those rules.
pub fn validate_list(key: &str, components: &[String]) -> Result<(), SentinelError> {
    for component in components {
        if component.is_empty() || component.to_lowercase() != *component || !supported(component) {
            return Err(SentinelError::config(
                key,
                "must be a list of lowercase, supported component names",
            ));
        }
        if component == "@status" {
            return Err(SentinelError::config(
                key,
                "must not list @status (a request has no status; response signatures always cover it)",
            ));
        }
    }
    Ok(())
}

/// RFC 9530 `Content-Digest`.
pub mod digest {
    use super::{
        Bare, Digest, DigestAlgorithm, Item, Member, Parameters, SignatureRejection, constant_time_equals, sf,
    };

    /// The header value for `body`.
    pub fn header(body: &[u8], algorithm: DigestAlgorithm) -> String {
        let item = Member::Item(Item {
            value: Bare::Bytes(Digest::new(algorithm.hash()).raw(body)),
            parameters: Parameters::default(),
        });
        sf::serialize_dictionary(&vec![(algorithm.as_str().to_owned(), item)]).unwrap_or_default()
    }

    /// Checks `body` against the header lines: `None` when every supported digest matches.
    pub fn verify(lines: &[&str], body: &[u8]) -> Option<SignatureRejection> {
        let Ok(members) = sf::parse_dictionary(&lines.join(", ")) else {
            return Some(SignatureRejection::Malformed);
        };
        let mut checked = 0;
        for (name, member) in &members {
            let Some(algorithm) = DigestAlgorithm::from_value(name) else {
                continue;
            };
            let Member::Item(Item {
                value: Bare::Bytes(expected),
                ..
            }) = member
            else {
                return Some(SignatureRejection::Malformed);
            };
            if !constant_time_equals(Digest::new(algorithm.hash()).raw(body), expected) {
                return Some(SignatureRejection::DigestMismatch);
            }
            checked += 1;
        }
        (checked == 0).then_some(SignatureRejection::UnsupportedDigest)
    }
}
