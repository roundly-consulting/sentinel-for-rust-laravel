//! RFC 9457 problem details (`application/problem+json`) with a `code` member (PHP's `Problem`).

use bytes::Bytes;

use crate::canonical::{Jv, encode};
use crate::config::SentinelConfig;
use crate::enums::{IdempotencyRejection, SignatureRejection};
use crate::lang;

/// A problem response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The status.
    pub status: u16,
    /// The `code` member.
    pub code: String,
    /// Extra headers (`Retry-After`, `Accept-Signature`).
    pub headers: Vec<(String, String)>,
    messages: String,
}

impl Problem {
    /// A problem whose title and detail come from `messages.problems.<code>`.
    pub fn new(status: u16, code: impl Into<String>) -> Self {
        let code = code.into();
        Self {
            status,
            messages: code.clone(),
            code,
            headers: Vec::new(),
        }
    }

    /// An HTTP signature rejection: the code is `signature_rejected` unless `debug` shows the
    /// reason.
    pub fn signature(reason: SignatureRejection, debug: bool, accept_signature: Option<String>) -> Self {
        let mut problem = Self::new(401, if debug { reason.as_str() } else { "signature_rejected" });
        "signature_rejected".clone_into(&mut problem.messages);
        if let Some(advertisement) = accept_signature {
            problem.headers.push(("Accept-Signature".to_owned(), advertisement));
        }
        problem
    }

    /// An idempotency rejection.
    pub fn idempotency(rejection: IdempotencyRejection, retry_after: Option<u64>) -> Self {
        let mut problem = Self::new(rejection.status(), rejection.as_str());
        if let Some(seconds) = retry_after {
            problem.headers.push(("Retry-After".to_owned(), seconds.to_string()));
        }
        problem
    }

    /// A rejected nonce or one-time link.
    pub fn nonce() -> Self {
        Self::new(403, "nonce_rejected")
    }

    /// The JSON body in `locale` (the current one when `None`), as PHP writes it.
    pub fn body(&self, config: &SentinelConfig, locale: Option<&str>) -> String {
        let message = |part: &str| {
            let key = format!("messages.problems.{}.{part}", self.messages);
            let line = locale.map_or_else(|| lang::line(&key, &[]), |locale| lang::line_in(locale, &key, &[]));
            (!line.is_empty() && !line.ends_with(&key)).then_some(line)
        };
        let mut members: Vec<(String, Jv)> = Vec::new();
        if let Some(base) = config
            .problem_type_base
            .as_deref()
            .filter(|base| !base.trim().is_empty())
        {
            members.push(("type".to_owned(), Jv::Str(format!("{base}#{}", self.code))));
        }
        members.push((
            "title".to_owned(),
            Jv::Str(message("title").unwrap_or_else(|| self.code.clone())),
        ));
        members.push(("status".to_owned(), Jv::Int(i64::from(self.status))));
        if let Some(detail) = message("detail") {
            members.push(("detail".to_owned(), Jv::Str(detail)));
        }
        members.push(("code".to_owned(), Jv::Str(self.code.clone())));
        // PHP keeps insertion order: write members in order rather than through the sorting encoder.
        let parts: Vec<String> = members
            .iter()
            .map(|(name, value)| {
                format!(
                    "{}:{}",
                    encode(&Jv::str(name)).unwrap_or_default(),
                    encode(value).unwrap_or_default()
                )
            })
            .collect();
        format!("{{{}}}", parts.join(","))
    }

    /// The response.
    pub fn response(&self, config: &SentinelConfig) -> http::Response<Bytes> {
        let mut response = http::Response::new(Bytes::from(self.body(config, None)));
        *response.status_mut() = http::StatusCode::from_u16(self.status).unwrap_or(http::StatusCode::BAD_REQUEST);
        let headers = response.headers_mut();
        for (name, value) in &self.headers {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()),
                http::HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}
