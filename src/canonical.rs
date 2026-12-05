//! Canonical format v1: RFC 8785 (JCS) documents, field normalisation, and the seal, ledger,
//! checkpoint and anchor documents every MAC and signature covers. Byte for byte PHP's
//! `RoundlyConsulting\Sentinel\Canonical` (pinned by the `format-v1.json` golden).

use std::fmt::Write as _;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, Hmac, constant_time_equals};
use laravel::time::Timestamp;

use crate::enums::{Algorithm, SealEvent, VerificationStatus};
use crate::error::CanonicalError;
use crate::support::clock;

/// The deepest nesting a canonical document may have.
pub const MAX_DEPTH: usize = 64;

/// A JSON value as the canonical encoder sees it: objects keep their members as given and are
/// sorted on output.
#[derive(Debug, Clone, PartialEq)]
pub enum Jv {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// An exact integer.
    Int(i64),
    /// A double, written in ECMAScript's shortest form.
    Float(f64),
    /// A string.
    Str(String),
    /// A list.
    List(Vec<Jv>),
    /// An object.
    Object(Vec<(String, Jv)>),
}

impl Jv {
    /// A string value.
    pub fn str(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    /// A string, or `null`.
    pub fn opt(value: Option<impl Into<String>>) -> Self {
        value.map_or(Self::Null, |value| Self::Str(value.into()))
    }

    /// Converts decoded JSON. Integers beyond `i64` become strings, as PHP's
    /// `JSON_BIGINT_AS_STRING` keeps them.
    pub fn from_json(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(value) => Self::Bool(*value),
            serde_json::Value::Number(number) => number.as_i64().map_or_else(
                || {
                    if number.is_u64() {
                        Self::Str(number.to_string())
                    } else {
                        Self::Float(number.as_f64().unwrap_or(f64::NAN))
                    }
                },
                Self::Int,
            ),
            serde_json::Value::String(value) => Self::Str(value.clone()),
            serde_json::Value::Array(items) => Self::List(items.iter().map(Self::from_json).collect()),
            serde_json::Value::Object(members) => Self::Object(
                members
                    .iter()
                    .map(|(key, value)| (key.clone(), Self::from_json(value)))
                    .collect(),
            ),
        }
    }
}

/// Encodes `value` as RFC 8785 canonical JSON.
///
/// # Errors
///
/// A non-finite number or a document nested deeper than [`MAX_DEPTH`].
pub fn encode(value: &Jv) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write(value, 0, &mut out)?;
    Ok(out)
}

/// Re-encodes JSON text canonically.
///
/// # Errors
///
/// Text that isn't JSON, or a document [`encode`] refuses.
pub fn canonicalize(json: &str) -> Result<String, CanonicalError> {
    // PHP decodes with JSON_BIGINT_AS_STRING: an integer literal beyond PHP's int range is a string.
    let json = quote_big_integers(json);
    let value: serde_json::Value = serde_json::from_str(&json).map_err(|error| {
        // PHP decodes an out-of-range number as INF, which the encoder then refuses.
        if error.to_string().starts_with("number out of range") {
            CanonicalError::NotRepresentable
        } else {
            CanonicalError::InvalidJson
        }
    })?;
    // PHP's `json_decode` depth counts the innermost value too: 64 nested arrays exceed it.
    if depth(&value) >= MAX_DEPTH {
        return Err(CanonicalError::InvalidJson);
    }
    encode(&Jv::from_json(&value))
}

/// Quotes every integer literal outside PHP's `int` range (outside strings), leaving the rest as
/// written; malformed text is left to the parser.
fn quote_big_integers(json: &str) -> std::borrow::Cow<'_, str> {
    let bytes = json.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            match byte {
                b'\\' => index += 1,
                b'"' => in_string = false,
                _ => {}
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            let mut end = index + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_digit() || matches!(bytes[end], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                end += 1;
            }
            let token = &json[start..end];
            let integer = token
                .bytes()
                .enumerate()
                .all(|(at, digit)| digit.is_ascii_digit() || (at == 0 && digit == b'-'))
                && token.bytes().any(|digit| digit.is_ascii_digit());
            if integer && token.parse::<i64>().is_err() {
                let text = out.get_or_insert_with(|| String::with_capacity(json.len() + 8));
                text.push_str(&json[copied..start]);
                text.push('"');
                text.push_str(token);
                text.push('"');
                copied = end;
            }
            index = end;
            continue;
        }
        index += 1;
    }
    match out {
        Some(mut text) => {
            text.push_str(&json[copied..]);
            std::borrow::Cow::Owned(text)
        }
        None => std::borrow::Cow::Borrowed(json),
    }
}

fn depth(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn write(value: &Jv, level: usize, out: &mut String) -> Result<(), CanonicalError> {
    if level > MAX_DEPTH {
        return Err(CanonicalError::InvalidJson);
    }
    match value {
        Jv::Null => out.push_str("null"),
        Jv::Bool(true) => out.push_str("true"),
        Jv::Bool(false) => out.push_str("false"),
        Jv::Int(value) => {
            let _ = write!(out, "{value}");
        }
        Jv::Float(value) => out.push_str(&number(*value)?),
        Jv::Str(value) => string(value, out),
        Jv::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write(item, level + 1, out)?;
            }
            out.push(']');
        }
        Jv::Object(members) => {
            let mut sorted: Vec<&(String, Jv)> = members.iter().collect();
            // RFC 8785 §3.2.3: UTF-16 code units, compared as unsigned integers.
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                string(key, out);
                out.push(':');
                write(item, level + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Writes `value` as PHP's `json_encode` does with unescaped slashes, Unicode and line
/// terminators.
fn string(value: &str, out: &mut String) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", control as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// The shortest round-trip digits of `value` and its decimal exponent `n` (value = 0.d × 10^n).
fn digits(value: f64) -> Result<(bool, String, i32), CanonicalError> {
    if !value.is_finite() {
        return Err(CanonicalError::NotRepresentable);
    }
    if value == 0.0 {
        return Ok((false, "0".to_owned(), 0));
    }
    let negative = value < 0.0;
    // Rust's `{:e}` is the shortest representation that parses back to the same double.
    let formatted = format!("{:e}", value.abs());
    let (mantissa, power) = formatted.split_once('e').unwrap_or((formatted.as_str(), "0"));
    let power: i32 = power.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = tie_to_even(value.abs(), digits, power);
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    Ok((negative, digits.to_owned(), power + 1))
}

/// ECMAScript picks the even digit when two shortest candidates are equally near (an exact tie);
/// Rust's shortest formatting rounds such a tie up. `digits` × 10^(power+1-len) is Rust's choice.
fn tie_to_even(value: f64, digits: String, power: i32) -> String {
    let k = digits.len();
    if digits.bytes().last().is_none_or(|last| (last - b'0') % 2 != 1) {
        return digits;
    }
    // Every double has a finite decimal expansion of at most 767 significant digits.
    let exact = format!("{value:.800e}");
    let Some((mantissa, exponent)) = exact.split_once('e') else {
        return digits;
    };
    if exponent.parse::<i32>().ok() != Some(power) {
        return digits;
    }
    let exact: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let (Some(head), Some(rest)) = (exact.get(..k), exact.get(k..)) else {
        return digits;
    };
    let tie = rest.starts_with('5') && rest.bytes().skip(1).all(|digit| digit == b'0');
    if !tie {
        return digits;
    }
    let alternative = if head == digits {
        increment(head)
    } else {
        head.to_owned()
    };
    let even = alternative.len() == k
        && alternative
            .bytes()
            .last()
            .is_some_and(|last| (last - b'0').is_multiple_of(2));
    let round_trips = format!("{}.{}e{power}", &alternative[..1], &alternative[1..])
        .parse::<f64>()
        .is_ok_and(|parsed| parsed.to_bits() == value.to_bits());
    if even && round_trips { alternative } else { digits }
}

/// ECMAScript's `Number.prototype.toString` (RFC 8785 §3.2.2.3).
///
/// # Errors
///
/// NaN and the infinities.
pub fn number(value: f64) -> Result<String, CanonicalError> {
    let (negative, digits, n) = digits(value)?;
    if digits == "0" {
        return Ok("0".to_owned());
    }
    let k = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat(usize::try_from(n - k).unwrap_or(0)))
    } else if n > 0 && n <= 21 {
        let split = usize::try_from(n).unwrap_or(0);
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if n > -6 && n <= 0 {
        format!("0.{}{digits}", "0".repeat(usize::try_from(-n).unwrap_or(0)))
    } else {
        let exponent = n - 1;
        let sign = if exponent >= 0 { '+' } else { '-' };
        let rest = if k > 1 {
            format!(".{}", &digits[1..])
        } else {
            String::new()
        };
        format!("{}{rest}e{sign}{}", &digits[..1], exponent.abs())
    };
    Ok(if negative { format!("-{body}") } else { body })
}

/// The plain (never exponential) decimal form of `value`, as PHP's `JcsNumber::plain`.
///
/// # Errors
///
/// NaN and the infinities.
pub fn plain(value: f64) -> Result<String, CanonicalError> {
    let (negative, digits, n) = digits(value)?;
    if digits == "0" {
        return Ok("0".to_owned());
    }
    let k = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    let body = if n >= k {
        format!("{digits}{}", "0".repeat(usize::try_from(n - k).unwrap_or(0)))
    } else if n > 0 {
        let split = usize::try_from(n).unwrap_or(0);
        format!("{}.{}", &digits[..split], &digits[split..])
    } else {
        format!("0.{}{digits}", "0".repeat(usize::try_from(-n).unwrap_or(0)))
    };
    Ok(if negative { format!("-{body}") } else { body })
}

/// A field's declared type: its manifest tag (`str`, `int`, `dec:2`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealType {
    /// Inferred from the value (`auto`).
    Auto,
    /// A string (`str`).
    String,
    /// An integer (`int`).
    Integer,
    /// A decimal with a fixed scale (`dec:N`).
    Decimal(u8),
    /// A float rounded half-even to a scale (`flt:N`).
    Float(u8),
    /// A boolean (`bool`).
    Boolean,
    /// A date and time, normalised to UTC (`dt`).
    DateTime,
    /// A calendar date (`date`).
    Date,
    /// JSON, canonicalised (`json`).
    Json,
    /// Bytes, base64url (`bin`).
    Binary,
    /// A decrypted value, typed like `auto` (`plain`).
    Plaintext,
}

impl SealType {
    /// The largest scale `dec:N` and `flt:N` accept.
    pub const MAX_SCALE: u8 = 30;

    /// The manifest tag.
    pub fn tag(self) -> String {
        match self {
            Self::Auto => "auto".to_owned(),
            Self::String => "str".to_owned(),
            Self::Integer => "int".to_owned(),
            Self::Decimal(scale) => format!("dec:{scale}"),
            Self::Float(scale) => format!("flt:{scale}"),
            Self::Boolean => "bool".to_owned(),
            Self::DateTime => "dt".to_owned(),
            Self::Date => "date".to_owned(),
            Self::Json => "json".to_owned(),
            Self::Binary => "bin".to_owned(),
            Self::Plaintext => "plain".to_owned(),
        }
    }

    /// Parses a manifest tag; `None` for anything PHP's `SealType::tryFromTag` refuses.
    pub fn from_tag(tag: &str) -> Option<Self> {
        if let Some((kind, scale)) = tag.split_once(':') {
            if scale.is_empty() || scale.len() > 2 || !scale.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let value: u8 = scale.parse().ok()?;
            if value > Self::MAX_SCALE || value.to_string() != scale {
                return None;
            }
            return match kind {
                "dec" => Some(Self::Decimal(value)),
                "flt" => Some(Self::Float(value)),
                _ => None,
            };
        }
        Some(match tag {
            "auto" => Self::Auto,
            "str" => Self::String,
            "int" => Self::Integer,
            "bool" => Self::Boolean,
            "dt" => Self::DateTime,
            "date" => Self::Date,
            "json" => Self::Json,
            "bin" => Self::Binary,
            "plain" => Self::Plaintext,
            _ => return None,
        })
    }
}

/// A raw value as the database (or a computed field) hands it over.
#[derive(Debug, Clone, PartialEq)]
pub enum Raw {
    /// SQL NULL.
    Null,
    /// Text.
    Str(String),
    /// Bytes that may not be UTF-8.
    Bytes(Vec<u8>),
    /// An integer.
    Int(i64),
    /// A double.
    Float(f64),
    /// A boolean.
    Bool(bool),
    /// A moment in time.
    Time(Timestamp),
    /// A structured value (arrays, objects): encoded canonically.
    Json(Jv),
}

impl From<&str> for Raw {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}

impl From<String> for Raw {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<i64> for Raw {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for Raw {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl<T: Into<Raw>> From<Option<T>> for Raw {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// One normalised field of a seal document: `[name, tag, value]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValue {
    /// `a:<column>` or `c:<name>`.
    pub name: String,
    /// The tag the value was normalised as.
    pub tag: String,
    /// The canonical text, or `None` for NULL.
    pub value: Option<String>,
}

impl FieldValue {
    fn tuple(&self) -> Jv {
        Jv::List(vec![
            Jv::str(&self.name),
            Jv::str(&self.tag),
            Jv::opt(self.value.clone()),
        ])
    }
}

/// Normalises `raw` as `declared` (PHP's `Normalizer::normalize`).
///
/// # Errors
///
/// A value the declared type can't represent exactly.
pub fn normalize(name: &str, declared: SealType, raw: &Raw) -> Result<FieldValue, CanonicalError> {
    let field = |tag: String, value: String| FieldValue {
        name: name.to_owned(),
        tag,
        value: Some(value),
    };
    if *raw == Raw::Null {
        let tag = if matches!(declared, SealType::Auto | SealType::Plaintext) {
            "null".to_owned()
        } else {
            declared.tag()
        };
        return Ok(FieldValue {
            name: name.to_owned(),
            tag,
            value: None,
        });
    }
    let value = match declared {
        SealType::String => field("str".to_owned(), text(raw)?),
        SealType::Integer => field("int".to_owned(), integer(raw)?),
        SealType::Decimal(scale) => field(declared.tag(), decimal(raw, scale)?),
        SealType::Float(scale) => field(declared.tag(), float(raw, scale)?),
        SealType::Boolean => field("bool".to_owned(), boolean(raw)?),
        SealType::DateTime => field("dt".to_owned(), datetime(raw)?),
        SealType::Date => field("date".to_owned(), date(raw)?),
        SealType::Json => field("json".to_owned(), json(raw)?),
        SealType::Binary => field("bin".to_owned(), binary(raw)?),
        SealType::Auto | SealType::Plaintext => {
            let (tag, value) = by_type(raw)?;
            field(tag.to_owned(), value)
        }
    };
    Ok(value)
}

fn by_type(raw: &Raw) -> Result<(&'static str, String), CanonicalError> {
    Ok(match raw {
        Raw::Time(at) => ("dt", clock::iso(*at)),
        Raw::Str(_) | Raw::Bytes(_) => ("str", text(raw)?),
        Raw::Int(value) => ("int", value.to_string()),
        Raw::Bool(value) => ("bool", if *value { "1" } else { "0" }.to_owned()),
        Raw::Float(_) => return Err(CanonicalError::FloatRequiresDeclaration),
        Raw::Json(value) => ("json", encode(value)?),
        Raw::Null => return Err(CanonicalError::UnsupportedType("null".to_owned())),
    })
}

fn text(raw: &Raw) -> Result<String, CanonicalError> {
    match raw {
        Raw::Str(value) => Ok(value.clone()),
        Raw::Bytes(bytes) => String::from_utf8(bytes.clone()).map_err(|_| CanonicalError::InvalidUtf8),
        other => Err(CanonicalError::UnsupportedType(kind(other).to_owned())),
    }
}

fn kind(raw: &Raw) -> &'static str {
    match raw {
        Raw::Null => "null",
        Raw::Str(_) | Raw::Bytes(_) => "string",
        Raw::Int(_) => "int",
        Raw::Float(_) => "float",
        Raw::Bool(_) => "bool",
        Raw::Time(_) => "datetime",
        Raw::Json(_) => "array",
    }
}

fn integer(raw: &Raw) -> Result<String, CanonicalError> {
    let value = match raw {
        Raw::Int(value) => return Ok(value.to_string()),
        Raw::Str(value) => value.as_str(),
        _ => return Err(CanonicalError::NotInteger),
    };
    let (negative, digits) = match value.as_bytes().first() {
        Some(b'+') => (false, &value[1..]),
        Some(b'-') => (true, &value[1..]),
        _ => (false, value),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CanonicalError::NotInteger);
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok("0".to_owned());
    }
    Ok(format!("{}{digits}", if negative { "-" } else { "" }))
}

/// Splits `[+-]?\d+(\.\d+)?`.
fn decimal_parts(text: &str) -> Option<(bool, &str, &str)> {
    let (negative, rest) = match text.as_bytes().first() {
        Some(b'+') => (false, &text[1..]),
        Some(b'-') => (true, &text[1..]),
        _ => (false, text),
    };
    let (integer, fraction) = match rest.split_once('.') {
        Some((integer, fraction)) => {
            if fraction.is_empty() {
                return None;
            }
            (integer, fraction)
        }
        None => (rest, ""),
    };
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if integer.is_empty() || !digits(integer) || !digits(fraction) {
        return None;
    }
    Some((negative, integer, fraction))
}

fn decimal(raw: &Raw, scale: u8) -> Result<String, CanonicalError> {
    let text = match raw {
        Raw::Int(value) => value.to_string(),
        Raw::Float(value) => plain(*value)?,
        Raw::Str(value) => value.clone(),
        _ => return Err(CanonicalError::NotRepresentable),
    };
    let (negative, integer, fraction) = decimal_parts(&text).ok_or(CanonicalError::NotRepresentable)?;
    let scale = usize::from(scale);
    let mut fraction = fraction.to_owned();
    if fraction.len() > scale {
        if !fraction[scale..].trim_matches('0').is_empty() {
            return Err(CanonicalError::NotRepresentable);
        }
        fraction.truncate(scale);
    }
    while fraction.len() < scale {
        fraction.push('0');
    }
    Ok(assemble(negative, integer, &fraction, scale))
}

fn is_float_text(value: &str) -> bool {
    let rest = value.strip_prefix(['+', '-']).unwrap_or(value);
    let (number, exponent) = match rest.find(['e', 'E']) {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    if let Some(exponent) = exponent {
        let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    match number.split_once('.') {
        Some((integer, fraction)) => {
            let all = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
            all(integer) && all(fraction) && !(integer.is_empty() && fraction.is_empty())
        }
        None => !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

fn float(raw: &Raw, scale: u8) -> Result<String, CanonicalError> {
    let text = match raw {
        Raw::Int(value) => value.to_string(),
        Raw::Float(value) => plain(*value)?,
        Raw::Str(value) if is_float_text(value) => {
            if value.contains(['e', 'E']) {
                plain(value.parse::<f64>().map_err(|_| CanonicalError::NotRepresentable)?)?
            } else {
                value.clone()
            }
        }
        _ => return Err(CanonicalError::NotRepresentable),
    };
    let (negative, rest) = match text.as_bytes().first() {
        Some(b'+') => (false, &text[1..]),
        Some(b'-') => (true, &text[1..]),
        _ => (false, text.as_str()),
    };
    let (integer, fraction) = rest.split_once('.').unwrap_or((rest, ""));
    let integer = if integer.is_empty() { "0" } else { integer };
    Ok(round_half_even(negative, integer, fraction, usize::from(scale)))
}

fn round_half_even(negative: bool, integer: &str, fraction: &str, scale: usize) -> String {
    if fraction.len() <= scale {
        let mut padded = fraction.to_owned();
        while padded.len() < scale {
            padded.push('0');
        }
        return assemble(negative, integer, &padded, scale);
    }
    let kept = &fraction[..scale];
    let first = fraction.as_bytes()[scale] - b'0';
    let tail = fraction[scale + 1..].trim_matches('0');
    let mut digits = format!("{integer}{kept}");
    let last = digits.as_bytes().last().map_or(0, |byte| byte - b'0');
    let up = first > 5 || (first == 5 && (!tail.is_empty() || last % 2 == 1));
    if up {
        digits = increment(&digits);
    }
    let integer_length = digits.len() - scale;
    assemble(negative, &digits[..integer_length], &digits[integer_length..], scale)
}

fn increment(digits: &str) -> String {
    let mut bytes = digits.as_bytes().to_vec();
    let mut index = bytes.len();
    while index > 0 {
        index -= 1;
        if bytes[index] == b'9' {
            bytes[index] = b'0';
        } else {
            bytes[index] += 1;
            return String::from_utf8(bytes).unwrap_or_default();
        }
    }
    format!("1{}", String::from_utf8(bytes).unwrap_or_default())
}

fn assemble(negative: bool, integer: &str, fraction: &str, scale: usize) -> String {
    let integer = integer.trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer };
    let body = if scale == 0 {
        integer.to_owned()
    } else {
        format!("{integer}.{fraction}")
    };
    let zero = format!("{integer}{fraction}").trim_matches('0').is_empty();
    if negative && !zero { format!("-{body}") } else { body }
}

fn boolean(raw: &Raw) -> Result<String, CanonicalError> {
    match raw {
        Raw::Bool(value) => Ok(if *value { "1" } else { "0" }.to_owned()),
        Raw::Int(value @ (0 | 1)) => Ok(value.to_string()),
        Raw::Str(value) => match value.to_lowercase().as_str() {
            "1" | "t" | "true" => Ok("1".to_owned()),
            "0" => Ok("0".to_owned()),
            _ => Err(CanonicalError::NotBoolean),
        },
        _ => Err(CanonicalError::NotBoolean),
    }
}

struct Moment<'a> {
    year: &'a str,
    month: &'a str,
    day: &'a str,
    hour: &'a str,
    minute: &'a str,
    second: &'a str,
    fraction: &'a str,
    offset: &'a str,
}

fn fixed_digits(text: &str, at: usize, count: usize) -> Option<&str> {
    let part = text.get(at..at + count)?;
    part.bytes().all(|byte| byte.is_ascii_digit()).then_some(part)
}

/// `^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}(?::?\d{2}(?::?\d{2})?)?)?$`
fn parse_datetime(value: &str) -> Option<Moment<'_>> {
    let bytes = value.as_bytes();
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b' ' | b'T')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let mut moment = Moment {
        year: fixed_digits(value, 0, 4)?,
        month: fixed_digits(value, 5, 2)?,
        day: fixed_digits(value, 8, 2)?,
        hour: fixed_digits(value, 11, 2)?,
        minute: fixed_digits(value, 14, 2)?,
        second: fixed_digits(value, 17, 2)?,
        fraction: "",
        offset: "",
    };
    let mut rest = &value[19..];
    if let Some(after) = rest.strip_prefix('.') {
        let length = after.bytes().take_while(u8::is_ascii_digit).count();
        if length == 0 || length > 6 {
            return None;
        }
        moment.fraction = &after[..length];
        rest = &after[length..];
    }
    if !rest.is_empty() && !valid_offset(rest) {
        return None;
    }
    moment.offset = rest;
    Some(moment)
}

fn valid_offset(offset: &str) -> bool {
    if offset == "Z" {
        return true;
    }
    let Some(rest) = offset.strip_prefix(['+', '-']) else {
        return false;
    };
    let mut parts = Vec::new();
    let mut remaining = rest;
    for index in 0..3 {
        if remaining.is_empty() {
            break;
        }
        if index > 0 {
            remaining = remaining.strip_prefix(':').unwrap_or(remaining);
        }
        let Some(part) = remaining.get(..2) else {
            return false;
        };
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        parts.push(part);
        remaining = &remaining[2..];
    }
    !parts.is_empty() && remaining.is_empty()
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn valid_date(year: &str, month: &str, day: &str) -> bool {
    let (Ok(year), Ok(month), Ok(day)) = (year.parse::<i32>(), month.parse::<u32>(), day.parse::<u32>()) else {
        return false;
    };
    year >= 1 && (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

fn datetime(raw: &Raw) -> Result<String, CanonicalError> {
    let value = match raw {
        Raw::Time(at) => return Ok(clock::iso(*at)),
        Raw::Str(value) => value.as_str(),
        _ => return Err(CanonicalError::InvalidDatetime),
    };
    let moment = parse_datetime(value).ok_or(CanonicalError::InvalidDatetime)?;
    let number = |part: &str| part.parse::<u32>().unwrap_or(99);
    if !valid_date(moment.year, moment.month, moment.day)
        || number(moment.hour) > 23
        || number(moment.minute) > 59
        || number(moment.second) > 59
    {
        return Err(CanonicalError::InvalidDatetime);
    }
    let fraction = format!("{:0<6}", moment.fraction);
    let local = format!(
        "{}-{}-{}T{}:{}:{}.{fraction}",
        moment.year, moment.month, moment.day, moment.hour, moment.minute, moment.second
    );
    match moment.offset {
        "" => Ok(local),
        "Z" => Ok(format!("{local}Z")),
        offset => {
            let digits: String = offset[1..].chars().filter(char::is_ascii_digit).collect();
            let part = |at: usize| {
                digits
                    .get(at..at + 2)
                    .and_then(|part| part.parse::<i64>().ok())
                    .unwrap_or(0)
            };
            let seconds = part(0) * 3600 + part(2) * 60 + part(4);
            let at: Timestamp = format!("{local}Z")
                .parse()
                .map_err(|_| CanonicalError::InvalidDatetime)?;
            let shift = if offset.starts_with('+') { -seconds } else { seconds };
            let shifted = at
                .checked_add(laravel::time::SignedDuration::from_secs(shift))
                .map_err(|_| CanonicalError::InvalidDatetime)?;
            Ok(clock::iso(shifted))
        }
    }
}

fn date(raw: &Raw) -> Result<String, CanonicalError> {
    let value = match raw {
        Raw::Time(at) => return Ok(at.strftime("%Y-%m-%d").to_string()),
        Raw::Str(value) => value.as_str(),
        _ => return Err(CanonicalError::InvalidDate),
    };
    if let Some(date) = plain_date(value) {
        return Ok(date);
    }
    if parse_datetime(value).is_some() {
        return datetime(raw).map_err(|_| CanonicalError::InvalidDate);
    }
    Err(CanonicalError::InvalidDate)
}

/// `^(\d{4})-(\d{2})-(\d{2})(?:[ T]00:00:00(?:\.0{1,6})?)?$` on a real calendar date.
fn plain_date(value: &str) -> Option<String> {
    let year = fixed_digits(value, 0, 4)?;
    let month = fixed_digits(value, 5, 2)?;
    let day = fixed_digits(value, 8, 2)?;
    let bytes = value.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let rest = &value[10..];
    if !rest.is_empty() {
        let time = rest.strip_prefix([' ', 'T'])?;
        let zeros = time.strip_prefix("00:00:00")?;
        if !zeros.is_empty() {
            let fraction = zeros.strip_prefix('.')?;
            if fraction.is_empty() || fraction.len() > 6 || !fraction.bytes().all(|byte| byte == b'0') {
                return None;
            }
        }
    }
    valid_date(year, month, day).then(|| format!("{year}-{month}-{day}"))
}

fn json(raw: &Raw) -> Result<String, CanonicalError> {
    match raw {
        Raw::Str(value) => canonicalize(value),
        Raw::Json(value) => encode(value),
        Raw::Int(value) => encode(&Jv::Int(*value)),
        Raw::Float(value) => encode(&Jv::Float(*value)),
        Raw::Bool(value) => encode(&Jv::Bool(*value)),
        Raw::Bytes(bytes) => canonicalize(std::str::from_utf8(bytes).map_err(|_| CanonicalError::InvalidUtf8)?),
        Raw::Time(at) => encode(&Jv::Str(clock::iso(*at))),
        Raw::Null => Ok("null".to_owned()),
    }
}

fn binary(raw: &Raw) -> Result<String, CanonicalError> {
    match raw {
        Raw::Str(value) => Ok(base64url::encode(value.as_bytes())),
        Raw::Bytes(bytes) => Ok(base64url::encode(bytes)),
        other => Err(CanonicalError::UnsupportedType(kind(other).to_owned())),
    }
}

/// A seal document (`sentinel.seal/1`) and its attributes-only twin (`sentinel.seal-attributes/1`).
#[derive(Debug, Clone, PartialEq)]
pub struct SealMessage {
    /// The deployment context (`SENTINEL_CONTEXT`).
    pub context: String,
    /// The sealable's morph type.
    pub kind: String,
    /// Its table.
    pub table: String,
    /// Its key, as text.
    pub id: String,
    /// The seal's scope value.
    pub scope: String,
    /// The seal name.
    pub seal: String,
    /// The seal version.
    pub version: u64,
    /// The previous seal's digest.
    pub previous: Option<String>,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// When it was sealed.
    pub at: Timestamp,
    /// The normalised fields.
    pub fields: Vec<FieldValue>,
}

impl SealMessage {
    /// `sentinel.seal/1`.
    pub const VERSION: &'static str = "sentinel.seal/1";
    /// `sentinel.seal-attributes/1`.
    pub const ATTRIBUTES_VERSION: &'static str = "sentinel.seal-attributes/1";

    /// The bytes the seal MAC covers.
    ///
    /// # Errors
    ///
    /// Never for a well-formed message (strings are UTF-8); kept fallible like the encoder.
    pub fn bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        self.encode(Self::VERSION, FieldValue::tuple)
    }

    /// The bytes the attributes MAC covers: computed fields keep only their name.
    ///
    /// # Errors
    ///
    /// As [`Self::bytes`].
    pub fn attribute_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        self.encode(Self::ATTRIBUTES_VERSION, |field| {
            if field.name.starts_with("c:") {
                Jv::List(vec![Jv::str(&field.name)])
            } else {
                field.tuple()
            }
        })
    }

    /// Whether any field is computed.
    pub fn has_computed(&self) -> bool {
        self.fields.iter().any(|field| field.name.starts_with("c:"))
    }

    fn encode(&self, version: &str, tuple: impl Fn(&FieldValue) -> Jv) -> Result<Vec<u8>, CanonicalError> {
        let mut fields: Vec<&FieldValue> = self.fields.iter().collect();
        fields.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        encode(&Jv::Object(vec![
            ("alg".to_owned(), Jv::str(self.algorithm.as_str())),
            ("at".to_owned(), Jv::Str(clock::iso(self.at))),
            ("ctx".to_owned(), Jv::str(&self.context)),
            ("f".to_owned(), Jv::List(fields.into_iter().map(tuple).collect())),
            ("id".to_owned(), Jv::str(&self.id)),
            ("kid".to_owned(), Jv::str(&self.key_id)),
            ("prev".to_owned(), Jv::opt(self.previous.clone())),
            ("ring".to_owned(), Jv::str(&self.ring)),
            ("scope".to_owned(), Jv::str(&self.scope)),
            ("seal".to_owned(), Jv::str(&self.seal)),
            ("table".to_owned(), Jv::str(&self.table)),
            ("type".to_owned(), Jv::str(&self.kind)),
            ("v".to_owned(), Jv::str(version)),
            ("ver".to_owned(), Jv::Str(self.version.to_string())),
        ]))
        .map(String::into_bytes)
    }
}

/// A ledger entry document (`sentinel.ledger/1`).
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerMessage {
    /// The deployment context.
    pub context: String,
    /// The sealable's morph type.
    pub kind: String,
    /// Its key, as text.
    pub id: String,
    /// The seal name.
    pub seal: String,
    /// The version the entry records.
    pub version: u64,
    /// What happened.
    pub event: SealEvent,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The seal MAC it records (none for a tombstone).
    pub seal_mac: Option<String>,
    /// The previous seal's digest.
    pub previous: Option<String>,
    /// The changed field names.
    pub changed: Option<Vec<String>>,
    /// The verdict before the write.
    pub previous_status: Option<VerificationStatus>,
    /// `<morph type>:<key>` of the actor.
    pub actor: Option<String>,
    /// The reason given.
    pub reason: Option<String>,
    /// When it happened.
    pub at: Timestamp,
}

impl LedgerMessage {
    /// `sentinel.ledger/1`.
    pub const VERSION: &'static str = "sentinel.ledger/1";

    /// The bytes the entry MAC covers.
    ///
    /// # Errors
    ///
    /// Never for a well-formed message.
    pub fn bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        let changed = self.changed.as_ref().map(|changed| {
            let mut sorted = changed.clone();
            sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            Jv::List(sorted.into_iter().map(Jv::Str).collect())
        });
        encode(&Jv::Object(vec![
            ("actor".to_owned(), Jv::opt(self.actor.clone())),
            ("alg".to_owned(), Jv::str(self.algorithm.as_str())),
            ("at".to_owned(), Jv::Str(clock::iso(self.at))),
            ("changed".to_owned(), changed.unwrap_or(Jv::Null)),
            ("ctx".to_owned(), Jv::str(&self.context)),
            ("event".to_owned(), Jv::str(self.event.as_str())),
            ("id".to_owned(), Jv::str(&self.id)),
            ("kid".to_owned(), Jv::str(&self.key_id)),
            ("mac".to_owned(), Jv::opt(self.seal_mac.clone())),
            ("prev".to_owned(), Jv::opt(self.previous.clone())),
            (
                "previous_status".to_owned(),
                Jv::opt(self.previous_status.map(VerificationStatus::as_str)),
            ),
            ("reason".to_owned(), Jv::opt(self.reason.clone())),
            ("ring".to_owned(), Jv::str(&self.ring)),
            ("seal".to_owned(), Jv::str(&self.seal)),
            ("type".to_owned(), Jv::str(&self.kind)),
            ("v".to_owned(), Jv::str(Self::VERSION)),
            ("ver".to_owned(), Jv::Str(self.version.to_string())),
        ]))
        .map(String::into_bytes)
    }
}

/// A checkpoint document (`sentinel.checkpoint/1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointMessage {
    /// The deployment context.
    pub context: String,
    /// The checkpoint sequence.
    pub sequence: u64,
    /// The first entry id it claims.
    pub first_entry_id: u64,
    /// The last entry id it claims.
    pub last_entry_id: u64,
    /// How many entries.
    pub entries: u64,
    /// The chain root after them.
    pub root: String,
    /// The previous checkpoint's root.
    pub previous: Option<String>,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// When it was made.
    pub at: Timestamp,
}

impl CheckpointMessage {
    /// `sentinel.checkpoint/1`.
    pub const VERSION: &'static str = "sentinel.checkpoint/1";

    /// The bytes the checkpoint MAC covers.
    ///
    /// # Errors
    ///
    /// Never for a well-formed message.
    pub fn bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        encode(&Jv::Object(vec![
            ("alg".to_owned(), Jv::str(self.algorithm.as_str())),
            ("at".to_owned(), Jv::Str(clock::iso(self.at))),
            ("ctx".to_owned(), Jv::str(&self.context)),
            ("first".to_owned(), Jv::Str(self.first_entry_id.to_string())),
            ("kid".to_owned(), Jv::str(&self.key_id)),
            ("last".to_owned(), Jv::Str(self.last_entry_id.to_string())),
            ("n".to_owned(), Jv::Str(self.entries.to_string())),
            ("prev".to_owned(), Jv::opt(self.previous.clone())),
            ("ring".to_owned(), Jv::str(&self.ring)),
            ("root".to_owned(), Jv::str(&self.root)),
            ("seq".to_owned(), Jv::Str(self.sequence.to_string())),
            ("v".to_owned(), Jv::str(Self::VERSION)),
        ]))
        .map(String::into_bytes)
    }
}

/// An anchor document (`sentinel.anchor/1`): the newest checkpoint, published outside the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorMessage {
    /// The connection name.
    pub connection: String,
    /// The checkpoint sequence.
    pub sequence: u64,
    /// Its root.
    pub root: String,
    /// When it was made.
    pub at: Timestamp,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The checkpoint MAC.
    pub mac: String,
}

impl AnchorMessage {
    /// `sentinel.anchor/1`.
    pub const VERSION: &'static str = "sentinel.anchor/1";

    /// The anchor's JSON text.
    ///
    /// # Errors
    ///
    /// Never for a well-formed message.
    pub fn bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        encode(&Jv::Object(vec![
            ("alg".to_owned(), Jv::str(self.algorithm.as_str())),
            ("at".to_owned(), Jv::Str(clock::iso(self.at))),
            ("conn".to_owned(), Jv::str(&self.connection)),
            ("kid".to_owned(), Jv::str(&self.key_id)),
            ("mac".to_owned(), Jv::str(&self.mac)),
            ("ring".to_owned(), Jv::str(&self.ring)),
            ("root".to_owned(), Jv::str(&self.root)),
            ("seq".to_owned(), Jv::Str(self.sequence.to_string())),
            ("v".to_owned(), Jv::str(Self::VERSION)),
        ]))
        .map(String::into_bytes)
    }
}

/// Per-field tags (`sentinel.field/1`): the first 16 bytes of an HMAC-SHA256 under the key's
/// field subkey, base64url, sorted by name. Diagnostics only: they say which fields changed.
///
/// # Errors
///
/// A field subkey that can't be derived (never for a valid HMAC root).
pub fn field_tags(
    root: &[u8],
    ring: &str,
    key_id: &str,
    message: &SealMessage,
) -> Result<Vec<(String, String)>, CanonicalError> {
    let field_key = crate::keys::hkdf(HashAlgorithm::Sha256, root, 32, &crate::keys::field_info(ring, key_id))
        .map_err(|_| CanonicalError::NotRepresentable)?;
    let hmac = Hmac::new(HashAlgorithm::Sha256);
    let mut tags = Vec::with_capacity(message.fields.len());
    for field in &message.fields {
        let document = encode(&Jv::List(vec![
            Jv::str("sentinel.field/1"),
            Jv::str(&message.context),
            Jv::str(&message.kind),
            Jv::str(&message.table),
            Jv::str(&message.id),
            Jv::str(&message.scope),
            Jv::str(&message.seal),
            Jv::Str(message.version.to_string()),
            Jv::str(&field.name),
            Jv::str(&field.tag),
            Jv::opt(field.value.clone()),
        ]))?;
        let mac = hmac
            .sign(document.as_bytes(), &field_key)
            .map_err(|_| CanonicalError::NotRepresentable)?;
        tags.retain(|(name, _): &(String, String)| name != &field.name);
        tags.push((field.name.clone(), base64url::encode(&mac[..16.min(mac.len())])));
    }
    tags.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(tags)
}

/// The field names whose tags differ (constant-time compare), sorted.
pub fn changed_fields(stored: &[(String, String)], current: &[(String, String)]) -> Vec<String> {
    let mut changed: Vec<String> = Vec::new();
    for (name, tag) in current {
        let theirs = stored.iter().find(|(stored, _)| stored == name).map(|(_, tag)| tag);
        if !theirs.is_some_and(|theirs| constant_time_equals(tag.as_bytes(), theirs.as_bytes())) {
            changed.push(name.clone());
        }
    }
    for (name, _) in stored {
        if !current.iter().any(|(current, _)| current == name) && !changed.contains(name) {
            changed.push(name.clone());
        }
    }
    changed.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    changed.dedup();
    changed
}

/// A raw column value that may not be UTF-8: `["b", base64url]` then, as PHP's `BinarySafe`.
pub fn binary_safe(bytes: Option<&[u8]>) -> Jv {
    match bytes {
        None => Jv::Null,
        Some(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => Jv::str(text),
            Err(_) => Jv::List(vec![Jv::str("b"), Jv::Str(base64url::encode(bytes))]),
        },
    }
}

/// The checkpoint chain (`sentinel.chain/1`).
pub mod chain {
    use super::{Digest, HashAlgorithm, base64url};

    /// The chain's domain separator.
    pub const DOMAIN: &str = "sentinel.chain/1";

    /// The chain state a checkpoint starts from: 32 zero bytes, the previous root's bytes, or —
    /// for a damaged root — its SHA-256.
    pub fn start(previous_root: Option<&str>) -> Vec<u8> {
        let Some(previous) = previous_root else {
            return vec![0; 32];
        };
        let bytes = base64url::decode(previous).unwrap_or_default();
        if bytes.len() == 32 {
            bytes
        } else {
            Digest::new(HashAlgorithm::Sha256).raw(previous.as_bytes())
        }
    }

    /// The next state: `SHA-256(DOMAIN ‖ 0x00 ‖ state ‖ leaf)`.
    pub fn next(state: &[u8], leaf: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(DOMAIN.len() + 1 + state.len() + leaf.len());
        input.extend_from_slice(DOMAIN.as_bytes());
        input.push(0);
        input.extend_from_slice(state);
        input.extend_from_slice(leaf);
        Digest::new(HashAlgorithm::Sha256).raw(input)
    }

    /// An entry's leaf: `SHA-256(document ‖ 0x00 ‖ entry MAC bytes)`.
    pub fn leaf(document: &[u8], entry_mac: &str) -> Vec<u8> {
        let mac = base64url::decode(entry_mac).unwrap_or_else(|_| entry_mac.as_bytes().to_vec());
        let mut input = Vec::with_capacity(document.len() + 1 + mac.len());
        input.extend_from_slice(document);
        input.push(0);
        input.extend_from_slice(&mac);
        Digest::new(HashAlgorithm::Sha256).raw(input)
    }

    /// The root as stored: base64url of the state.
    pub fn root(state: &[u8]) -> String {
        base64url::encode(state)
    }
}
