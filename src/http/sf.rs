//! RFC 9651 structured fields: a strict parser and serializer (PHP's `Http\StructuredFields`).

use std::collections::HashMap;
use std::fmt::Write as _;

use crypto_for_rust_laravel::codec::base64;

use crate::canonical;
use crate::error::SentinelError;

/// A bare item.
#[derive(Debug, Clone, PartialEq)]
pub enum Bare {
    /// An integer (±999,999,999,999,999).
    Integer(i64),
    /// A decimal (12 integer digits, 3 fraction digits).
    Decimal(f64),
    /// A printable-ASCII string.
    String(String),
    /// A token.
    Token(String),
    /// A byte sequence.
    Bytes(Vec<u8>),
    /// A boolean.
    Boolean(bool),
    /// A date (seconds since the epoch).
    Date(i64),
    /// A display string (UTF-8).
    Display(String),
}

/// Parameters, in order; a repeated key keeps its first position and its last value.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parameters(pub Vec<(String, Bare)>);

impl Parameters {
    /// The value of `key`.
    pub fn get(&self, key: &str) -> Option<&Bare> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    /// Sets `key` (in place when present).
    pub fn set(&mut self, key: &str, value: Bare) {
        if let Some(entry) = self.0.iter_mut().find(|(name, _)| name == key) {
            entry.1 = value;
        } else {
            self.0.push((key.to_owned(), value));
        }
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// An item: a bare item with parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The value.
    pub value: Bare,
    /// Its parameters.
    pub parameters: Parameters,
}

/// A list or dictionary member.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    /// An item.
    Item(Item),
    /// An inner list of items, with parameters.
    InnerList(Vec<Item>, Parameters),
}

/// A dictionary, in order; a repeated key keeps its first position and its last value.
pub type Dictionary = Vec<(String, Member)>;

/// Inserts into an ordered `Vec` of pairs through a key index, so a repeated key keeps its first
/// position and its last value in linear time: parsing an attacker's header of many distinct keys
/// must not be quadratic.
fn insert_indexed<V>(entries: &mut Vec<(String, V)>, index: &mut HashMap<String, usize>, key: String, value: V) {
    if let Some(entry) = index.get(&key).and_then(|position| entries.get_mut(*position)) {
        entry.1 = value;
    } else {
        index.insert(key.clone(), entries.len());
        entries.push((key, value));
    }
}

/// Looks a dictionary member up.
pub fn lookup<'a>(dictionary: &'a Dictionary, key: &str) -> Option<&'a Member> {
    dictionary
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, member)| member)
}

struct Parser<'a> {
    input: &'a [u8],
    position: usize,
}

type Parsed<T> = Result<T, SentinelError>;

/// Parses a list.
///
/// # Errors
///
/// Anything RFC 9651 refuses.
pub fn parse_list(field: &str) -> Parsed<Vec<Member>> {
    let mut parser = Parser::new(field)?;
    let mut members = Vec::new();
    while !parser.done() {
        members.push(parser.item_or_inner_list()?);
        parser.separator()?;
    }
    Ok(members)
}

/// Parses a dictionary.
///
/// # Errors
///
/// Anything RFC 9651 refuses.
pub fn parse_dictionary(field: &str) -> Parsed<Dictionary> {
    let mut parser = Parser::new(field)?;
    let mut members = Vec::new();
    let mut index = HashMap::new();
    while !parser.done() {
        let key = parser.key()?;
        let member = if parser.peek() == Some(b'=') {
            parser.position += 1;
            parser.item_or_inner_list()?
        } else {
            Member::Item(Item {
                value: Bare::Boolean(true),
                parameters: parser.parameters()?,
            })
        };
        insert_indexed(&mut members, &mut index, key, member);
        parser.separator()?;
    }
    Ok(members)
}

/// Parses an item.
///
/// # Errors
///
/// Anything RFC 9651 refuses.
pub fn parse_item(field: &str) -> Parsed<Item> {
    let mut parser = Parser::new(field)?;
    let item = parser.item()?;
    if !parser.done() {
        return Err(parser.fail("trailing characters"));
    }
    Ok(item)
}

const KEY_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-.*";
const TOKEN_CHARS: &[u8] = b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz:/";

impl<'a> Parser<'a> {
    fn new(field: &'a str) -> Parsed<Self> {
        if let Some(offset) = field.bytes().position(|byte| byte > 0x7F) {
            return Err(SentinelError::StructuredField(format!(
                "Invalid structured field: a non-ASCII character at offset {offset}."
            )));
        }
        let mut parser = Self {
            input: field.as_bytes(),
            position: 0,
        };
        parser.skip(b" ");
        Ok(parser)
    }

    fn fail(&self, what: &str) -> SentinelError {
        SentinelError::StructuredField(format!("Invalid structured field: {what} at offset {}.", self.position))
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn span(&self, set: &[u8]) -> usize {
        self.input[self.position.min(self.input.len())..]
            .iter()
            .take_while(|byte| set.contains(byte))
            .count()
    }

    fn skip(&mut self, set: &[u8]) {
        self.position += self.span(set);
    }

    fn done(&mut self) -> bool {
        self.skip(b" ");
        self.position >= self.input.len()
    }

    fn separator(&mut self) -> Parsed<()> {
        self.skip(b" \t");
        if self.position >= self.input.len() {
            return Ok(());
        }
        if self.peek() != Some(b',') {
            return Err(self.fail("a missing comma"));
        }
        self.position += 1;
        self.skip(b" \t");
        if self.position >= self.input.len() {
            return Err(self.fail("a trailing comma"));
        }
        Ok(())
    }

    fn item_or_inner_list(&mut self) -> Parsed<Member> {
        if self.peek() == Some(b'(') {
            self.inner_list()
        } else {
            self.item().map(Member::Item)
        }
    }

    fn inner_list(&mut self) -> Parsed<Member> {
        self.position += 1;
        let mut items = Vec::new();
        while self.position < self.input.len() {
            self.skip(b" ");
            if self.peek() == Some(b')') {
                self.position += 1;
                return Ok(Member::InnerList(items, self.parameters()?));
            }
            items.push(self.item()?);
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return Err(self.fail("an inner list member without a separator"));
            }
        }
        Err(self.fail("an unterminated inner list"))
    }

    fn item(&mut self) -> Parsed<Item> {
        let value = self.bare()?;
        Ok(Item {
            value,
            parameters: self.parameters()?,
        })
    }

    fn bare(&mut self) -> Parsed<Bare> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'"') => self.string(),
            Some(b'*' | b'a'..=b'z' | b'A'..=b'Z') => Ok(self.token()),
            Some(b':') => self.bytes(),
            Some(b'?') => self.boolean(),
            Some(b'@') => self.date(),
            Some(b'%') => self.display(),
            _ => Err(self.fail("an unknown item type")),
        }
    }

    fn parameters(&mut self) -> Parsed<Parameters> {
        let mut parameters = Parameters::default();
        let mut index = HashMap::new();
        while self.peek() == Some(b';') {
            self.position += 1;
            self.skip(b" ");
            let key = self.key()?;
            let value = if self.peek() == Some(b'=') {
                self.position += 1;
                self.bare()?
            } else {
                Bare::Boolean(true)
            };
            insert_indexed(&mut parameters.0, &mut index, key, value);
        }
        Ok(parameters)
    }

    fn key(&mut self) -> Parsed<String> {
        if !matches!(self.peek(), Some(b'*' | b'a'..=b'z')) {
            return Err(self.fail("a key that does not start with a lowercase letter or *"));
        }
        let length = self.span(KEY_CHARS);
        let key = String::from_utf8_lossy(&self.input[self.position..self.position + length]).into_owned();
        self.position += length;
        Ok(key)
    }

    fn number(&mut self) -> Parsed<Bare> {
        let start = self.position;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.position += 1;
        }
        if !self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            return Err(self.fail("a number without digits"));
        }
        let integer = self.span(b"0123456789");
        self.position += integer;
        if self.peek() != Some(b'.') {
            if integer > 15 {
                return Err(self.fail("an integer of more than 15 digits"));
            }
            let digits = &self.input[start + usize::from(negative)..self.position];
            let value: i64 = std::str::from_utf8(digits)
                .ok()
                .and_then(|digits| digits.parse().ok())
                .ok_or_else(|| self.fail("a number without digits"))?;
            return Ok(Bare::Integer(if negative { -value } else { value }));
        }
        if integer > 12 {
            return Err(self.fail("a decimal of more than 12 integer digits"));
        }
        self.position += 1;
        let fraction = self.span(b"0123456789");
        if fraction == 0 || fraction > 3 {
            return Err(self.fail("a decimal without 1 to 3 fractional digits"));
        }
        self.position += fraction;
        let text = std::str::from_utf8(&self.input[start..self.position]).unwrap_or("0");
        Ok(Bare::Decimal(text.parse().unwrap_or(0.0)))
    }

    fn string(&mut self) -> Parsed<Bare> {
        self.position += 1;
        let mut value = String::new();
        while let Some(byte) = self.peek() {
            self.position += 1;
            match byte {
                b'\\' => {
                    let next = self.peek();
                    if !matches!(next, Some(b'"' | b'\\')) {
                        return Err(self.fail("an invalid string escape"));
                    }
                    value.push(char::from(next.unwrap_or(b'\\')));
                    self.position += 1;
                }
                b'"' => return Ok(Bare::String(value)),
                0x20..=0x7E => value.push(char::from(byte)),
                _ => return Err(self.fail("a control character in a string")),
            }
        }
        Err(self.fail("an unterminated string"))
    }

    fn token(&mut self) -> Bare {
        let length = self.span(TOKEN_CHARS);
        let token = String::from_utf8_lossy(&self.input[self.position..self.position + length]).into_owned();
        self.position += length;
        Bare::Token(token)
    }

    fn bytes(&mut self) -> Parsed<Bare> {
        self.position += 1;
        let Some(end) = self.input[self.position..].iter().position(|byte| *byte == b':') else {
            return Err(self.fail("an unterminated byte sequence"));
        };
        let content = &self.input[self.position..self.position + end];
        self.position += end + 1;
        let body_length = content.iter().take_while(|byte| **byte != b'=').count();
        let valid = content[..body_length]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/')
            && content[body_length..].iter().all(|byte| *byte == b'=')
            && content.len() - body_length <= 2;
        if !valid {
            return Err(self.fail("a byte sequence that is not base64"));
        }
        if content.is_empty() {
            return Ok(Bare::Bytes(Vec::new()));
        }
        // Padding is synthesized when missing (RFC 9651 §4.2.7 recipient behavior).
        let mut padded = String::from_utf8_lossy(&content[..body_length]).into_owned();
        while !padded.len().is_multiple_of(4) {
            padded.push('=');
        }
        base64::decode(&padded)
            .map(Bare::Bytes)
            .map_err(|_| self.fail("a byte sequence that is not base64"))
    }

    fn boolean(&mut self) -> Parsed<Bare> {
        self.position += 1;
        let value = self.peek();
        self.position += 1;
        match value {
            Some(b'1') => Ok(Bare::Boolean(true)),
            Some(b'0') => Ok(Bare::Boolean(false)),
            _ => Err(self.fail("an invalid boolean")),
        }
    }

    fn date(&mut self) -> Parsed<Bare> {
        self.position += 1;
        match self.number()? {
            Bare::Integer(value) => Ok(Bare::Date(value)),
            _ => Err(self.fail("a date that is not an integer")),
        }
    }

    fn display(&mut self) -> Parsed<Bare> {
        self.position += 1;
        if self.peek() != Some(b'"') {
            return Err(self.fail("a display string without its opening quote"));
        }
        self.position += 1;
        let mut bytes = Vec::new();
        while let Some(byte) = self.peek() {
            self.position += 1;
            match byte {
                b'%' => {
                    let hex = self.input.get(self.position..self.position + 2).unwrap_or_default();
                    let digit = |byte: u8| match byte {
                        b'0'..=b'9' => Some(byte - b'0'),
                        b'a'..=b'f' => Some(byte - b'a' + 10),
                        _ => None,
                    };
                    let (Some(high), Some(low)) = (
                        hex.first().copied().and_then(digit),
                        hex.get(1).copied().and_then(digit),
                    ) else {
                        return Err(self.fail("an invalid percent-encoding in a display string"));
                    };
                    bytes.push(high << 4 | low);
                    self.position += 2;
                }
                b'"' => {
                    return String::from_utf8(bytes)
                        .map(Bare::Display)
                        .map_err(|_| self.fail("a display string that is not UTF-8"));
                }
                0x20..=0x7E => bytes.push(byte),
                _ => return Err(self.fail("a control character in a display string")),
            }
        }
        Err(self.fail("an unterminated display string"))
    }
}

const MAX_INTEGER: i64 = 999_999_999_999_999;

fn refused(what: &str) -> SentinelError {
    SentinelError::StructuredField(format!("Cannot serialize a structured field: {what}."))
}

/// Serializes a list.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_list(members: &[Member]) -> Parsed<String> {
    Ok(members
        .iter()
        .map(serialize_member)
        .collect::<Parsed<Vec<_>>>()?
        .join(", "))
}

/// Serializes a dictionary.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_dictionary(members: &Dictionary) -> Parsed<String> {
    let mut parts = Vec::with_capacity(members.len());
    for (key, member) in members {
        let key = serialize_key(key)?;
        parts.push(match member {
            Member::Item(Item {
                value: Bare::Boolean(true),
                parameters,
            }) => format!("{key}{}", serialize_parameters(parameters)?),
            other => format!("{key}={}", serialize_member(other)?),
        });
    }
    Ok(parts.join(", "))
}

/// Serializes an item.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_item(item: &Item) -> Parsed<String> {
    Ok(format!(
        "{}{}",
        serialize_bare(&item.value)?,
        serialize_parameters(&item.parameters)?
    ))
}

/// Serializes an inner list.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_inner_list(items: &[Item], parameters: &Parameters) -> Parsed<String> {
    let items = items.iter().map(serialize_item).collect::<Parsed<Vec<_>>>()?;
    Ok(format!("({}){}", items.join(" "), serialize_parameters(parameters)?))
}

fn serialize_member(member: &Member) -> Parsed<String> {
    match member {
        Member::Item(item) => serialize_item(item),
        Member::InnerList(items, parameters) => serialize_inner_list(items, parameters),
    }
}

/// Serializes parameters.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_parameters(parameters: &Parameters) -> Parsed<String> {
    let mut out = String::new();
    for (key, value) in &parameters.0 {
        out.push(';');
        out.push_str(&serialize_key(key)?);
        if *value != Bare::Boolean(true) {
            out.push('=');
            out.push_str(&serialize_bare(value)?);
        }
    }
    Ok(out)
}

fn serialize_key(key: &str) -> Parsed<String> {
    let bytes = key.as_bytes();
    let valid = matches!(bytes.first(), Some(b'a'..=b'z' | b'*'))
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*'));
    if valid {
        Ok(key.to_owned())
    } else {
        Err(refused(&format!("the key [{key}]")))
    }
}

/// Serializes a bare item.
///
/// # Errors
///
/// A value RFC 9651 can't carry.
pub fn serialize_bare(value: &Bare) -> Parsed<String> {
    match value {
        Bare::Integer(value) => integer(*value),
        Bare::Decimal(value) => decimal(*value),
        Bare::String(value) => {
            if value.bytes().any(|byte| !(0x20..=0x7E).contains(&byte)) {
                return Err(refused("a string with a character outside printable ASCII"));
            }
            Ok(format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")))
        }
        Bare::Boolean(value) => Ok(if *value { "?1" } else { "?0" }.to_owned()),
        Bare::Token(value) => {
            let bytes = value.as_bytes();
            let valid = matches!(bytes.first(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'*'))
                && bytes.iter().all(|byte| TOKEN_CHARS.contains(byte));
            if valid {
                Ok(value.clone())
            } else {
                Err(refused("an invalid token"))
            }
        }
        Bare::Bytes(bytes) => Ok(format!(":{}:", base64::encode(bytes))),
        Bare::Date(value) => Ok(format!("@{}", integer(*value)?)),
        Bare::Display(value) => {
            let mut out = String::from("%\"");
            for byte in value.bytes() {
                if byte == b'%' || byte == b'"' || !(0x20..=0x7E).contains(&byte) {
                    let _ = write!(out, "%{byte:02x}");
                } else {
                    out.push(char::from(byte));
                }
            }
            out.push('"');
            Ok(out)
        }
    }
}

fn integer(value: i64) -> Parsed<String> {
    if !(-MAX_INTEGER..=MAX_INTEGER).contains(&value) {
        return Err(refused("an integer outside ±999,999,999,999,999"));
    }
    Ok(value.to_string())
}

fn decimal(value: f64) -> Parsed<String> {
    if !value.is_finite() {
        return Err(refused("a non-finite decimal"));
    }
    let plain = canonical::plain(value).map_err(|_| refused("a non-finite decimal"))?;
    let negative = plain.starts_with('-');
    let unsigned = plain.trim_start_matches('-');
    let (integer, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let mut kept = format!("{fraction:0<3}");
    kept.truncate(3);
    let rest = fraction.get(3..).unwrap_or("");
    let mut digits = format!("{integer}{kept}");
    let last = digits.bytes().last().map_or(0, |byte| byte - b'0');
    let first = rest.bytes().next();
    let round_up = match first {
        Some(byte) if byte > b'5' => true,
        Some(b'5') => !rest[1..].trim_end_matches('0').is_empty() || last % 2 == 1,
        _ => false,
    };
    if round_up {
        digits = increment(&digits);
    }
    let split = digits.len() - 3;
    let integer = digits[..split].trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer };
    if integer.len() > 12 {
        return Err(refused("a decimal of more than 12 integer digits"));
    }
    let fraction = digits[split..].trim_end_matches('0');
    let sign = if negative && !(integer == "0" && fraction.is_empty()) {
        "-"
    } else {
        ""
    };
    Ok(format!(
        "{sign}{integer}.{}",
        if fraction.is_empty() { "0" } else { fraction }
    ))
}

fn increment(digits: &str) -> String {
    let mut bytes = digits.as_bytes().to_vec();
    for index in (0..bytes.len()).rev() {
        if bytes[index] == b'9' {
            bytes[index] = b'0';
        } else {
            bytes[index] += 1;
            return String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    format!("1{}", String::from_utf8_lossy(&bytes))
}
