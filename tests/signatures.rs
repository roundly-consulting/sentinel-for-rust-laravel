//! RFC 9651 / RFC 9421 / RFC 9530 wire parity with the PHP twin: the httpwg structured-field
//! suite as PHP serializes it, PHP-signed outbound requests byte for byte, PHP's inbound verdicts,
//! and the RFC 9421 Appendix B vectors.

mod common;

use bytes::Bytes;
use crypto_for_rust_laravel::codec::base64;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::enums::{Algorithm, DigestAlgorithm, SignatureRejection};
use sentinel_for_rust_laravel::http::components::{self, Message};
use sentinel_for_rust_laravel::http::sf::{self, Member};
use sentinel_for_rust_laravel::http::signatures::{self, SigningOptions};
use sentinel_for_rust_laravel::stores::KeyStores;
use sentinel_for_rust_laravel::{RingConfig, SentinelConfig, SentinelError, SignatureProfile};
use serde_json::Value;

const PARTNER_SECRET: &str = "base64:cGFydG5lci1zaGFyZWQtc2VjcmV0LTMyLWJ5dGVzLWxvbmctZm9yLWhtYWM=";

fn lines(field: &Value) -> String {
    field
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn structured_fields_parse_and_serialize_as_php_does() {
    let cases = common::golden("structured-fields.json");
    let mut checked = 0;
    for case in cases["cases"].as_array().unwrap() {
        let raw = lines(&case["raw"]);
        let ascii = raw.is_ascii();
        let serialized = match case["header_type"].as_str().unwrap() {
            "item" => sf::parse_item(&raw).and_then(|item| sf::serialize_item(&item)),
            "list" => sf::parse_list(&raw).and_then(|list| sf::serialize_list(&list)),
            _ => sf::parse_dictionary(&raw).and_then(|dictionary| sf::serialize_dictionary(&dictionary)),
        }
        .ok();
        let expected = case["serialized"].as_str().map(str::to_owned);
        assert_eq!(
            serialized, expected,
            "{} / {} (ascii {ascii})",
            case["file"], case["name"]
        );
        checked += 1;
    }
    assert_eq!(checked, 1593);
}

/// The http ring as PHP's `partnerRing()` sets it: `partner` verify-only in `http`, signing in
/// `partner`.
fn partner_ring(config: &mut SentinelConfig, key_id: &str, algorithm: Algorithm, material: &str) {
    let http = config.rings.0.get_mut("http").unwrap();
    http.driver = "config".to_owned();
    http.key_id = None;
    http.key = None;
    http.previous = Secret::new(format!("{key_id}|{algorithm}|{material}"));
    let mut partner = RingConfig::new("config");
    partner.key_id = Some(key_id.to_owned());
    partner.algorithm = algorithm;
    partner.key = Some(Secret::new(material));
    config.rings.0.insert("partner".to_owned(), partner);
    config.outbound.ring = "partner".to_owned();
}

fn request(stored: &Value) -> http::Request<Bytes> {
    let mut builder = http::Request::builder()
        .method(stored["method"].as_str().unwrap())
        .uri(stored["url"].as_str().unwrap());
    for header in stored["headers"].as_array().unwrap() {
        builder = builder.header(header[0].as_str().unwrap(), header[1].as_str().unwrap());
    }
    builder
        .body(Bytes::from(stored["body"].as_str().unwrap().to_owned()))
        .unwrap()
}

fn header_pairs(request: &http::Request<Bytes>) -> Vec<(String, String)> {
    request
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
        .collect()
}

fn base_of(message: &Message, signature_input: &str, label: &str) -> String {
    let dictionary = sf::parse_dictionary(signature_input).unwrap();
    let Some(Member::InnerList(items, parameters)) = sf::lookup(&dictionary, label) else {
        panic!("no inner list for {label}");
    };
    components::base(message, items, parameters).unwrap()
}

fn options(stored: &Value) -> SigningOptions {
    let mut options = SigningOptions::new().nonce(false);
    if let Some(components) = stored["components"].as_array() {
        options = options.components(components.iter().map(|component| component.as_str().unwrap()));
    }
    if let Some(label) = stored["label"].as_str() {
        options = options.label(label);
    }
    if let Some(seconds) = stored["expires_in"].as_i64() {
        options = options.expires_in(seconds);
    }
    if let Some(tag) = stored["tag"].as_str() {
        options = options.tag(tag);
    }
    if let Some(include) = stored["include_alg"].as_bool() {
        options = options.include_alg(include);
    }
    if let Some(digest) = stored["digest"].as_str() {
        options = options.digest(DigestAlgorithm::from_value(digest).unwrap());
    }
    options
}

#[tokio::test]
async fn outbound_signatures_match_php_byte_for_byte() {
    let golden = common::golden("signatures-outbound.json");
    for kind in ["hmac", "ed25519"] {
        let key = &golden["keys"][kind];
        let key_id = key["kid"].as_str().unwrap().to_owned();
        let algorithm = Algorithm::from_value(key["algorithm"].as_str().unwrap()).unwrap();
        let material = key["material"].as_str().unwrap().to_owned();
        let app = common::create_with({
            let key_id = key_id.clone();
            move |config| partner_ring(config, &key_id, algorithm, &material)
        });
        app.travel_to(Timestamp::from_second(golden["created"].as_i64().unwrap()).unwrap());
        let golden = golden.clone();
        app.scope(async move || {
            for case in golden["cases"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|case| case["key"] == kind)
            {
                let stores = KeyStores::current();
                let signed = signatures::sign(&stores, request(&case["request"]), &key_id, &options(&case["options"]))
                    .await
                    .unwrap();
                let expected = request(&case["signed"]);
                assert_eq!(
                    header_pairs(&signed),
                    header_pairs(&expected),
                    "{kind} {}",
                    case["name"]
                );
                let label = case["options"]["label"].as_str().unwrap_or("sig1");
                let input = signed.headers()["signature-input"].to_str().unwrap();
                let base = base_of(&Message::outgoing(&signed), input, label);
                assert_eq!(base, case["base"].as_str().unwrap(), "{kind} {} base", case["name"]);
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
    }
}

fn apply(config: &mut SentinelConfig, overrides: &Value) {
    for (key, value) in overrides.as_object().unwrap() {
        let profile = config.profiles.0.get_mut("default").unwrap();
        match key.as_str() {
            "signatures.profiles.default.algorithms" => {
                profile.algorithms = value
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|algorithm| Algorithm::from_value(algorithm.as_str().unwrap()).unwrap())
                    .collect();
            }
            "signatures.profiles.default.tag" => profile.tag = value.as_str().map(str::to_owned),
            "signatures.profiles.default.label" => profile.label = value.as_str().map(str::to_owned),
            "signatures.profiles.default.ring" => value.as_str().unwrap().clone_into(&mut profile.ring),
            "signatures.profiles.default.accept_signing_keys" => profile.accept_signing_keys = value.as_bool().unwrap(),
            "keys.revoked" => value.as_str().unwrap().clone_into(&mut config.revoked),
            other => panic!("unmapped override {other}"),
        }
    }
}

fn incoming(stored: &Value) -> Message {
    let request = request(stored);
    let body = request.body().clone();
    let (parts, body_bytes) = request.into_parts();
    let request = laravel::http::Request::from_http(http::Request::from_parts(parts, body_bytes.into()));
    Message::incoming(&request, body, false)
}

fn verdict(result: Result<impl Sized, SentinelError>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(SentinelError::SignatureRejected { reason, .. }) => reason.as_str().to_owned(),
        Err(error) => panic!("unexpected {error:?}"),
    }
}

#[tokio::test]
async fn inbound_verdicts_match_php() {
    let golden = common::golden("signatures-inbound.json");
    let secret = golden["secret"].as_str().unwrap().to_owned();
    let app = common::create_with(move |config| partner_ring(config, "partner", Algorithm::HmacSha256, &secret));
    app.scope(async move || {
        let base = SentinelConfig::current();
        for case in golden["cases"].as_array().unwrap() {
            let mut config = base.clone();
            apply(&mut config, &case["config"]);
            let stores = KeyStores::new(config.clone());
            let profile = config.profile(None).unwrap().clone();
            let message = incoming(&case["request"]);
            let mut verdicts = Vec::new();
            for _ in case["verdicts"].as_array().unwrap() {
                let now = case["now"].as_i64().unwrap();
                verdicts.push(verdict(signatures::verify(&stores, &message, &profile, now).await));
            }
            let expected: Vec<String> = case["verdicts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|verdict| verdict.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(verdicts, expected, "inbound case [{}]", case["name"]);
        }
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rust_signed_requests_verify_with_their_nonce_once() {
    let app = common::create_with(|config| partner_ring(config, "partner", Algorithm::HmacSha256, PARTNER_SECRET));
    app.scope(async || {
        let stores = KeyStores::current();
        let unsigned = http::Request::post("https://api.example.com/events?b=2&a=1")
            .header("host", "api.example.com")
            .header("content-type", "application/json")
            .body(Bytes::from_static(b"{\"event\":\"paid\"}"))
            .unwrap();
        let signed = signatures::sign(&stores, unsigned, "partner", &SigningOptions::new()).await?;
        let wire = serde_json::json!({
            "method": "POST",
            "url": "https://api.example.com/events?b=2&a=1",
            "headers": header_pairs(&signed).into_iter().map(|(name, value)| vec![name, value]).collect::<Vec<_>>(),
            "body": "{\"event\":\"paid\"}",
        });
        let profile = stores.config().profile(None)?.clone();
        let now = sentinel_for_rust_laravel::support::clock::seconds(sentinel_for_rust_laravel::support::clock::now());
        let message = incoming(&wire);
        let verified = signatures::verify(&stores, &message, &profile, now).await?;
        assert_eq!(verified.key_id, "partner");
        assert_eq!(verified.nonce.as_ref().map(String::len), Some(32));
        assert_eq!(
            verdict(signatures::verify(&stores, &message, &profile, now).await),
            SignatureRejection::Replayed.as_str()
        );
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}

fn rfc(name: &str) -> Value {
    common::golden(&format!("rfc9421-appendix-{name}.json"))
}

fn rfc_request(extra: &[(&str, &str)]) -> http::Request<Bytes> {
    let message = &rfc("b2")["messages"]["request"];
    let start = message["start"].as_str().unwrap();
    let mut parts = start.split(' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap();
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://example.com{target}"));
    for header in message["headers"].as_array().unwrap() {
        builder = builder.header(header[0].as_str().unwrap(), header[1].as_str().unwrap());
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Bytes::from(message["body"].as_str().unwrap().to_owned()))
        .unwrap()
}

fn rfc_response(extra: &[(&str, &str)]) -> Message {
    let vectors = rfc("b2");
    let message = &vectors["messages"]["response"];
    let mut headers = http::HeaderMap::new();
    let mut add = |name: &str, value: &str| {
        headers.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_str(value).unwrap(),
        );
    };
    for (name, value) in extra {
        add(name, value);
    }
    for header in message["headers"].as_array().unwrap() {
        add(header[0].as_str().unwrap(), header[1].as_str().unwrap());
    }
    Message::response(200, &headers, Bytes::from(message["body"].as_str().unwrap().to_owned()))
}

fn pem_bytes(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    base64::decode(&body).unwrap()
}

fn rfc_profile() -> SignatureProfile {
    SignatureProfile {
        ring: "http".to_owned(),
        components: Vec::new(),
        require_query: false,
        require_content_digest: false,
        require_nonce: false,
        max_age: 300,
        clock_skew: 30,
        algorithms: vec![
            Algorithm::HmacSha256,
            Algorithm::Ed25519,
            Algorithm::EcdsaP256Sha256,
            Algorithm::EcdsaP384Sha384,
        ],
        accept_signing_keys: true,
        ..SignatureProfile::default()
    }
}

fn rfc_ring(
    config: &mut SentinelConfig,
    key_id: Option<&str>,
    algorithm: Algorithm,
    material: Option<&str>,
    previous: &str,
) {
    let http = config.rings.0.get_mut("http").unwrap();
    http.driver = "config".to_owned();
    http.key_id = key_id.map(str::to_owned);
    http.algorithm = algorithm;
    http.key = material.map(Secret::new);
    http.previous = Secret::new(previous);
    config.profiles.0.insert("rfc".to_owned(), rfc_profile());
}

#[test]
fn rfc_signature_bases_rebuild_byte_for_byte() {
    let vectors = rfc("b2");
    for (label, response) in [
        ("b21", false),
        ("b23", false),
        ("b24", true),
        ("b25", false),
        ("b26", false),
    ] {
        let vector = &vectors["signatures"][label];
        let message = if response {
            rfc_response(&[])
        } else {
            Message::outgoing(&rfc_request(&[]))
        };
        let base = base_of(
            &message,
            vector["signature_input"].as_str().unwrap(),
            &format!("sig-{label}"),
        );
        assert_eq!(base, vector["base"].as_str().unwrap(), "{label}");
    }
}

async fn rfc_sign_and_verify(label: &str, key_id: &str, algorithm: Algorithm, material: String, covered: &[&str]) {
    let vectors = rfc("b2");
    let vector = vectors["signatures"][label].clone();
    let app = common::create_with({
        let key_id = key_id.to_owned();
        move |config| rfc_ring(config, Some(&key_id), algorithm, Some(&material), "")
    });
    app.travel_to(Timestamp::from_second(1_618_884_473).unwrap());
    let key_id = key_id.to_owned();
    let covered: Vec<String> = covered.iter().map(|component| (*component).to_owned()).collect();
    let label = format!("sig-{label}");
    app.scope(async move || {
        let stores = KeyStores::current();
        let options = SigningOptions::new()
            .components(covered.clone())
            .label(label.clone())
            .nonce(false)
            .ring("http");
        let signed = signatures::sign(&stores, rfc_request(&[]), &key_id, &options).await?;
        assert_eq!(
            signed.headers()["signature-input"],
            vector["signature_input"].as_str().unwrap()
        );
        assert_eq!(signed.headers()["signature"], vector["signature"].as_str().unwrap());
        let received = rfc_request(&[
            ("signature-input", vector["signature_input"].as_str().unwrap()),
            ("signature", vector["signature"].as_str().unwrap()),
        ]);
        let message = Message::outgoing(&received);
        let profile = stores.config().profile(Some("rfc"))?.clone();
        let verified = signatures::verify(&stores, &message, &profile, 1_618_884_473).await?;
        assert_eq!(verified.key_id, key_id);
        assert_eq!(verified.algorithm, algorithm);
        assert_eq!(verified.label, label);
        assert_eq!(verified.components, covered);
        assert_eq!(verified.created, 1_618_884_473);
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rfc_b25_hmac_signs_and_verifies_byte_for_byte() {
    let secret = format!(
        "base64:{}",
        rfc("b1-keys")["keys"]["test-shared-secret"]["secret"].as_str().unwrap()
    );
    rfc_sign_and_verify(
        "b25",
        "test-shared-secret",
        Algorithm::HmacSha256,
        secret,
        &["date", "@authority", "content-type"],
    )
    .await;
}

#[tokio::test]
async fn rfc_b26_ed25519_signs_and_verifies_byte_for_byte() {
    let keys = rfc("b1-keys");
    let private = pem_bytes(keys["keys"]["test-key-ed25519"]["private"].as_str().unwrap());
    let public = pem_bytes(keys["keys"]["test-key-ed25519"]["public"].as_str().unwrap());
    let mut secret = private[private.len() - 32..].to_vec();
    secret.extend_from_slice(&public[public.len() - 32..]);
    rfc_sign_and_verify(
        "b26",
        "test-key-ed25519",
        Algorithm::Ed25519,
        format!("base64:{}", base64::encode(&secret)),
        &[
            "date",
            "@method",
            "@path",
            "@authority",
            "content-type",
            "content-length",
        ],
    )
    .await;
}

#[tokio::test]
async fn rfc_b24_ecdsa_response_signature_verifies_and_a_flipped_bit_does_not() {
    let keys = rfc("b1-keys");
    let public = format!(
        "base64:{}",
        base64::encode(keys["keys"]["test-key-ecc-p256"]["public"].as_str().unwrap().as_bytes())
    );
    let previous = format!("test-key-ecc-p256|ecdsa-p256-sha256|{public}");
    let app = common::create_with(move |config| rfc_ring(config, None, Algorithm::HmacSha256, None, &previous));
    app.scope(async || {
        let vectors = rfc("b2");
        let vector = &vectors["signatures"]["b24"];
        let input = vector["signature_input"].as_str().unwrap();
        let signature = vector["signature"].as_str().unwrap();
        let stores = KeyStores::current();
        let profile = stores.config().profile(Some("rfc"))?.clone();
        let message = rfc_response(&[("signature-input", input), ("signature", signature)]);
        let verified = signatures::verify(&stores, &message, &profile, 1_618_884_473).await?;
        assert_eq!(verified.algorithm, Algorithm::EcdsaP256Sha256);
        assert_eq!(
            verified.components,
            ["@status", "content-type", "content-digest", "content-length"]
        );
        let forged = signature.replace("wNmSUAhwb5", "wNmSUAhwb6");
        let message = rfc_response(&[("signature-input", input), ("signature", &forged)]);
        assert_eq!(
            verdict(signatures::verify(&stores, &message, &profile, 1_618_884_473).await),
            "invalid_signature"
        );
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rfc_rsa_pss_vectors_are_unsupported() {
    let secret = format!(
        "base64:{}",
        rfc("b1-keys")["keys"]["test-shared-secret"]["secret"].as_str().unwrap()
    );
    let app = common::create_with(move |config| {
        rfc_ring(
            config,
            Some("test-shared-secret"),
            Algorithm::HmacSha256,
            Some(&secret),
            "",
        );
    });
    app.scope(async || {
        let vectors = rfc("b2");
        let stores = KeyStores::current();
        let profile = stores.config().profile(Some("rfc"))?.clone();
        for (label, reason) in [
            ("b21", "unknown_key"),
            ("b22", "unsupported_component"),
            ("b23", "unknown_key"),
        ] {
            let vector = &vectors["signatures"][label];
            let message = Message::outgoing(&rfc_request(&[
                ("signature-input", vector["signature_input"].as_str().unwrap()),
                ("signature", vector["signature"].as_str().unwrap()),
            ]));
            let verdict = verdict(signatures::verify(&stores, &message, &profile, 1_618_884_473).await);
            assert_eq!(verdict, reason, "{label}");
        }
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}

/// Distinct keys parse in linear time: a large unauthenticated `Signature-Input` must not burn
/// CPU quadratically before the signature is checked.
#[test]
fn large_dictionaries_and_parameter_lists_parse_in_linear_time() {
    let members: Vec<String> = (0..100_000).map(|index| format!("k{index}")).collect();
    let started = std::time::Instant::now();
    let dictionary = sf::parse_dictionary(&members.join(", ")).unwrap();
    assert_eq!(dictionary.len(), 100_000);
    let item = sf::parse_item(&format!("a;{}", members.join(";"))).unwrap();
    assert_eq!(item.parameters.0.len(), 100_000);
    let names: Vec<String> = (0..20_000).map(|index| format!("\"x-h{index}\"")).collect();
    let list = sf::parse_list(&format!("({})", names.join(" "))).unwrap();
    let Member::InnerList(items, _) = &list[0] else {
        panic!("an inner list");
    };
    assert_eq!(
        sentinel_for_rust_laravel::http::components::covered(items)
            .unwrap()
            .len(),
        20_000
    );
    // Quadratic parsing took minutes at this size; linear takes well under a second.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    // A repeated key keeps its first position and its last value.
    let repeated = sf::parse_dictionary("a=1, b=2, a=3").unwrap();
    assert_eq!(sf::serialize_dictionary(&repeated).unwrap(), "a=3, b=2");
    let repeated = sf::parse_item("x;a=1;b;a=3").unwrap();
    assert_eq!(sf::serialize_item(&repeated).unwrap(), "x;a=3;b");
}
