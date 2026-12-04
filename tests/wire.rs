//! Stored-format parity with the PHP twin: key envelopes (`sentinel.key/2` and the legacy `/1`),
//! storage-cipher payloads, idempotency digests, fingerprints, stored responses and vaults, nonce
//! digests and scopes, problem bodies, and MAC vectors.

mod common;

use std::str::FromStr;

use crypto_for_rust_laravel::codec::{base64, hex};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::Secret;
use sentinel_for_rust_laravel::enums::{Algorithm, IdempotencyRejection, MacRejection, SignatureRejection};
use sentinel_for_rust_laravel::http::problem::Problem;
use sentinel_for_rust_laravel::http::signatures::nonce_scope;
use sentinel_for_rust_laravel::idempotency::{self, IdempotentRequest, ResponseSnapshot};
use sentinel_for_rust_laravel::keys::{EnvelopeIdentity, cipher, envelope};
use sentinel_for_rust_laravel::stores::KeyStores;
use sentinel_for_rust_laravel::{RingConfig, SentinelConfig, SentinelError, macs, nonces};
use serde_json::Value;

fn database_time(value: &Value) -> Option<Timestamp> {
    value
        .as_str()
        .map(|value| Timestamp::from_str(&format!("{}Z", value.replace(' ', "T"))).unwrap())
}

fn owner(row: &Value) -> Option<String> {
    row["owner_type"].as_str().map(|kind| {
        let id = row["owner_id"]
            .as_str()
            .map_or_else(|| row["owner_id"].to_string(), str::to_owned);
        format!("{kind}:{id}")
    })
}

fn identity(row: &Value) -> EnvelopeIdentity<'_> {
    EnvelopeIdentity {
        ring: row["ring"].as_str().unwrap(),
        key_id: row["kid"].as_str().unwrap(),
        algorithm: row["algorithm"].as_str().unwrap(),
        status: row["status"].as_str().unwrap(),
        activates_at: database_time(&row["activates_at"]).unwrap(),
        signs_until: database_time(&row["signs_until"]),
        verifies_until: database_time(&row["verifies_until"]),
        revoked_at: database_time(&row["revoked_at"]),
        owner: owner(row),
        label: row["label"].as_str(),
    }
}

#[tokio::test]
async fn php_key_envelopes_and_storage_payloads_open() {
    let golden = common::golden("envelopes.json");
    assert_eq!(golden["app_key"], common::APP_KEY);
    common::create()
        .scope(async move || {
            for row in golden["rows"].as_array().unwrap() {
                let identity = identity(row);
                assert_eq!(
                    envelope::associated_data(&identity, envelope::VERSION)?,
                    row["associated_data"].as_str().unwrap()
                );
                let (data, version) = envelope::open(&identity, row["envelope"].as_str().unwrap(), true)?;
                assert_eq!(version, envelope::VERSION);
                assert_eq!(envelope::encode_data(&data)?, row["plaintext"].as_str().unwrap());
                assert_eq!(data.material.as_deref(), row["material"].as_str());
                let mut moved = identity.clone();
                moved.status = "revoked";
                if moved.status != identity.status {
                    assert!(matches!(
                        envelope::open(&moved, row["envelope"].as_str().unwrap(), true),
                        Err(SentinelError::KeyIntegrity { .. })
                    ));
                }
                let resealed = envelope::seal(&data)?;
                assert_eq!(envelope::open(&identity, &resealed, true)?.0, data);
            }
            for entry in golden["storage"].as_array().unwrap() {
                let opened = cipher::decrypt(
                    entry["purpose"].as_str().unwrap(),
                    entry["payload"].as_str().unwrap(),
                    entry["associated_data"].as_str().unwrap().as_bytes(),
                )?;
                assert_eq!(opened.as_deref(), Some(entry["plaintext"].as_str().unwrap().as_bytes()));
                let wrong = cipher::decrypt(
                    entry["purpose"].as_str().unwrap(),
                    entry["payload"].as_str().unwrap(),
                    b"x",
                )?;
                assert_eq!(wrong, None);
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_legacy_v1_envelope_opens_unless_bound_labels_are_required() {
    let golden = common::golden("legacy-key-v1.json");
    assert_eq!(golden["app_key"], common::APP_KEY);
    common::create()
        .scope(async move || {
            let row = &golden["row"];
            let identity = identity(row);
            let (data, version) = envelope::open(&identity, row["envelope"].as_str().unwrap(), false)?;
            assert_eq!(version, envelope::LEGACY_VERSION);
            assert_eq!(data.material.as_deref(), golden["secret"].as_str());
            assert_eq!(data.label.as_deref(), Some("billing service"));
            assert!(envelope::open(&identity, row["envelope"].as_str().unwrap(), true).is_err());
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[test]
fn idempotency_digests_and_fingerprints_match_php() {
    let golden = common::golden("idempotency.json");
    for key in golden["keys"].as_array().unwrap() {
        let raw = base64::decode(key["key_base64"].as_str().unwrap()).unwrap();
        let digest = idempotency::key_digest(key["scope"].as_str().unwrap(), key["route"].as_str().unwrap(), &raw);
        assert_eq!(digest, key["digest"].as_str().unwrap());
    }
    for request in golden["requests"].as_array().unwrap() {
        let encoded = request["body_base64"].as_str().unwrap();
        let body = if encoded.is_empty() {
            Vec::new()
        } else {
            base64::decode(encoded).unwrap()
        };
        let fingerprint = idempotency::request_fingerprint(
            request["method"].as_str().unwrap(),
            request["path"].as_str().unwrap(),
            request["query"].as_str().unwrap(),
            request["content_type"].as_str().unwrap(),
            &body,
        );
        assert_eq!(
            fingerprint,
            request["fingerprint"].as_str().unwrap(),
            "{}",
            request["path"]
        );
    }
    for call in golden["call"].as_array().unwrap() {
        assert_eq!(
            idempotency::call_fingerprint(call["fingerprint"].as_str()),
            call["digest"].as_str().unwrap()
        );
    }
}

fn vault_request() -> IdempotentRequest {
    IdempotentRequest {
        key_digest: "digest-1".to_owned(),
        scope: "user:web:7".to_owned(),
        fingerprint: String::new(),
        ttl: 86_400,
        owner_token: None,
        lease: None,
    }
}

#[tokio::test]
async fn stored_responses_round_trip_and_php_vaults_open() {
    let golden = common::golden("idempotency.json");
    assert_eq!(golden["app_key"], common::APP_KEY);
    common::create()
        .scope(async move || {
            let request = vault_request();
            for snapshot in golden["snapshots"].as_array().unwrap() {
                let json = snapshot["json"].as_str().unwrap();
                let parsed = ResponseSnapshot::from_json(json)?;
                assert_eq!(
                    parsed.status,
                    u16::try_from(snapshot["status"].as_u64().unwrap()).unwrap()
                );
                assert_eq!(parsed.to_json(), json);
                let opened = idempotency::open(snapshot["vault"].as_str().unwrap(), &request, true).unwrap();
                assert_eq!(opened, parsed);
                let other = IdempotentRequest {
                    scope: "user:web:8".to_owned(),
                    ..vault_request()
                };
                assert_eq!(
                    idempotency::open(snapshot["vault"].as_str().unwrap(), &other, true),
                    None
                );
                assert_eq!(idempotency::open(json, &request, true), None);
                assert_eq!(idempotency::open(json, &request, false), Some(parsed.clone()));
                let sealed = idempotency::seal(&parsed, &request, true)?;
                assert_eq!(idempotency::open(&sealed, &request, true), Some(parsed));
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn nonce_digests_scopes_and_problem_bodies_match_php() {
    let golden = common::golden("nonces-problems.json");
    for nonce in golden["nonces"].as_array().unwrap() {
        assert_eq!(
            nonces::digest(nonce["nonce"].as_str().unwrap()),
            nonce["digest"].as_str().unwrap()
        );
    }
    for route in golden["route_purposes"].as_array().unwrap() {
        assert_eq!(
            nonces::route_purpose(route["route"].as_str().unwrap()),
            route["purpose"].as_str().unwrap()
        );
    }
    for scope in golden["nonce_scopes"].as_array().unwrap() {
        assert_eq!(
            nonce_scope(scope["ring"].as_str().unwrap(), scope["kid"].as_str().unwrap()),
            scope["scope"].as_str().unwrap()
        );
    }
    common::create()
        .scope(async move || {
            let config = SentinelConfig::current();
            for case in golden["problems"].as_array().unwrap() {
                let name = case["name"].as_str().unwrap();
                let retry_after = case["retry_after"]
                    .as_str()
                    .map(|seconds| seconds.parse::<u64>().unwrap());
                let problem = match name {
                    "signature" => Problem::signature(SignatureRejection::InvalidSignature, false, None),
                    "nonce_rejected" => Problem::nonce(),
                    code => Problem::idempotency(IdempotencyRejection::from_value(code).unwrap(), retry_after),
                };
                let locale = case["locale"].as_str().unwrap();
                assert_eq!(
                    problem.body(&config, Some(locale)),
                    case["body"].as_str().unwrap(),
                    "{name} {locale}"
                );
                assert_eq!(u64::from(problem.status), case["status"].as_u64().unwrap());
                let response = problem.response(&config);
                assert_eq!(
                    response.headers()["content-type"],
                    case["content_type"].as_str().unwrap()
                );
                assert_eq!(
                    response
                        .headers()
                        .get("retry-after")
                        .map(|value| value.to_str().unwrap().to_owned()),
                    retry_after.map(|seconds| seconds.to_string())
                );
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[test]
fn caller_held_secret_macs_match_the_vectors() {
    let golden = common::golden("macs-vectors.json");
    for vector in golden["vectors"].as_array().unwrap() {
        let algorithm = Algorithm::from_value(vector["algorithm"].as_str().unwrap()).unwrap();
        let secret = hex::decode(vector["secret_hex"].as_str().unwrap()).unwrap();
        let message = vector["message"].as_str().unwrap().as_bytes();
        let mac = macs::sign_with_secret(message, &secret, algorithm).unwrap();
        let expected = vector["mac_hex"].as_str().map_or_else(
            || base64::decode(vector["mac_base64"].as_str().unwrap()).unwrap(),
            |mac| hex::decode(mac).unwrap(),
        );
        assert_eq!(mac, expected, "{}", vector["id"]);
        let wrong = b"wrong".as_slice();
        assert_eq!(
            macs::verify_with_secrets(message, &mac, &[wrong, &secret], algorithm).unwrap(),
            Some(1)
        );
        assert_eq!(
            macs::verify_with_secrets(message, &mac[1..], &[&secret], algorithm).unwrap(),
            None
        );
    }
    assert!(macs::verify_with_secrets(b"m", b"x", &[], Algorithm::HmacSha256).is_err());
    assert!(macs::verify_with_secrets(b"m", b"x", &[b"".as_slice()], Algorithm::HmacSha256).is_err());
    assert!(macs::verify_with_secrets(b"m", b"x", &[b"k".as_slice(); 9], Algorithm::HmacSha256).is_err());
    assert!(macs::sign_with_secret(b"m", b"k", Algorithm::Ed25519).is_err());
}

#[tokio::test]
async fn ring_macs_match_the_cross_language_vector() {
    let vector = common::golden("mac-vector.json");
    let secret = vector["secret_config"].as_str().unwrap().to_owned();
    let key_id = vector["key_id"].as_str().unwrap().to_owned();
    let ring = vector["ring"].as_str().unwrap().to_owned();
    let app = common::create_with({
        let (ring, key_id) = (ring.clone(), key_id.clone());
        move |config| {
            let mut logs = RingConfig::new("config");
            logs.key_id = Some(key_id);
            logs.key = Some(Secret::new(secret));
            config.rings.0.insert(ring, logs);
        }
    });
    app.scope(async move || {
        let stores = KeyStores::current();
        let message = vector["message"].as_str().unwrap().as_bytes();
        assert_eq!(hex::encode(message), vector["message_hex"].as_str().unwrap());
        let issued = macs::mac(&stores, &ring, message).await?;
        assert_eq!(issued.mac, vector["mac"].as_str().unwrap());
        assert_eq!(issued.key_id, key_id);
        let info = macs::verify_mac(&stores, &ring, &key_id, message, &issued.mac).await?;
        assert_eq!(info.key_id, key_id);
        for malformed in vector["malformed"].as_array().unwrap() {
            let result = macs::verify_mac(&stores, &ring, &key_id, message, malformed["mac"].as_str().unwrap()).await;
            assert!(
                matches!(
                    result,
                    Err(SentinelError::MacRejected {
                        reason: MacRejection::Malformed,
                        ..
                    })
                ),
                "{}",
                malformed["why"]
            );
        }
        let other = macs::verify_mac(&stores, &ring, &key_id, b"other", &issued.mac).await;
        assert!(matches!(
            other,
            Err(SentinelError::MacRejected {
                reason: MacRejection::Mismatch,
                ..
            })
        ));
        let unknown = macs::verify_mac(&stores, &ring, "nope", message, &issued.mac).await;
        assert!(matches!(
            unknown,
            Err(SentinelError::MacRejected {
                reason: MacRejection::UnknownKey,
                ..
            })
        ));
        assert!(matches!(
            macs::mac(&stores, "default", message).await,
            Err(SentinelError::NotAMacRing(_))
        ));
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}
