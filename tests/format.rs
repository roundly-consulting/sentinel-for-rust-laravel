//! The frozen canonical format v1 (`format-v1.json`, the PHP twin's vectors): seal, attributes,
//! ledger, checkpoint and anchor documents, their MACs and signatures, and field tags.

use std::str::FromStr;

use crypto_for_rust_laravel::codec::base64url;
use laravel::time::Timestamp;
use sentinel_for_rust_laravel::canonical::{
    AnchorMessage, CheckpointMessage, FieldValue, LedgerMessage, SealMessage, field_tags,
};
use sentinel_for_rust_laravel::enums::{Algorithm, KeyStatus, Purpose, SealEvent, VerificationStatus};
use sentinel_for_rust_laravel::keys::{KeyMaterial, SealingKey, codec, signers};
use serde_json::Value;

fn golden() -> Value {
    serde_json::from_str(include_str!("goldens/contract/format-v1.json")).unwrap()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn key(vectors: &Value, algorithm: Algorithm) -> SealingKey {
    let entry = &vectors["keys"][algorithm.as_str()];
    let material = KeyMaterial::from_encoded(
        algorithm,
        entry["material"].as_str(),
        if algorithm == Algorithm::Ed25519 {
            None
        } else {
            entry["public"].as_str()
        },
    )
    .unwrap();
    SealingKey::new("default", entry["kid"].as_str().unwrap(), material, KeyStatus::Active)
}

fn at(vectors: &Value) -> Timestamp {
    Timestamp::from_str(vectors["at"].as_str().unwrap()).unwrap()
}

/// Checks a document's bytes and its MAC (HMAC/Ed25519 exactly; ECDSA by verifying).
fn check(vectors: &Value, documents: &Value, purpose: Purpose, bytes_of: impl Fn(Algorithm, &str) -> Vec<u8>) {
    for algorithm in Algorithm::ALL {
        let Some(document) = documents.get(algorithm.as_str()) else {
            continue;
        };
        let key = key(vectors, *algorithm);
        let bytes = bytes_of(*algorithm, &key.key_id);
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            document["bytes"].as_str().unwrap(),
            "{algorithm} bytes"
        );
        let expected = document["mac"].as_str().unwrap();
        if key.material().can_sign() {
            let mac = base64url::encode(signers::sign(&key, purpose, &bytes).unwrap());
            assert_eq!(mac, expected, "{algorithm} mac");
        } else {
            let signature = base64url::decode(expected).unwrap();
            assert!(
                signers::verify(&key, purpose, &bytes, &signature),
                "{algorithm} signature"
            );
        }
    }
}

fn seal_message(vectors: &Value, case: &Value, algorithm: Algorithm, key_id: &str) -> SealMessage {
    SealMessage {
        context: case["ctx"].as_str().unwrap().to_owned(),
        kind: case["type"].as_str().unwrap().to_owned(),
        table: case["table"].as_str().unwrap().to_owned(),
        id: case["id"].as_str().unwrap().to_owned(),
        scope: case["scope"].as_str().unwrap().to_owned(),
        seal: case["seal"].as_str().unwrap().to_owned(),
        version: case["ver"].as_u64().unwrap(),
        previous: text(&case["prev"]),
        ring: vectors["ring"].as_str().unwrap().to_owned(),
        key_id: key_id.to_owned(),
        algorithm,
        at: at(vectors),
        fields: case["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| FieldValue {
                name: field[0].as_str().unwrap().to_owned(),
                tag: field[1].as_str().unwrap().to_owned(),
                value: text(&field[2]),
            })
            .collect(),
    }
}

#[test]
fn seal_documents_and_macs_match_the_php_vectors() {
    let vectors = golden();
    for case in vectors["seal"].as_array().unwrap() {
        check(&vectors, &case["documents"], Purpose::Seal, |algorithm, key_id| {
            seal_message(&vectors, case, algorithm, key_id).bytes().unwrap()
        });
    }
}

#[test]
fn attribute_documents_and_macs_match_the_php_vectors() {
    let vectors = golden();
    for attributes in vectors["seal_attributes"].as_array().unwrap() {
        let case = vectors["seal"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == attributes["case"])
            .unwrap();
        check(
            &vectors,
            &attributes["documents"],
            Purpose::Seal,
            |algorithm, key_id| {
                seal_message(&vectors, case, algorithm, key_id)
                    .attribute_bytes()
                    .unwrap()
            },
        );
    }
}

#[test]
fn field_tags_match_the_php_vectors() {
    let vectors = golden();
    for entry in vectors["field_tags"].as_array().unwrap() {
        let algorithm = Algorithm::from_value(entry["key"].as_str().unwrap()).unwrap();
        let case = vectors["seal"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == entry["case"])
            .unwrap();
        let key = key(&vectors, algorithm);
        let message = seal_message(&vectors, case, algorithm, &key.key_id);
        let root = signers::hmac_root(&key).unwrap();
        let tags = field_tags(root, "default", &key.key_id, &message).unwrap();
        let expected: Vec<(String, String)> = entry["tags"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, tag)| (name.clone(), tag.as_str().unwrap().to_owned()))
            .collect();
        assert_eq!(tags, expected, "{}", entry["case"]);
    }
}

#[test]
fn ledger_documents_and_macs_match_the_php_vectors() {
    let vectors = golden();
    for case in vectors["ledger"].as_array().unwrap() {
        check(&vectors, &case["documents"], Purpose::Ledger, |algorithm, key_id| {
            LedgerMessage {
                context: case["ctx"].as_str().unwrap().to_owned(),
                kind: case["type"].as_str().unwrap().to_owned(),
                id: case["id"].as_str().unwrap().to_owned(),
                seal: case["seal"].as_str().unwrap().to_owned(),
                version: case["ver"].as_u64().unwrap(),
                event: SealEvent::from_value(case["event"].as_str().unwrap()).unwrap(),
                ring: vectors["ring"].as_str().unwrap().to_owned(),
                key_id: key_id.to_owned(),
                algorithm,
                seal_mac: text(&case["mac"]),
                previous: text(&case["prev"]),
                changed: case["changed"]
                    .as_array()
                    .map(|changed| changed.iter().map(|name| name.as_str().unwrap().to_owned()).collect()),
                previous_status: case["previous_status"]
                    .as_str()
                    .map(|status| VerificationStatus::from_value(status).unwrap()),
                actor: text(&case["actor"]),
                reason: text(&case["reason"]),
                at: at(&vectors),
            }
            .bytes()
            .unwrap()
        });
    }
}

#[test]
fn checkpoint_documents_and_macs_match_the_php_vectors() {
    let vectors = golden();
    for case in vectors["checkpoint"].as_array().unwrap() {
        check(&vectors, &case["documents"], Purpose::Ledger, |algorithm, key_id| {
            CheckpointMessage {
                context: case["ctx"].as_str().unwrap().to_owned(),
                sequence: case["seq"].as_u64().unwrap(),
                first_entry_id: case["first"].as_u64().unwrap(),
                last_entry_id: case["last"].as_u64().unwrap(),
                entries: case["n"].as_u64().unwrap(),
                root: case["root"].as_str().unwrap().to_owned(),
                previous: text(&case["prev"]),
                ring: vectors["ring"].as_str().unwrap().to_owned(),
                key_id: key_id.to_owned(),
                algorithm,
                at: at(&vectors),
            }
            .bytes()
            .unwrap()
        });
    }
}

#[test]
fn anchor_documents_match_the_php_vectors() {
    let vectors = golden();
    for case in vectors["anchor"].as_array().unwrap() {
        let message = AnchorMessage {
            connection: case["conn"].as_str().unwrap().to_owned(),
            sequence: case["seq"].as_u64().unwrap(),
            root: case["root"].as_str().unwrap().to_owned(),
            at: at(&vectors),
            ring: vectors["ring"].as_str().unwrap().to_owned(),
            key_id: case["kid"].as_str().unwrap().to_owned(),
            algorithm: Algorithm::from_value(case["alg"].as_str().unwrap()).unwrap(),
            mac: case["mac"].as_str().unwrap().to_owned(),
        };
        assert_eq!(
            String::from_utf8(message.bytes().unwrap()).unwrap(),
            case["bytes"].as_str().unwrap()
        );
    }
}

#[test]
fn key_material_round_trips_its_encoding() {
    let vectors = golden();
    let material = vectors["keys"]["ed25519"]["material"].as_str().unwrap();
    let key = KeyMaterial::from_encoded(Algorithm::Ed25519, Some(material), None).unwrap();
    assert_eq!(key.encoded_private().unwrap().unwrap().as_str(), material);
    assert_eq!(
        key.encoded_public().unwrap(),
        vectors["keys"]["ed25519"]["public"].as_str().unwrap()
    );
    assert!(codec::decode("plain").is_err());
}
