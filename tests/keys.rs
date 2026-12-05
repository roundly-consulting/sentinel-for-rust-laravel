//! Key material: every algorithm's encodings, refusals and sign/verify purposes.

use sentinel_for_rust_laravel::enums::{Algorithm, KeyStatus, Purpose};
use sentinel_for_rust_laravel::keys::{KeyMaterial, SealingKey, codec, signers};

fn key(material: KeyMaterial) -> SealingKey {
    SealingKey::new("default", "k1", material, KeyStatus::Active)
}

#[test]
fn every_algorithm_round_trips_and_signs_for_every_purpose() {
    for algorithm in Algorithm::ALL {
        let material = KeyMaterial::generate(*algorithm).unwrap();
        assert!(material.can_sign());
        assert!(!format!("{material:?}").contains("base64:"));
        let private = material.encoded_private().unwrap().unwrap();
        let public = material.encoded_public();
        let reloaded = KeyMaterial::from_encoded(*algorithm, Some(private.as_str()), public.as_deref()).unwrap();
        let signing = key(reloaded);
        assert!(!format!("{signing:?}").contains(private.as_str()));
        for purpose in [Purpose::Seal, Purpose::Ledger, Purpose::Http, Purpose::Mac] {
            let signature = signers::sign(&signing, purpose, b"message").unwrap();
            assert!(
                signers::verify(&signing, purpose, b"message", &signature),
                "{algorithm} {purpose:?}"
            );
            assert!(
                !signers::verify(&signing, purpose, b"massage", &signature),
                "{algorithm} {purpose:?}"
            );
        }
        if let Some(public) = public {
            let verifier = key(KeyMaterial::from_encoded(*algorithm, None, Some(&public)).unwrap());
            assert!(!verifier.can_sign() || !verifier.status.can_sign());
            let signature = signers::sign(&signing, Purpose::Http, b"m").unwrap();
            assert!(signers::verify(&verifier, Purpose::Http, b"m", &signature));
            assert!(signers::sign(&verifier, Purpose::Http, b"m").is_err());
            assert!(signers::hmac_root(&verifier).is_none());
        }
    }
}

#[test]
fn invalid_material_is_refused() {
    let secret = codec::encode(&[7_u8; 32]);
    let mut cases: Vec<(Algorithm, Option<String>, Option<String>)> = vec![
        (Algorithm::HmacSha256, None, None),
        (Algorithm::HmacSha256, Some("plain-passphrase".to_owned()), None),
        (Algorithm::HmacSha256, Some("base64:not base64!".to_owned()), None),
        (Algorithm::HmacSha256, Some(codec::encode(&[1_u8; 16])), None),
        (Algorithm::HmacSha256, Some(codec::encode(&[1_u8; 2048])), None),
        (Algorithm::HmacSha256, Some(secret.clone()), Some(secret.clone())),
        (Algorithm::HmacSha256, Some(codec::encode(&[9_u8; 32])), None),
        (Algorithm::Ed25519, Some(codec::encode(&[1_u8; 64])), None),
        (Algorithm::Ed25519, Some(codec::encode(&[1_u8; 10])), None),
        (Algorithm::Ed25519, None, Some(codec::encode(&[1_u8; 10]))),
        (Algorithm::EcdsaP256Sha256, Some(codec::encode(b"not pem")), None),
        (Algorithm::EcdsaP256Sha256, None, Some(codec::encode(b"not pem"))),
    ];
    let ed = KeyMaterial::generate(Algorithm::Ed25519).unwrap();
    let other_ed = KeyMaterial::generate(Algorithm::Ed25519).unwrap();
    cases.push((
        Algorithm::Ed25519,
        Some(ed.encoded_private().unwrap().unwrap().to_string()),
        other_ed.encoded_public(),
    ));
    let p384 = KeyMaterial::generate(Algorithm::EcdsaP384Sha384).unwrap();
    cases.push((
        Algorithm::EcdsaP256Sha256,
        Some(p384.encoded_private().unwrap().unwrap().to_string()),
        None,
    ));
    let p256 = KeyMaterial::generate(Algorithm::EcdsaP256Sha256).unwrap();
    let other_p256 = KeyMaterial::generate(Algorithm::EcdsaP256Sha256).unwrap();
    cases.push((
        Algorithm::EcdsaP256Sha256,
        Some(p256.encoded_private().unwrap().unwrap().to_string()),
        other_p256.encoded_public(),
    ));
    for (algorithm, private, public) in cases {
        let result = KeyMaterial::from_encoded(algorithm, private.as_deref(), public.as_deref());
        assert!(result.is_err(), "{algorithm} {private:?} {public:?}");
    }
}

#[test]
fn caller_secrets_mac_with_the_secret_itself() {
    let mac = signers::mac_with_secret(Algorithm::HmacSha512, b"m", b"secret").unwrap();
    assert_eq!(mac.len(), 64);
    assert!(signers::mac_with_secret(Algorithm::Ed25519, b"m", b"secret").is_err());
    let id = sentinel_for_rust_laravel::keys::generate_key_id("default").unwrap();
    assert!(id.starts_with("default-"));
    let long = sentinel_for_rust_laravel::keys::generate_key_id(&"r".repeat(64)).unwrap();
    assert!(long.starts_with("k-"));
}
