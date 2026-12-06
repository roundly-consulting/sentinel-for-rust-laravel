use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::enums::NonceKind;
use crate::support::clock;

/// An issued or seen nonce (`sentinel_nonces`): only its SHA-256 digest is stored.
#[model(table = "sentinel_nonces", morph = "sentinel_nonce")]
pub struct Nonce {
    /// The key.
    pub id: i64,
    /// What it's for (`url:…`, `http:…`, a host purpose).
    pub purpose: String,
    /// `base64url(sha256(nonce))`.
    pub digest: String,
    /// Issued or seen.
    pub kind: NonceKind,
    /// The subject's morph type.
    pub subject_type: Option<String>,
    /// The subject's key.
    pub subject_id: Option<crate::ActorKey>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it was consumed.
    pub consumed_at: Option<Timestamp>,
    /// When it was stored.
    pub created_at: Timestamp,
}

/// Issued nonces with random digests.
#[factory(Nonce)]
pub struct NonceFactory;

impl NonceFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Nonce> {
        let now = clock::now();
        create!(Nonce {
            purpose: "test",
            digest: fake.alphanumeric(43),
            kind: NonceKind::Issued,
            expires_at: now,
            created_at: now,
        })
    }
}
