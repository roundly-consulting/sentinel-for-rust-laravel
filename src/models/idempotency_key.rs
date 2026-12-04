use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::support::clock;

/// One idempotency key (`sentinel_idempotency_keys`): only its digest is stored, and the response
/// it replays (encrypted by default).
#[model(table = "sentinel_idempotency_keys", morph = "sentinel_idempotency_key")]
pub struct IdempotencyKey {
    /// The key.
    pub id: i64,
    /// `base64url(sha256(…))` of scope, route and key.
    pub key_digest: String,
    /// Who the key belongs to (`user:…`, `sig:…`, `ip:…`).
    pub scope: String,
    /// The request fingerprint.
    pub fingerprint: String,
    /// `processing` or `completed`.
    pub status: String,
    /// The token of the request holding the claim.
    #[serde(skip)]
    pub owner_token: String,
    /// When the claim lapses.
    pub locked_until: Timestamp,
    /// The stored response's status.
    pub response_status: Option<i64>,
    /// The stored response.
    #[serde(skip)]
    pub response: Option<String>,
    /// Whether the response can be replayed.
    pub replayable: bool,
    /// When it completed.
    pub completed_at: Option<Timestamp>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// Created.
    pub created_at: Option<Timestamp>,
    /// Updated.
    pub updated_at: Option<Timestamp>,
}

/// Processing rows with random digests.
#[factory(IdempotencyKey)]
pub struct IdempotencyKeyFactory;

impl IdempotencyKeyFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<IdempotencyKey> {
        let now = clock::now();
        create!(IdempotencyKey {
            key_digest: fake.alphanumeric(43),
            scope: "ip:127.0.0.1",
            fingerprint: fake.alphanumeric(43),
            status: "processing",
            owner_token: fake.alphanumeric(43),
            locked_until: now,
            replayable: true,
            expires_at: now,
        })
    }
}
