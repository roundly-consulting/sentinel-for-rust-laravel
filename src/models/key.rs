use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::enums::KeyStatus;
use crate::support::clock;

/// A stored key (`sentinel_keys`): its material sealed in an AES-256-GCM envelope bound to the
/// row's identity columns. The envelope never serializes.
#[model(table = "sentinel_keys", morph = "sentinel_key")]
pub struct Key {
    /// The key.
    pub id: i64,
    /// The ring.
    pub ring: String,
    /// The key id.
    pub kid: String,
    /// The algorithm value.
    pub algorithm: String,
    /// The stored status.
    pub status: KeyStatus,
    /// The sealed material (`sentinel:aes-256-gcm:…`).
    #[serde(skip)]
    pub envelope: String,
    /// When it activates.
    pub activates_at: Timestamp,
    /// When it stops signing.
    pub signs_until: Option<Timestamp>,
    /// When it stops verifying.
    pub verifies_until: Option<Timestamp>,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// Why it was revoked.
    pub revocation_reason: Option<String>,
    /// A label.
    pub label: Option<String>,
    /// The owner's morph type.
    pub owner_type: Option<String>,
    /// The owner's key.
    pub owner_id: Option<crate::ActorKey>,
    /// Created.
    pub created_at: Option<Timestamp>,
    /// Updated.
    pub updated_at: Option<Timestamp>,
}

/// Rows with a placeholder envelope; real keys come from `sentinel().keys()`.
#[factory(Key)]
pub struct KeyFactory;

impl KeyFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Key> {
        create!(Key {
            ring: "default",
            kid: format!("default-{}", fake.alphanumeric(12).to_lowercase()),
            algorithm: "hmac-sha256",
            status: KeyStatus::Active,
            envelope: "",
            activates_at: clock::now(),
        })
    }
}
