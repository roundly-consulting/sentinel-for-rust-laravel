use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::enums::SealEvent;
use crate::support::clock;

/// The current seal of one sealable row (`sentinel_seals`): one row per (type, id, seal).
#[model(table = "sentinel_seals", morph = "sentinel_seal")]
pub struct Seal {
    /// The key.
    pub id: i64,
    /// The sealable's morph type.
    pub sealable_type: String,
    /// The sealable's key.
    pub sealable_id: crate::HostKey,
    /// The seal name.
    pub seal: String,
    /// The canonical format (1).
    pub format: i64,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm value.
    pub algorithm: String,
    /// The seal version (1, 2, …).
    pub version: i64,
    /// The previous seal's digest.
    pub previous_digest: Option<String>,
    /// The seal MAC (base64url).
    pub mac: String,
    /// The MAC over the attributes alone (seals with computed fields).
    pub attributes_mac: Option<String>,
    /// The manifest (JSON `{name: tag}`).
    pub manifest: serde_json::Value,
    /// The per-field tags (JSON `{name: tag}`).
    pub field_tags: Option<serde_json::Value>,
    /// The event that wrote it.
    pub event: SealEvent,
    /// Who sealed it (morph type).
    pub sealed_by_type: Option<String>,
    /// Who sealed it (key).
    pub sealed_by_id: Option<crate::ActorKey>,
    /// The reason given.
    pub reason: Option<String>,
    /// When it was sealed.
    pub sealed_at: Timestamp,
    /// The ledger entry that records it.
    pub ledger_entry_id: Option<i64>,
    /// Created.
    pub created_at: Option<Timestamp>,
    /// Updated.
    pub updated_at: Option<Timestamp>,
}

/// Unsigned placeholder rows, for tests of the verifier.
#[factory(Seal)]
pub struct SealFactory;

impl SealFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Seal> {
        create!(Seal {
            sealable_type: "post",
            sealable_id: crate::key_types::fake_host_key(fake),
            seal: "default",
            format: 1_i64,
            ring: "default",
            key_id: "default",
            algorithm: "hmac-sha256",
            version: 1_i64,
            mac: fake.alphanumeric(43),
            manifest: serde_json::json!([]),
            event: SealEvent::Sealed,
            sealed_at: clock::now(),
        })
    }
}
