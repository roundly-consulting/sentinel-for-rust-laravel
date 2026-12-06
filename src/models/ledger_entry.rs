use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::enums::{SealEvent, VerificationStatus};
use crate::support::clock;

/// One MAC'd seal event (`sentinel_ledger`), append-only.
#[model(table = "sentinel_ledger", morph = "sentinel_ledger_entry")]
pub struct LedgerEntry {
    /// The key.
    pub id: i64,
    /// The sealable's morph type.
    pub sealable_type: String,
    /// The sealable's key.
    pub sealable_id: crate::HostKey,
    /// The seal name.
    pub seal: String,
    /// What happened.
    pub event: SealEvent,
    /// The seal version it records.
    pub version: i64,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm value.
    pub algorithm: String,
    /// The seal MAC (none for a tombstone).
    pub seal_mac: Option<String>,
    /// The previous seal's digest.
    pub previous_digest: Option<String>,
    /// The changed field names (JSON list).
    pub changed: Option<serde_json::Value>,
    /// The verdict before the write.
    pub previous_status: Option<VerificationStatus>,
    /// The actor's morph type.
    pub actor_type: Option<String>,
    /// The actor's key.
    pub actor_id: Option<crate::ActorKey>,
    /// The reason given.
    pub reason: Option<String>,
    /// The entry MAC.
    pub entry_mac: String,
    /// When it happened.
    pub occurred_at: Timestamp,
    /// The checkpoint that covers it.
    pub checkpoint_id: Option<i64>,
}

/// Unsigned placeholder rows, for tests of the verifier.
#[factory(LedgerEntry)]
pub struct LedgerEntryFactory;

impl LedgerEntryFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<LedgerEntry> {
        create!(LedgerEntry {
            sealable_type: "post",
            sealable_id: crate::key_types::fake_host_key(fake),
            seal: "default",
            event: SealEvent::Sealed,
            version: 1_i64,
            ring: "default",
            key_id: "default",
            algorithm: "hmac-sha256",
            entry_mac: fake.alphanumeric(43),
            occurred_at: clock::now(),
        })
    }
}
