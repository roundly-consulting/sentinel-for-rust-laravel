use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::support::clock;

/// A MAC'd checkpoint over a batch of ledger entries (`sentinel_checkpoints`), append-only.
#[model(table = "sentinel_checkpoints", morph = "sentinel_checkpoint")]
pub struct Checkpoint {
    /// The key.
    pub id: i64,
    /// The sequence (1, 2, …).
    pub seq: i64,
    /// The first entry id.
    pub first_entry_id: i64,
    /// The last entry id.
    pub last_entry_id: i64,
    /// How many entries.
    pub entries: i64,
    /// The chain root after them.
    pub root: String,
    /// The previous checkpoint's root.
    pub previous_digest: Option<String>,
    /// The key ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm value.
    pub algorithm: String,
    /// The checkpoint MAC.
    pub mac: String,
    /// When it was made.
    pub created_at: Timestamp,
}

/// Unsigned placeholder rows, for tests of the verifier.
#[factory(Checkpoint)]
pub struct CheckpointFactory;

impl CheckpointFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Checkpoint> {
        create!(Checkpoint {
            seq: fake.number(1_i64..=1_000),
            first_entry_id: 1_i64,
            last_entry_id: 1_i64,
            entries: 1_i64,
            root: fake.alphanumeric(43),
            ring: "default",
            key_id: "default",
            algorithm: "hmac-sha256",
            mac: fake.alphanumeric(43),
            created_at: clock::now(),
        })
    }
}
