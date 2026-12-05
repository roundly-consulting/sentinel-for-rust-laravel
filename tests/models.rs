//! Every model has a factory that writes a valid row.

mod common;

use sentinel_for_rust_laravel::models::{Checkpoint, IdempotencyKey, Key, LedgerEntry, Nonce, Seal};

#[laravel::test(app = common::create)]
async fn every_factory_writes_a_row() -> laravel::Result<()> {
    let checkpoint = Checkpoint::factory().create().await?;
    assert!(checkpoint.seq > 0);
    let entry = LedgerEntry::factory().create().await?;
    assert!(entry.checkpoint_id.is_none());
    let seal = Seal::factory().create().await?;
    assert_eq!(seal.format, 1);
    let key = Key::factory().create().await?;
    assert_ne!(key.kid, "");
    let idempotency = IdempotencyKey::factory().create().await?;
    assert_ne!(idempotency.key_digest, "");
    let nonce = Nonce::factory().create().await?;
    assert_eq!(nonce.purpose, "test");
    for value in [
        serde_json::to_value(&checkpoint)?,
        serde_json::to_value(&entry)?,
        serde_json::to_value(&seal)?,
        serde_json::to_value(&key)?,
        serde_json::to_value(&idempotency)?,
        serde_json::to_value(&nonce)?,
    ] {
        assert!(value.is_object());
        testing_for_rust_laravel::json::assert_no_class_names(&value);
    }
    Ok(())
}
