//! The append-only ledger: one `MACed` entry per seal event, claimed by a checkpoint later.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sentinel_ledger", |table| {
            table.id();
            // `SENTINEL_KEY_TYPE`: the `uuid-keys` / `ulid-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.morphs("sealable");
            #[cfg(feature = "uuid-keys")]
            table.uuid_morphs("sealable");
            #[cfg(feature = "ulid-keys")]
            table.ulid_morphs("sealable");
            table.string("seal").length(64);
            table.string("event").length(16);
            table.big_integer("version").unsigned();
            table.string("ring").length(64);
            table.string("key_id").length(64);
            table.string("algorithm").length(32);
            table.string("seal_mac").length(192).nullable();
            table.string("previous_digest").length(64).nullable();
            table.jsonb("changed").nullable();
            table.string("previous_status").length(32).nullable();
            // `SENTINEL_ACTOR_KEY_TYPE`: the `uuid-actor-keys` / `ulid-actor-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-actor-keys", feature = "ulid-actor-keys")))]
            table.nullable_morphs("actor");
            #[cfg(feature = "uuid-actor-keys")]
            table.nullable_uuid_morphs("actor");
            #[cfg(feature = "ulid-actor-keys")]
            table.nullable_ulid_morphs("actor");
            table.text("reason").nullable();
            table.string("entry_mac").length(192);
            table.timestamp("occurred_at").precision(6);
            table
                .foreign_id("checkpoint_id")
                .nullable()
                .references("sentinel_checkpoints")
                .restrict_on_delete();
            table
                .unique(["sealable_type", "sealable_id", "seal", "version"])
                .name("sentinel_ledger_version_unique");
            table.index(["checkpoint_id", "id"]).name("sentinel_ledger_checkpoint_idx");
            table.index("occurred_at").name("sentinel_ledger_occurred_idx");
        })
        .await
}
