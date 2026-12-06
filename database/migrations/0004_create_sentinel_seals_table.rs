//! The current seal of each sealed row: its MAC, manifest and field tags.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sentinel_seals", |table| {
            table.id();
            // `SENTINEL_KEY_TYPE`: the `uuid-keys` / `ulid-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.morphs("sealable");
            #[cfg(feature = "uuid-keys")]
            table.uuid_morphs("sealable");
            #[cfg(feature = "ulid-keys")]
            table.ulid_morphs("sealable");
            table.string("seal").length(64);
            table.small_integer("format").unsigned();
            table.string("ring").length(64);
            table.string("key_id").length(64);
            table.string("algorithm").length(32);
            table.big_integer("version").unsigned();
            table.string("previous_digest").length(64).nullable();
            table.string("mac").length(192);
            table.string("attributes_mac").length(192).nullable();
            table.jsonb("manifest");
            table.jsonb("field_tags").nullable();
            table.string("event").length(16);
            // `SENTINEL_ACTOR_KEY_TYPE`: the `uuid-actor-keys` / `ulid-actor-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-actor-keys", feature = "ulid-actor-keys")))]
            table.nullable_morphs("sealed_by");
            #[cfg(feature = "uuid-actor-keys")]
            table.nullable_uuid_morphs("sealed_by");
            #[cfg(feature = "ulid-actor-keys")]
            table.nullable_ulid_morphs("sealed_by");
            table.text("reason").nullable();
            table.timestamp("sealed_at").precision(6);
            table
                .foreign_id("ledger_entry_id")
                .nullable()
                .references("sentinel_ledger")
                .restrict_on_delete();
            table.timestamp("created_at").precision(6).nullable();
            table.timestamp("updated_at").precision(6).nullable();
            table
                .unique(["sealable_type", "sealable_id", "seal"])
                .name("sentinel_seals_entity_unique");
            table.index(["ring", "key_id"]).name("sentinel_seals_key_idx");
        })
        .await
}
