//! Key rings with the `database` driver: one row per key, its material sealed in an AES-256-GCM
//! envelope bound to the row's identity (`sentinel.key/2`).

use laravel::db::AnyConnection;

pub async fn migrate(connection: &AnyConnection) -> laravel::Result<()> {
    // On `SENTINEL_DB_CONNECTION` when it names another connection, where the stores read it.
    crate::support::create_store_table(connection, "sentinel_keys", |table| {
            table.id();
            table.string("ring").length(64);
            table.string("kid").length(64);
            table.string("algorithm").length(32);
            table.string("status").length(16);
            table.text("envelope");
            table.timestamp("activates_at").precision(6);
            table.timestamp("signs_until").precision(6).nullable();
            table.timestamp("verifies_until").precision(6).nullable();
            table.timestamp("revoked_at").precision(6).nullable();
            table.text("revocation_reason").nullable();
            table.string("label").length(191).nullable();
            // `SENTINEL_ACTOR_KEY_TYPE`: the `uuid-actor-keys` / `ulid-actor-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-actor-keys", feature = "ulid-actor-keys")))]
            table.nullable_morphs("owner");
            #[cfg(feature = "uuid-actor-keys")]
            table.nullable_uuid_morphs("owner");
            #[cfg(feature = "ulid-actor-keys")]
            table.nullable_ulid_morphs("owner");
            table.timestamp("created_at").precision(6).nullable();
            table.timestamp("updated_at").precision(6).nullable();
            table.unique(["ring", "kid"]).name("sentinel_keys_ring_kid_unique");
            table.index(["ring", "status", "activates_at"]).name("sentinel_keys_signing_idx");
        })
        .await
}
