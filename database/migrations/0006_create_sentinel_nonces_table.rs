//! Nonces: issued one-time tokens and remembered (seen) values, by purpose and digest.

use laravel::db::AnyConnection;

pub async fn migrate(connection: &AnyConnection) -> laravel::Result<()> {
    // On `SENTINEL_DB_CONNECTION` when it names another connection, where the stores read it.
    crate::support::create_store_table(connection, "sentinel_nonces", |table| {
            table.id();
            table.string("purpose").length(128);
            table.string("digest").length(64);
            table.string("kind").length(8);
            // `SENTINEL_ACTOR_KEY_TYPE`: the `uuid-actor-keys` / `ulid-actor-keys` feature picks the columns.
            #[cfg(not(any(feature = "uuid-actor-keys", feature = "ulid-actor-keys")))]
            table.nullable_morphs("subject");
            #[cfg(feature = "uuid-actor-keys")]
            table.nullable_uuid_morphs("subject");
            #[cfg(feature = "ulid-actor-keys")]
            table.nullable_ulid_morphs("subject");
            table.timestamp("expires_at").precision(6);
            table.timestamp("consumed_at").precision(6).nullable();
            table.timestamp("created_at").precision(6);
            table.unique(["purpose", "digest"]).name("sentinel_nonces_unique");
            table.index("expires_at").name("sentinel_nonces_expires_idx");
        })
        .await
}
