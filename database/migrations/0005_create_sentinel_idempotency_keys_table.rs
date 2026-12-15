//! Idempotency keys: one row per (scope, route, key) digest, its lease and stored response.

use laravel::db::AnyConnection;

pub async fn migrate(connection: &AnyConnection) -> laravel::Result<()> {
    // On `SENTINEL_DB_CONNECTION` when it names another connection, where the stores read it.
    crate::support::create_store_table(connection, "sentinel_idempotency_keys", |table| {
            table.id();
            table.string("key_digest").length(64);
            table.string("scope").length(255);
            table.string("fingerprint").length(64);
            table.string("status").length(16);
            table.string("owner_token").length(64);
            table.timestamp("locked_until").precision(6);
            table.small_integer("response_status").unsigned().nullable();
            table.long_text("response").nullable();
            table.boolean("replayable").default("1");
            table.timestamp("completed_at").precision(6).nullable();
            table.timestamp("expires_at").precision(6);
            table.timestamp("created_at").precision(6).nullable();
            table.timestamp("updated_at").precision(6).nullable();
            table.unique("key_digest").name("sentinel_idem_key_unique");
            table.index("expires_at").name("sentinel_idem_expires_idx");
        })
        .await
}
