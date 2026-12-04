//! Nonces: issued one-time tokens and remembered (seen) values, by purpose and digest.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sentinel_nonces", |table| {
            table.id();
            table.string("purpose").length(128);
            table.string("digest").length(64);
            table.string("kind").length(8);
            table.nullable_morphs("subject");
            table.timestamp("expires_at").precision(6);
            table.timestamp("consumed_at").precision(6).nullable();
            table.timestamp("created_at").precision(6);
            table.unique(["purpose", "digest"]).name("sentinel_nonces_unique");
            table.index("expires_at").name("sentinel_nonces_expires_idx");
        })
        .await
}
