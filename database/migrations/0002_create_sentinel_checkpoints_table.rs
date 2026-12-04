//! Ledger checkpoints: each one MACs a batch of entries chained onto the previous root.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sentinel_checkpoints", |table| {
            table.id();
            table.big_integer("seq").unsigned();
            table.big_integer("first_entry_id").unsigned();
            table.big_integer("last_entry_id").unsigned();
            table.integer("entries").unsigned();
            table.string("root").length(64);
            table.string("previous_digest").length(64).nullable();
            table.string("ring").length(64);
            table.string("key_id").length(64);
            table.string("algorithm").length(32);
            table.string("mac").length(192);
            table.timestamp("created_at").precision(6);
            table.unique("seq").name("sentinel_checkpoints_seq_unique");
        })
        .await
}
