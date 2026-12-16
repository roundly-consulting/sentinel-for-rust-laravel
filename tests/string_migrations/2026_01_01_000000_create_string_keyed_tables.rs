use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("articles", |table| {
            #[cfg(feature = "uuid-keys")]
            table.uuid("id").primary();
            #[cfg(feature = "ulid-keys")]
            table.ulid("id").primary();
            table.string("title");
            table.timestamps();
        })
        .await
}
