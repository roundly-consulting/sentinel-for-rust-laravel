use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("invoices", |table| {
            table.id();
            table.string("number");
            table.big_integer("amount");
            table.boolean("paid").default("0");
            table.string("note").nullable();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("documents", |table| {
            table.id();
            table.big_integer("tenant_id");
            table.string("title");
            table.string("price");
            table.double("ratio");
            table.timestamp("issued_at").nullable();
            table.string("due_on").nullable();
            table.json("meta").nullable();
            table.binary("blob").nullable();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("trashables", |table| {
            table.id();
            table.string("number");
            table.timestamp("deleted_at").nullable();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("notes", |table| {
            table.id();
            table.string("body");
            table.timestamps();
        })
        .await
}
