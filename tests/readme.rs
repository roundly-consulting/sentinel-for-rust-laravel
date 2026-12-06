//! The README's usage example, run as written.

// Integer keys; `tests/string_keys.rs` covers the `uuid-*` / `ulid-*` key builds.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-actor-keys",
    feature = "ulid-actor-keys"
)))]

mod common;

use laravel::db::{self, values};
use laravel::model::{create, model};
use laravel::time::Timestamp;
use sentinel_for_rust_laravel::enums::VerificationStatus;
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals, SentinelError};

#[model(table = "invoices", morph = "readme_invoice")]
struct Invoice {
    id: i64,
    number: String,
    amount: i64,
    #[default]
    paid: bool,
    note: Option<String>,
    created_at: Option<Timestamp>,
    updated_at: Option<Timestamp>,
}

impl Sealable for Invoice {
    fn seals(seals: &mut Seals<Self>) {
        seals
            .seal("financial")
            .string(&["number"])
            .integer(&["amount"])
            .boolean(&["paid"]);
    }
}

impl HasSeals for Invoice {}

#[rustfmt::skip]
#[laravel::test(app = common::sealing)]
async fn the_readme_example_works() -> laravel::Result<()> {
    let invoice = sentinel_for_rust_laravel::create(|| async {
        Ok(create!(Invoice { number: "INV-42", amount: 1250 }).await?)
    }).await?;

    assert!(invoice.is_intact().await?);                     // true while every seal verifies

    db::table("invoices").filter(db::col("id").eq(invoice.id)).update(values! { amount: 0_i64 }).await?;

    let result = invoice.verify_seal().await?;
    assert_eq!((result.status, result.reason.as_deref()), (VerificationStatus::Tampered, Some("mac")));
    assert_eq!(result.changed_columns(), vec!["amount".to_owned()]);

    let refused = sentinel_for_rust_laravel::save(&invoice, || async { /* any write */ Ok(()) }).await;
    assert!(matches!(refused, Err(SentinelError::TamperedModel { .. })));

    invoice.acknowledge_tampering("INC-88: refund fixed by the DBA").await?;
    assert!(invoice.is_intact().await?);
    Ok(())
}
