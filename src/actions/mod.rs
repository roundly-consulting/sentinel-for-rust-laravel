//! The use cases. Each struct has one `execute`; the manager calls them.

pub mod health;
pub mod idempotency;
pub mod keys;
pub mod ledger;
pub mod macs;
pub mod nonces;
pub mod prune;
pub mod seals;
pub mod signatures;
