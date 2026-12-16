<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/sentinel-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=sentinel-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/sentinel-for-rust-laravel/main/art/hero.png" alt="Sentinel for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/sentinel-for-rust-laravel"><img src="https://img.shields.io/crates/v/sentinel-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/sentinel-for-rust-laravel"><img src="https://img.shields.io/docsrs/sentinel-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/sentinel-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/sentinel-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/sentinel-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/sentinel-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=sentinel-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Sentinel for Rust Laravel

Know when your data was changed behind your application's back, and make every request count
once. Sentinel seals models with keyed MACs or signatures, detects any change made outside the
application (a SQL console, a mass update, a restored backup), and adds idempotency keys,
single-use nonces and RFC 9421 HTTP message signatures. The Rust twin of
[Sentinel for Laravel](https://github.com/roundly-consulting/sentinel-for-laravel).

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add sentinel-for-rust-laravel
```

`ModelRef`, `RefKey`, `Secret` and `async_trait` are re-exported at the crate root, so the toolkit
needs no line of its own.

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build.

Register `SentinelServiceProvider` and set a key (`sentinel:key:generate` prints one).

## Usage

Declare a seal on the model, then write it through Sentinel so the seal follows every change:

```rust
use laravel::model::{create, model};
use laravel::time::Timestamp;
use sentinel_for_rust_laravel::{HasSeals, Sealable, Seals};

#[model(table = "invoices", morph = "invoice")]
pub struct Invoice {
    pub id: i64,
    pub number: String,
    pub amount: i64,
    #[default]
    pub paid: bool,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Sealable for Invoice {
    fn seals(seals: &mut Seals<Self>) {
        seals.seal("financial").string(&["number"]).integer(&["amount"]).boolean(&["paid"]);
    }
}

impl HasSeals for Invoice {}

let invoice = sentinel_for_rust_laravel::create(|| async {
    Ok(create!(Invoice { number: "INV-42", amount: 1250 }).await?)
}).await?;

invoice.is_intact().await?;                     // true while every seal verifies
```

Someone runs `UPDATE invoices SET amount = 0 WHERE id = 42` in a SQL console:

```rust
let result = invoice.verify_seal().await?;     // status: Tampered, reason: "mac", changed: ["a:amount"]

sentinel_for_rust_laravel::save(&invoice, || async { /* any write */ Ok(()) }).await;
                                               // Err(TamperedModel): refused until acknowledged

invoice.acknowledge_tampering("INC-88: refund fixed by the DBA").await?;
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/sentinel-for-rust-laravel](https://roundly-consulting.com/open-source/docs/sentinel-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=sentinel-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=sentinel-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=sentinel-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
