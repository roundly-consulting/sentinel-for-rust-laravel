# Changelog

All notable changes to `sentinel-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- The Rust twin of `sentinel-for-laravel` 2.2: sealed models (`Sealable`, `HasSeals`, `create` /
  `save` / `delete`) with every PHP verdict, field tags, scopes and the tampered-write policy.
- The append-only ledger with checkpoints and cache, filesystem and log anchors, and its verifier.
- Key rings (config and database drivers, envelopes under `APP_KEY`), rotation, revocation,
  retirement, ring MACs and caller-held secrets.
- RFC 9421 HTTP message signatures (outbound signing, the `verify_signature` middleware),
  idempotency keys (the `ensure_idempotency` middleware and idempotent runs) and nonces.
- The `sentinel:*` commands and the upkeep schedule; the `SentinelFake`.
