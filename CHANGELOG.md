# Changelog

All notable changes to `sentinel-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and `crypto-for-rust-laravel` 0.2.
- **Breaking:** with `ulid-keys` / `ulid-actor-keys`, `HostKey` / `ActorKey` are Laravel Rust's
  `laravel::str::Ulid` (lower case, as PHP's `HasUlids` stores them) instead of the toolkit's removed
  `LowerUlid`. Keys still bind and store lower case; a key given in another spelling (upper or mixed
  case) still names no row.

## 0.1.0 - 2026-12-16

### Added

- UUID and ULID keys, as in PHP: `uuid-keys` / `ulid-keys` for sealed models
  (`SENTINEL_KEY_TYPE`) and `uuid-actor-keys` / `ulid-actor-keys` for actors, key owners and nonce
  subjects (`SENTINEL_ACTOR_KEY_TYPE`); `HostKey`, `ActorKey`, `host_key_type()`,
  `actor_key_type()`, `support::host_key` / `actor_key` (replacing `support::int_key`) and
  `SentinelError::UnsupportedKey`.
- The Rust twin of `sentinel-for-laravel` 2.2: sealed models (`Sealable`, `HasSeals`, `create` /
  `save` / `delete`) with every PHP verdict, field tags, scopes and the tampered-write policy.
- The append-only ledger with checkpoints and cache, filesystem and log anchors, and its verifier.
- Key rings (config and database drivers, envelopes under `APP_KEY`), rotation, revocation,
  retirement, ring MACs and caller-held secrets.
- RFC 9421 HTTP message signatures (outbound signing, the `verify_signature` middleware),
  idempotency keys (the `ensure_idempotency` middleware and idempotent runs) and nonces.
- The `sentinel:*` commands and the upkeep schedule; the `SentinelFake`.
- `sentinel:install`, `sentinel:check` (`--json`, `--strict`) and `sentinel:inspect`.
- Verify-on-retrieve (`retrieve::<M>()`), the `verify_seals` middleware and the `Intact` rule.
- Custom key-store, anchor, idempotency and nonce drivers (`Drivers`), and the cache idempotency
  and nonce stores.
- Single-use signed URLs (`single_use_url` + `consume_single_use_url`).
- `SENTINEL_DB_CONNECTION`, `ledger_connections`, a model's own connection and
  `sentinel:checkpoint --connection`; `SENTINEL_AUTO_SEAL`.
- Soft deletes: `trash()` re-seals what covers the deleted-at column, as PHP does.
- `reseal_where` and `update_and_reseal` over the rows a `RowFilter` selects; scan filters,
  progress callbacks and the schema check; `sentinel:verify --fail-on` / `--check-schema` and
  `sentinel:reseal --upgrade-format`.
- `verify_request_signature_deferred` + `commit_signature_nonce` (`DeferredSignature`), PHP's
  deferred verify.
- `ModelRef`, `RefKey`, `Secret` and `async_trait` are re-exported, so hosts need no toolkit line.

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction` / `Connection`.
- With `ulid-keys` / `ulid-actor-keys`, `HostKey` / `ActorKey` are the toolkit's `LowerUlid`: sealed-model,
  actor, key-owner and nonce-subject ULIDs are bound and stored lower case, as PHP's `HasUlids` writes
  them, and a scan pages through the rows PHP wrote. A ULID reference is read in lower case only
  (breaking: it was upper case only), and a ledger entry's actor reads `kind:<lower-case id>` as in PHP.
- The key, idempotency and nonce tables use the application's default connection when
  `SENTINEL_DB_CONNECTION` is unset, never the connection of the model or ledger being worked on.
- The PHP twin's after-commit events (key lifecycle, `ModelSealed`, `SealRemoved`,
  `TamperAcknowledged`, `LedgerCheckpointed`) reach listeners once the transaction commits.
- `SENTINEL_ACKNOWLEDGE_ABILITY` fails the boot: Laravel Rust has no string Gate abilities, so bind
  an `AcknowledgementPolicy`.
- `idempotency.methods` and `idempotency.replayed_headers` are validated at boot and matched
  without regard to case.
- `ensure_idempotency` refuses a request with a logged-in user but no `IdempotencyScope`
  (`IdempotencyScopeMissing`, 500) instead of scoping it by IP, where users behind one address
  could replay each other's responses.
- `GeneratedKey`, `RotationResult`, `ImportKey`, `IssuedNonce`, `IdempotentRequest` and
  `IdempotencyDecision` redact their secrets in `Debug`.

### Fixed

- `SentinelFake` records a verify for `is_intact` and for each model of `verify_many`, as PHP's fake
  does; `model.is_intact()` followed by `assert_verified` panicked.
- The upkeep schedule reads `SENTINEL_SCHEDULE_*` trimmed, as the validation does: `off ` no longer
  schedules the task daily, and `hourly ` runs hourly instead of daily.
- `verify_signature` and `ensure_idempotency` answer 413 when the body can't be buffered (past
  `MAX_BODY_BYTES` or the route's body limit); before, a profile without a required digest ran the
  handler with an empty body, and the others answered 401 / 400.
- An unknown `SENTINEL_ALGORITHM` / `SENTINEL_HTTP_ALGORITHM` stops the boot with
  `keys.rings.<ring>.algorithm must be a supported algorithm name`, as PHP's `Settings::ring` does
  (new `RingConfig::invalid_algorithm`); it was silently replaced by `hmac-sha256`.
- `ScanOptions::check_ledger = false` turns the ledger cross-check off for the scan (PHP:
  `$options->checkLedger && Settings::checkLedger()`); it was ignored and a ledger mismatch still
  counted as stale.
- Re-sealing a key envelope reads, decides and writes under a row lock in one transaction on the key
  connection (PHP's `DatabaseKeyStore::reseal`); a rotation, revocation or retirement committed in
  between was overwritten by an envelope sealed from the stale row, and the key turned unknown.
- The migrations create `sentinel_keys`, `sentinel_idempotency_keys` and `sentinel_nonces` on
  `SENTINEL_DB_CONNECTION` when it names another connection, where the stores read them (PHP's
  `getConnection()`); before, they landed on the default connection and the stores failed with "no
  such table".
- `--batch`, `--chunk`, `--limit` and `--max-findings` are range-checked as in PHP (`--batch` and
  `--chunk` 1–100000, `--max-findings` 0–1000000): anything else exits 2 before any work. The
  checkpoint action and the boot check refuse a batch size outside 1–100000 too.
- `sentinel()` returns an error outside a running application, and `SentinelConfig::current()`
  gives the defaults there, instead of panicking.
- Integer keys parsed from text (owners, route segments, `--owner-id`, inspect ids) must be
  canonical: `"05"`, `"+5"` and `" 5"` are refused.
- Key rotation runs in one transaction under the ring lock (pg advisory lock, MySQL `GET_LOCK`):
  racing rotations leave one signer, and a rotation that fails part-way stores nothing.
- Rotating a ring whose key a custom driver holds is refused (`CustomKeyDriver`) instead of
  printing the key as a "previous" entry.
- Structured-field dictionaries and parameters parse in linear time.
- `sealing.transaction_attempts` retries deadlocks again; a sealed write runs once.
- `verify_request_signature` / `verify_response_signature` fire `HttpSignatureRejected`.
