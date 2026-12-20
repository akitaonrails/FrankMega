# FrankMega - Development Guide

## Project Overview

Security-hardened, self-hosted file sharing service. Users upload files and receive time-limited shareable capability links with atomic download counters. Deployed as a Docker container behind Cloudflare Tunnel.

**Stack:** Rust (edition 2024, MSRV 1.99), [Topcoat](https://crates.io/crates/topcoat) 0.12.1 (`router` with `OriginPolicy` + `TrustedProxies`, `session`, `cookie` `cookie_store`, `content::Form`, `view!` templates, Fluent `l10n`, `multipart`, `sse`, `mail`), `sqlx` 0.9 + SQLite3, Tailwind CSS v4 (built by `build.rs`), `tokio`.

Originally migrated from Rails 8.1 (`v1.0.2`) via a wire-compatible bridge (`v2.0.0`) and consolidated into idiomatic, crate-backed Rust (`v2.1`) with 1:1 feature parity. See `docs/RAILS_TO_RUST.md` for the complete Rails-to-Rust library mapping and migration report.

## Commands

```bash
topcoat asset bundle                        # build + write CSS/JS bundle to target/debug/assets (required before serving/testing)
cargo run                                   # dev server on :3000 (storage/development.sqlite3)
cargo test                                  # unit + integration tests (run `topcoat asset bundle` first)
cargo fmt && topcoat fmt                    # format Rust + view! templates
cargo clippy --all-targets -- -D warnings   # clippy::pedantic is enabled in Cargo.toml
topcoat l10n check                          # verify en / pt-BR keys in l10n/*.ftl
cargo audit                                 # check Cargo.lock for RustSec advisories
cargo llvm-cov --summary-only               # test coverage
docker compose build && docker compose up   # production-like container
bin/deploy                                  # build, push, digest-pin, and roll out
```

## Architecture

```
src/
  main.rs            # binds BIND_ADDR:PORT, spawns background jobs, topcoat::serve (never topcoat::start)
  lib.rs             # AppState + build_router (TrustedProxies + middleware layer stack)
  config.rs          # typed env deserialization via `envy`, with prod/dev/test defaults
  routes.rs          # route registration + shared helpers (record_not_found, bad_request, ...)
  routes/*.rs        # one module per controller; admin.rs = Admin::* namespace
  middleware/*.rs    # security, rate-limit, browser-gate, CSP, and session/CSRF layers
  db/*.rs            # sqlx queries across 7 SQLite tables (with ON DELETE CASCADE)
  services/*.rs      # sharded disk storage (`tempfile`), chunked uploads, MIME sniffing (`file-format`),
                     # filename sanitization (`sanitize-filename`), mailer (`topcoat::mail`), SSE notifications,
                     # and passkeys (`webauthn-rs` Passkey JSON)
  crypto/*.rs        # `fernet` TOTP secret encryption, `jsonwebtoken` password-reset tokens,
                     # `bcrypt` passwords, `totp-rs` + `qrcode` 2FA, urlsafe base64 capability tokens
  jobs.rs            # recurring background cleanup tasks (`tokio::time::interval`)
  ui.rs, ui/         # shared Topcoat `view!` components (app_shell, flash, forms, badges)
  i18n.rs            # Fluent `t!` helpers, `humansize` byte formatting, `timeago` relative dates
frontend/js/app.js   # ALL client-side behavior (vanilla JS, zero npm dependencies)
frontend/styles/     # Tailwind v4 input + light/dark theme tokens
l10n/{en,pt-BR}.ftl  # translations (selected via APP_LOCALE)
public/              # static error pages + icons embedded via include_str!/include_bytes!
tests/               # end-to-end router integration tests (tests/common/mod.rs = TestHarness/TestClient)
```

### Layer stack (outermost first)

`OriginPolicy` (built into Topcoat `Router::handle`) → `RedactedLog` → `HostAndSsl` → `RateLimit` → `BrowserGate` → `SecurityHeaders` → `SessionCsrf` → routes (with `RouterBuilder::trusted_proxies(TRUSTED_PROXY_CIDRS)` resolving Cloudflare/loopback client IPs via `topcoat::router::request::client_ip`).

- `OriginPolicy` enforces cross-origin CSRF protection at the router entry via W3C Fetch Metadata (`Sec-Fetch-Site`) and `Origin` verification, rejecting cross-site state-changing requests with `403 Forbidden`.
- `RedactedLog` never logs capability URLs (`/d/:hash`, `/register/:code`, `/passwords/:token`); `/up` is fast-pathed.
- `RateLimit` uses lock-free GCRA `governor` keyed limiters, a `moka::sync::Cache` TTL cache for IP bans, and invalid-hash counters backed by the `bans` table.
- `BrowserGate` enforces modern Fetch-Metadata-capable browser minimum versions via `woothee`.
- `SecurityHeaders` generates a per-request CSP nonce (no `'unsafe-eval'`) and strict security headers.
- `SessionCsrf` wires `topcoat::session` (`frank_mega_session_token` cookie → SHA-256 `sessions.token_hash` via `AppSessionTokenStore`), Topcoat's encrypted `cookie_store` (`_frank_mega_session`) for flash messages and 2FA step-up state, and `topcoat::router::content::Form` URL-encoded form extraction.

### Authentication / authorization

- `require_user(cx)` / `require_admin(cx)` in `middleware`. Non-admins receive flash alert `"Not authorized."` and redirect to `/`.
- Flow: `bcrypt` password → optional TOTP (`totp-rs`, secret encrypted at rest with `fernet`) or WebAuthn passkey (`webauthn-rs` `Passkey` JSON) → `topcoat::session::start` (`sessions.token_hash` row + `HttpOnly; SameSite=Lax` token cookie). Banned users are rejected on session resume.
- Password-reset tokens are stateless 15-minute HS256 JWTs (`jsonwebtoken`) bound to a fingerprint of the user's current `password_digest`.
- Admin mutations that revoke access (ban, delete, reset password) must call `state.notifications.disconnect_user(id)` so active SSE streams close immediately.

### Storage, uploads, downloads

- Max upload 1 GiB (`MAX_UPLOAD_SIZE_BYTES`); per-user quota `USER_DISK_QUOTA_BYTES` (overridable per user in admin).
- Blobs live directly under `<STORAGE_PATH>/<key[0..2]>/<key[2..4]>/<key>` (28-char base36 `storage_key` stored on `shared_files.storage_key`), written atomically via `tempfile::NamedTempFile::new_in`.
- MIME types are sniffed from file content via `file-format` (+ HTML/script XSS guard and `mime_guess` fallback) and checked against `allowed_mime_types`.
- Filenames are sanitized via `sanitize-filename` (`src/services/filename_sanitizer.rs`), and download `Content-Disposition` headers include an ASCII fallback via `deunicode` plus RFC 5987 `filename*=UTF-8''...`.
- Chunked uploads (`/uploads/chunked/*`) stay under Cloudflare's 100 MB per-request body limit; chunks live in `TMP_CHUNK_DIR` and assemble atomically into sharded blob storage.
- Download counters increment atomically in SQL (`UPDATE ... SET download_count = download_count + 1 WHERE ...`).

### SQLite schema (`src/db/schema.rs`)

7 tables with `PRAGMA foreign_keys = ON` and `ON DELETE CASCADE` / `ON DELETE SET NULL`:
`users`, `sessions`, `webauthn_credentials`, `invitations`, `shared_files`, `allowed_mime_types`, `bans`.
- `schema::bootstrap` includes automatic idempotent schema upgrades (`upgrade_existing_table_columns` for `sessions.token_hash` and `migrate_legacy_active_storage_if_present` for legacy 12-table Active Storage databases).
- Timestamps use `SqliteTimestamp` (`YYYY-MM-DD HH:MM:SS.ffffff` UTC formatted via `jiff::Timestamp::strftime`).
- Multi-step race-sensitive writes (quotas, last-admin protection, OTP replay prevention, download limits) use `db.begin_immediate()`.

## Coding Conventions

- **Feature & HTTP parity:** Integration tests in `tests/*.rs` pin routes, status codes (`404` `record_not_found`, `400` `bad_request`, `422` validation re-renders, `302` redirects), validation message ordering, and flash banners.
- **Routes:** One `#[route(METHOD "/path")]` fn per action, registered in `src/routes.rs` **before** fallback routes. Scope user queries with `shared_files::find_by_id_for_user(...)` and never expose numeric database IDs in public URLs.
- **Views:** Topcoat `view!` templates with `#[component]` fns (`topcoat fmt`). Translations use `t!(key)` across both `l10n/en.ftl` and `l10n/pt-BR.ftl`.
- **Tests:** Run `topcoat asset bundle` before `cargo test` whenever dependencies or frontend assets change so `target/debug/assets/manifest.toml` matches the compiled `AssetId` hashes. Use distinct client IPs per `TestClient` to stay clear of `governor` rate limits.

## Security Invariants

**Never do:**
- Expose internal numeric IDs in public capability URLs.
- Add `'unsafe-eval'` to CSP, or enable Topcoat's `runtime` feature (`topcoat-runtime` uses `new Function` in the browser).
- Disable or weaken Topcoat's router `OriginPolicy` CSRF protection or `SameSite=Lax; HttpOnly` session cookie attributes.
- Remove the HTML/SVG/script XSS prefix guard in `src/services/mime_sniffer.rs`.
- Render user-supplied HTML unescaped (`view!` escapes automatically; avoid `Unescaped::new_unchecked` on dynamic data).
- Log capability URLs, passwords, tokens, or secrets.

## Environment Variables

Required in production:
```
SECRET_KEY_BASE      # encrypts flash/step-up cookie store, signs JWT reset tokens, and derives default Fernet key
HOST                 # public domain name, e.g. frankmega.example.com (never used as TCP bind IP)
WEBAUTHN_ORIGIN      # e.g. https://frankmega.example.com
WEBAUTHN_RP_ID       # e.g. frankmega.example.com
```
Common optional variables (deserialized via `envy` in `src/config.rs`):
```
SETUP_TOKEN                                  # required for first-run /setup until an admin exists
ENCRYPTION_PRIMARY_KEY                       # optional separate Fernet key source (or legacy ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY)
ENCRYPTION_KEY_DERIVATION_SALT               # optional Fernet key salt (or legacy ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT)
STORAGE_PATH, DATABASE_PATH, TMP_CHUNK_DIR   # defaults to /rails/storage/uploads & /rails/storage/production.sqlite3 in container
BIND_ADDR, PORT                              # defaults to 0.0.0.0:80 in production, 127.0.0.1:3000 in dev/test
APP_LOCALE, FORCE_SSL                        # en | pt-BR; FORCE_SSL defaults to true in production
SMTP_ADDRESS, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD
```

## Pre-Commit Checklist

1. `cargo fmt --check && topcoat fmt --check`
2. `cargo clippy --all-targets -- -D warnings` (zero warnings with `clippy::pedantic`)
3. `topcoat l10n check` (zero missing/unused keys across `en` and `pt-BR`)
4. `topcoat asset bundle && cargo test` (all unit + integration tests pass)
5. `cargo audit` (no vulnerable crates)
