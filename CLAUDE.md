# FrankMega - Development Guide

## Project Overview

Security-hardened, self-hosted file sharing service. Users upload files, get time-limited shareable links with download counters. Deployed as a Docker container behind Cloudflare Tunnel at `frankmega.example.com`.

**Stack:** Rust (edition 2024, MSRV 1.99), [Topcoat](https://crates.io/crates/topcoat) 0.12.1 (router, `view!` templates, Fluent l10n, multipart, SSE, mail), sqlx + SQLite3, Tailwind CSS v4 (built by `build.rs`), tokio.

The app was rewritten from Rails 8.1 (up to v1.0.2). It is a **drop-in replacement** for the Rails container and must stay byte-compatible with existing installs:
- Same SQLite schema (`src/db/schema.rs`, including `schema_migrations` / `ar_internal_metadata`).
- Active Storage blob layout: `<storage>/<key[0..2]>/<key[2..4]>/<key>`, 28-char base36 keys, base64 MD5 checksums.
- Rails signed/encrypted session cookies (`src/crypto/rails_verifier.rs`), ActiveRecord Encryption for `otp_secret` (`src/crypto/ar_encryption.rs`), bcrypt password digests, WebAuthn credentials.
- Same env vars, UID/GID 1000, port 80, `/rails/storage` volume layout.

`docs/RAILS_TO_RUST.md` records the v1→v2 comparison, the architecture mapping and the upgrade path.

## Commands

```bash
topcoat asset bundle                        # build + write CSS/JS bundle to target/debug/assets (needed to serve assets)
cargo run                                   # dev server on :3000 (storage/development.sqlite3)
cargo test                                  # unit + integration tests (run `topcoat asset bundle` first)
cargo fmt && topcoat fmt                    # format Rust + view! templates
cargo clippy --all-targets -- -D warnings   # pedantic is on via [lints.clippy] in Cargo.toml
topcoat l10n check                          # en / pt-BR keys in l10n/*.ftl
cargo audit                                 # vulnerable crates
cargo llvm-cov --summary-only               # coverage
docker compose build && docker compose up   # container
bin/deploy                                  # build, push, digest-pin, and roll out to the homelab
```

## Architecture

```
src/
  main.rs            # binds BIND_ADDR:PORT, spawns jobs, topcoat::serve (never topcoat::start)
  lib.rs             # AppState + build_router (layer stack)
  config.rs          # every env var, with prod/dev/test defaults
  routes.rs          # route registration + shared helpers (record_not_found, bad_request, ...)
  routes/*.rs        # one module per Rails controller; admin.rs = Admin::* namespace
  middleware/*.rs    # security layers
  db/*.rs            # sqlx queries per table; validations return Rails-ordered messages
  services/*.rs      # storage disk, chunked uploads, MIME sniffing, filename sanitizer, mailer, notifications, webauthn
  crypto/*.rs        # Rails-compatible cookies, AR encryption, passwords, TOTP, tokens
  jobs.rs            # recurring background tasks (tokio intervals)
  ui.rs, ui/         # shared view components (app_shell, flash, forms, badges)
  i18n.rs            # t! helpers, Rails-compatible number/size formatting
frontend/js/app.js   # ALL client-side behavior (vanilla JS, no framework)
                     # served from the `topcoat asset bundle` output (assets/ next to the binary)
frontend/styles/     # Tailwind input + light/dark theme tokens
l10n/{en,pt-BR}.ftl  # translations (APP_LOCALE selects)
public/              # static error pages + icons, embedded with include_str!/include_bytes!
tests/               # integration tests (tests/common/mod.rs = TestHarness/TestClient)
```

### Layer stack (outermost first)

`RedactedLog` → `HostAndSsl` → `RateLimit` → `BrowserGate` → `SecurityHeaders` → `SessionCsrf` → routes.

- `RedactedLog` never logs capability URLs (`/d/:hash`, `/register/:code`, password tokens); `/up` is fast-pathed.
- `RateLimit` holds throttles, the IP ban cache, and invalid-hash counters. Cloudflare proxy IPs are trusted for the real client IP.
- `SessionCsrf` loads the session cookie, flash, and `_method` override, and verifies CSRF on every non-GET. The only deferral is header-less multipart `POST /uploads`: that handler must verify the `authenticity_token` field **before** reading file bytes.
- `MethodNotAllowed` falls back to the Rails catch-all (`route_not_found`); 5xx errors render `public/500.html`.

### Authentication / authorization

- `require_user(cx)` / `require_admin(cx)` in `middleware`. Non-admins get alert "Not authorized." and a redirect to `/`.
- Flow: password → optional TOTP or passkey challenge → session row + signed cookie. Banned users are rejected on session resume.
- Admin mutations that remove access (ban, delete, reset password) must call `state.notifications.disconnect_user(id)` so open SSE streams close.

### Storage, uploads, downloads

- Max upload 1 GB (`MAX_UPLOAD_SIZE_BYTES`); per-user quota `USER_DISK_QUOTA_BYTES` (per-user override in the admin panel).
- Uploads are streamed to disk (never buffered); MIME type is sniffed from content and checked against `allowed_mime_types`.
- Chunked uploads (`/uploads/chunked/*`) keep Cloudflare's 100 MB body limit; chunks live in `TMP_CHUNK_DIR` and are concatenated straight into the blob.
- Download counters are incremented atomically in SQL; don't read-modify-write.

### Background jobs (`src/jobs.rs`)

Cleanup of expired files (15 min), expired bans (1 h), and stale chunked uploads (1 h). Invalid-hash access counting and auto-banning run as spawned tasks.

### Real-time

`GET /notifications/stream` is an SSE stream fed by `NotificationHub` (download events with rendered card/toast HTML, and a `disconnect` event). The session is revalidated every 30 s.

## Coding Conventions

### Rails parity

Status codes, redirects, flash text, validation messages (and their order), HTML structure, and the `button_to` / form markup match the Rails app. When changing behavior, check the existing integration tests; they pin this parity.
- Missing records → `record_not_found()` (the `public/404.html` page). Unknown routes → `plain_not_found()` via the catch-all.
- Missing required param groups → `bad_request()` (400).
- Validation failures re-render with `422`; destroys redirect `302`, as in the Rails app.

### Routes

- One `#[route(METHOD "/path")]` fn per action; register it in `src/routes.rs` **before** the fallback routes.
- Path params via `path_param!(name)` (accessor returns `&str`); parse ids with a guard and treat parse failures as not found.
- Scope queries to the current user (`shared_files::find_by_id_for_user(...)`). Never expose internal ids in public URLs: use `download_hash` / invitation `code`.
- Handlers read form data through `UrlForm` / `Multipart`; never trust client-provided content types or filenames (sanitize with `filename_sanitizer`).

### Views

- `view!` templates with `#[component]` fns. Run `topcoat fmt` after editing.
- Text comes from `t!(key)` (add keys to **both** `l10n/en.ftl` and `l10n/pt-BR.ftl`). Form labels copied from Rails stay hard-coded English.
- Tailwind tokens: `primary` / `primary-hover`, `surface`, `dark-bg`, `dark-surface`, `success`, `warning`, `danger`, plus `dark:` variants. Reuse the class constants in `ui/components.rs` (`INPUT_CLASS`, `LABEL_CLASS`, ...).
- Flash banners render inline per page (`flash_banners`), not in the layout.

### JavaScript

All interactivity lives in `frontend/js/app.js` (theme toggle, upload drag-and-drop + chunking, clipboard, toasts, SSE, WebAuthn). Fetch requests send the CSRF token from `meta[name='csrf-token']` as `X-CSRF-Token`. No npm dependencies.

### Database

- Keep the schema identical to the Rails one; do not add tables or columns without a migration story for existing installs.
- Timestamps: `SqliteTimestamp` (Rails' `YYYY-MM-DD HH:MM:SS.ffffff` UTC format). Use `SqliteTimestamp::now()`.
- Multi-step writes go in a transaction (`BEGIN IMMEDIATE` where races matter: quotas, last-admin checks, counters).
- Tokens: `crypto::tokens` (urlsafe base64, 16 bytes for invitation codes, 24 bytes for download hashes).

### Tests

- Unit tests live next to the code (`#[cfg(test)] mod tests`). Integration tests use `tests/common/mod.rs` (`TestHarness::new()`, `h.client(ip)`, `login`, `post_form`, `post_multipart`, `delete_with_csrf`).
- Each feature tests: the happy path, validation errors, auth (logged out → `/session/new`, non-admin → `/`), not-found ids, and edge cases (expired, exhausted, banned, last admin).
- Use a distinct client IP per test client to stay clear of rate limits.

## Security

**Never do:**
- Expose internal ids in public URLs.
- Add `'unsafe-eval'` to the CSP, or enable Topcoat's `topcoat-runtime` feature (its `$(...)` expressions compile via `new Function` in the browser).
- Skip or weaken CSRF verification, or read multipart file bytes before the token is verified.
- Render user-supplied HTML without escaping (`view!` escapes by default; avoid raw HTML helpers for user data).
- Log capability URLs, passwords, tokens, or secrets.
- Store secrets in code: use env vars.

## Environment Variables

Required in production:
```
SECRET_KEY_BASE                              # signs session cookies (keep the Rails value when upgrading)
HOST                                         # e.g., frankmega.example.com
WEBAUTHN_ORIGIN                              # e.g., https://frankmega.example.com
WEBAUTHN_RP_ID                               # e.g., frankmega.example.com
ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY         # decrypt stored TOTP secrets (keep the Rails values)
ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY
ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT
SETUP_TOKEN                                  # first-run /setup
STORAGE_PATH                                 # /rails/storage/uploads in the image
SMTP_ADDRESS, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD   # optional
```
See `src/config.rs` for optional tuning variables (rate limits, quotas, TTLs, `MAX_REQUEST_BODY`, `APP_LOCALE`, `FORCE_SSL`).

## Pre-Commit Checklist

1. `cargo fmt --check && topcoat fmt --check`
2. `cargo clippy --all-targets -- -D warnings`: zero warnings (pedantic)
3. `cargo test`: all pass
4. `topcoat l10n check`: zero errors; new keys exist in both locales
5. `cargo audit`: no vulnerable crates
6. New routes have integration tests covering auth, the happy path, and error cases
7. Views use the theme tokens, not raw colors (Rails-parity badge colors excepted)
8. No secrets in code
