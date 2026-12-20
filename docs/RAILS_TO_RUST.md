# Rails to Rust Migration & Crate Mapping Guide

FrankMega started as a **Ruby on Rails 8.1** application (`v1.0.2`), was first rewritten in **Rust + [Topcoat](https://crates.io/crates/topcoat) 0.12** as a byte-compatible drop-in container (`v2.0.0`), and was then refactored into **idiomatic, crate-backed Rust** (`v2.1`) once 1:1 Rails wire/cookie/schema compatibility was no longer required.

This document serves both as FrankMega's architectural record and as a **reusable reference guide for migrating a Rails application to Rust** without reinventing the wheel.

---

## 1. Strategic Lesson: Wire-Compatibility vs. Feature-Parity

Migrating a live Rails app to Rust typically faces a fork in the road:

1. **1:1 Wire-Compatible Cutover (`v2.0.0`):** The Rust binary reads and writes the exact same SQLite schema (including `active_storage_*`, `schema_migrations`, `ar_internal_metadata`), verifies Rails PBKDF2-HMAC-SHA1 signed cookies, decrypts `ActiveRecord::Encryption` zlib + AES-256-GCM JSON envelopes, and rehydrates `webauthn-ruby` raw COSE CBOR blobs.
   - **Pros:** Zero-downtime container swap and instant rollback to the Ruby image on the same volume; existing user sessions and 2FA credentials stay active across cutover.
   - **Cons:** Codebase size exploded to **26,104 raw lines of Rust** (~3.5× the Rails app). Thousands of lines existed solely to emulate Rails internal wire formats, pulling in 10 low-level cryptographic and binary-parsing crates (`pbkdf2`, `hmac`, `sha1`, `md-5`, `flate2`, `aes-gcm`, `infer`, `ipnet`, `webauthn-rs-core`, `webauthn-rs-proto`) plus `WebauthnCore::new_unsafe_experts_only`.

2. **1:1 Feature-Parity Idiomatic Rust (`v2.1`):** Same routes, HTML/CSS/JS behavior, validations, security posture, and test coverage—but replacing Rails wire-format shims and hand-rolled utilities with standard Rust crates, Topcoat built-ins (`topcoat::session`, `topcoat::router::OriginPolicy`, `topcoat::cookie::cookie_store`, `topcoat::router::content::Form`), and a normalized SQLite schema.
   - **Result:** Removed **9,038 lines** of hand-rolled subsystems, framework shims, and redundant unit tests (**-6,639 raw Rust lines / -25.4%**, from `26,104` down to `19,465`), deleted 3 compatibility modules outright (`rails_verifier.rs`, `webauthn_compat.rs`, `active_storage.rs`), shrank `session_csrf.rs` from `1,262` lines to `468` lines by leaning on Topcoat's built-in session/cookie/origin stack, collapsed the SQLite schema from **12 tables to 7 tables**, and dropped all 10 low-level compatibility crates plus `indexmap`.

### Recommendation for Your Next Rails-to-Rust Migration

- **If users can re-authenticate at cutover** (or you are building a greenfield v2): **Never port Rails wire formats.** Target feature parity from day one using the crate table in Section 2.
- **If zero-logout cutover is mandatory:** Treat wire-compatibility readers (cookie verifier, `ActiveRecord::Encryption` reader, Active Storage table joins) as **temporary migration shims**, re-encrypting/migrating rows lazily or on boot, and delete the shims in the very next release.

---

## 2. Master Rails-to-Rust Library Mapping

Every Rails built-in subsystem or common Ruby gem used in a full-stack web app maps cleanly to either a **Topcoat** feature or a mature open-source Rust crate.

### A. HTTP Server, Routing, Middleware & Real-Time

| Rails / Ruby Subsystem | Rust Crate / Topcoat Feature | FrankMega Location | Notes for Migrators |
|---|---|---|---|
| **Puma + Thruster** (HTTP server, gzip/zstd compression, static assets) | `topcoat` (`serve`, `compression`, `asset`, `fs`) on `tokio` / `hyper` | [main.rs](src/main.rs), [lib.rs](src/lib.rs) | Single static binary; bind with `topcoat::serve` when you need explicit `BIND_ADDR:PORT` separation from your public `HOST` domain. |
| **ActionDispatch::Routing** (`config/routes.rb`) | `topcoat` (`router`, `discover`, `#[route(METHOD "/path")]`) | [routes.rs](src/routes.rs), `src/routes/*.rs` | Compile-time route macros and `path_param!(name)` accessors. |
| **ActionDispatch::RemoteIp** (trusted proxy `X-Forwarded-For` stripping) | `topcoat::router::TrustedProxies` + `request::client_ip(cx)` | [lib.rs](src/lib.rs), [host_and_ssl.rs](src/middleware/host_and_ssl.rs) | Pass Cloudflare/load-balancer CIDRs to `RouterBuilder::trusted_proxies(...)` instead of parsing `X-Forwarded-For` headers manually. |
| **ActionDispatch::SSL** (`config.force_ssl = true`, HSTS) | Custom thin `Layer` + `SecurityHeadersLayer` | [host_and_ssl.rs](src/middleware/host_and_ssl.rs), [security_headers.rs](src/middleware/security_headers.rs) | Enforces `Host` allowlist, HTTPS `301` redirect (except `/up` healthcheck), and `Strict-Transport-Security`. |
| **`secure_headers` / Rails CSP** (per-request script/style nonce) | `SecurityHeadersLayer` (`rand` 16-byte base64 nonce in `Cx`) | [security_headers.rs](src/middleware/security_headers.rs) | Strict `'nonce-...'` CSP with **no `'unsafe-eval'`** (keep Topcoat's `runtime` feature disabled). |
| **`allow_browser versions: :modern`** | [`woothee`](https://crates.io/crates/woothee) (`0.13`, **0 transitive deps**) | [browser_gate.rs](src/middleware/browser_gate.rs) | Parses Safari/Chrome/Firefox/Edge/Opera families and major versions reliably without fragile regexes or token-order bugs. |
| **`Rack::Attack`** (throttles, fail2ban / allow2ban) | [`governor`](https://crates.io/crates/governor) (`0.10`, `std` + `dashmap`) + [`moka`](https://crates.io/crates/moka) (`0.12`, `sync`) | [rate_limit.rs](src/middleware/rate_limit.rs) | Lock-free GCRA keyed rate limiters (`DefaultKeyedRateLimiter<String>`) with periodic `retain_recent()`, paired with a bounded TTL cache for IP bans. |
| **`Rails.cache.memory_store`** (bounded in-process TTL/LRU cache) | [`moka`](https://crates.io/crates/moka) (`0.12`, `features = ["sync"]` or `["future"]`) | [rate_limit.rs](src/middleware/rate_limit.rs) | Thread-safe `time_to_live` + `max_capacity` eviction; replaces manual `Mutex<HashMap<K, (V, Instant)>>` caches. |
| **Rails 8 `Authentication` (`Session` model + signed cookie)** | `topcoat::session` (`start`, `stop`, `token_hash`, `SessionLifetime`, `SessionTokenStore`) | [session_csrf.rs](src/middleware/session_csrf.rs), [sessions.rs](src/db/sessions.rs) | Issues a 32-byte CSPRNG bearer token in an `HttpOnly; SameSite=Lax` cookie (`frank_mega_session_token`) and stores only its URL-safe base64 SHA-256 `TokenHash` in `sessions.token_hash` (never raw session IDs or unhashed tokens). |
| **`cookies.encrypted` + Flash (`flash[:notice]`)** | `topcoat::cookie` (`cookie_store`, `private_cookies`, `Key`) | [session_csrf.rs](src/middleware/session_csrf.rs) | Encrypted `PrivateJar`-backed ephemeral session store (`_frank_mega_session`) holds one-hop flash messages and short-lived 2FA step-up state without extra SQLite writes. |
| **CSRF protection + `Rack::MethodOverride` (`_method`)** | `topcoat::router::OriginPolicy` + native `POST` routes | [lib.rs](src/lib.rs), [routes.rs](src/routes.rs) | Built into Topcoat's router entry before any layer runs: verifies W3C Fetch Metadata (`Sec-Fetch-Site`) + `Origin` against allowed hosts (`403 Forbidden` on cross-site state changes). Paired with `SameSite=Lax` cookies and modern `BrowserGate`, this eliminates hidden `authenticity_token` inputs, JS `X-CSRF-Token` headers, multipart CSRF field-order buffering, and `_method=delete\|patch` body rewriting. |
| **`params` (`application/x-www-form-urlencoded`)** | `topcoat::router::content::Form` | [session_csrf.rs](src/middleware/session_csrf.rs) | Typed `serde` form body extraction (`Form<T>::from_cx(cx).await`) with built-in body size limits and `400`/`415`/`422` handling. |
| **ActionCable / SolidCable + Turbo Streams** | `topcoat::sse` (`SseStream`, `Event`) + browser `EventSource` | [notifications.rs](src/routes/notifications.rs), [notifications.rs](src/services/notifications.rs) | For server-to-client live UI updates (cards, toasts, force-disconnect on ban), SSE over HTTP/2 replaces WebSockets + Cable tables cleanly. |
| **SolidQueue recurring jobs** (`config/recurring.yml`) | `tokio::time::interval` background tasks | [jobs.rs](src/jobs.rs) | Runs in-process inside the same Tokio runtime—no separate worker container or job queue tables required for periodic cleanup. |

### B. Views, Assets, Localization & Formatting Helpers

| Rails / Ruby Subsystem | Rust Crate / Topcoat Feature | FrankMega Location | Notes for Migrators |
|---|---|---|---|
| **ActionView ERB + ViewComponent + Layouts** | `topcoat` (`view` macro + `#[component]`) | `src/ui/*.rs`, `src/routes/*.rs` | Compile-time typed HTML templates with automatic context-aware HTML/attribute escaping and `topcoat fmt` formatting. |
| **Propshaft + `tailwindcss-rails`** | `topcoat` (`tailwind` in `build.rs` + `asset!` + `topcoat asset bundle`) | [build.rs](build.rs), [ui.rs](src/ui.rs) | Compiles Tailwind v4 CSS and fingerprints JS/CSS assets with content hashes in `manifest.toml`. |
| **Rails I18n (`config/locales/*.yml`)** | `topcoat` (`l10n`, `l10n-fluent`, `t!` macro, `topcoat l10n check`) | `l10n/en.ftl`, `l10n/pt-BR.ftl`, [i18n.rs](src/i18n.rs) | Project Fluent (`.ftl`) supports plural selectors and named arguments; `topcoat l10n check` catches missing or unused keys in CI. |
| **`number_to_human_size`** | [`humansize`](https://crates.io/crates/humansize) (`2.1`, **0 transitive deps**) | [i18n.rs](src/i18n.rs) | `format_size(bytes, WINDOWS)` formats base-1024 byte sizes (`B`, `kB`, `MB`, `GB`, `TB`); supports locale decimal separators. |
| **`time_ago_in_words`** | [`timeago`](https://crates.io/crates/timeago) (`0.6`, `default-features = false, features = ["translations"]`, **0 transitive deps**) | [i18n.rs](src/i18n.rs) | Built-in natural-language relative durations across dozens of languages (including `English` and `Portuguese`). |
| **`I18n.transliterate`** (ASCII fallback filenames) | [`deunicode`](https://crates.io/crates/deunicode) (`1.6`, **0 transitive deps**) | [downloads.rs](src/routes/downloads.rs) | Transliterates full Unicode (Latin diacritics, Cyrillic, CJK, symbols) to ASCII for RFC 6266 `Content-Disposition` fallbacks. |
| **`I18n.l(time, format: ...)` / `strftime`** | [`jiff`](https://crates.io/crates/jiff) (`1`, `Timestamp::strftime`) + `topcoat` (`l10n-datetime`) | [timestamp.rs](src/db/timestamp.rs) | Modern timezone- and calendar-safe Rust date/time library replacing `Time.zone` / `ActiveSupport::TimeWithZone`. |

### C. Database, File Storage & Uploads

| Rails / Ruby Subsystem | Rust Crate / Topcoat Feature | FrankMega Location | Notes for Migrators |
|---|---|---|---|
| **ActiveRecord + SQLite3** | [`sqlx`](https://crates.io/crates/sqlx) (`0.9`, `runtime-tokio`, `sqlite`) | [db.rs](src/db.rs), `src/db/*.rs` | Async connection pool with WAL mode, `busy_timeout`, `foreign_keys = ON`, and explicit `BEGIN IMMEDIATE` write transactions for race-sensitive checks. |
| **ActiveRecord Migrations + `dependent: :destroy`** | Idempotent DDL + SQLite `ON DELETE CASCADE` / `ON DELETE SET NULL` | [schema.rs](src/db/schema.rs), [users.rs](src/db/users.rs) | Putting `ON DELETE CASCADE` in SQLite foreign keys replaces multi-query ActiveRecord `dependent: :destroy` chains with a single `DELETE FROM users`. |
| **Active Storage (`has_one_attached :file`)** | Direct `storage_key` column on domain table + sharded disk helper | [shared_files.rs](src/db/shared_files.rs), [storage_disk.rs](src/services/storage_disk.rs) | Unless you need polymorphic attachments across many models, store `storage_key` + `filename` + `content_type` + `byte_size` directly on the owning table instead of porting Active Storage's 3 polymorphic tables (`blobs`, `attachments`, `variant_records`). |
| **Active Storage Disk atomic tempfiles** | [`tempfile`](https://crates.io/crates/tempfile) (`3`, `NamedTempFile::new_in` + `.persist()`) | [storage_disk.rs](src/services/storage_disk.rs) | Streams upload bytes into a temp file on the target filesystem (`tokio::io::copy`), flushes, and atomically renames (`persist`) into `<root>/<k[0..2]>/<k[2..4]>/<key>`, auto-cleaning partial files on error/cancellation. |
| **`Marcel` (magic-byte + extension MIME sniffing)** | [`file-format`](https://crates.io/crates/file-format) (`0.29`, `features = ["reader"]`, **0 transitive deps**) + [`mime_guess`](https://crates.io/crates/mime_guess) (`2`) | [mime_sniffer.rs](src/services/mime_sniffer.rs) | Detects hundreds of binary, archive, Office/OOXML, OpenDocument, audio/ID3v2, and media formats without hand-rolling ZIP/CFB parsers. **Security tip:** keep a 35-line HTML/SVG/script prefix guard so polyglot uploads disguised as `.txt` cannot sniff as `text/plain` and trigger browser XSS. |
| **`ActiveStorage::Filename#sanitized` / CarrierWave sanitization** | [`sanitize-filename`](https://crates.io/crates/sanitize-filename) (`0.6`) + `mime_guess` | [filename_sanitizer.rs](src/services/filename_sanitizer.rs) | Strips path traversal, NUL/control chars, Windows reserved names (`CON`, `AUX`, `NUL`, `COM1`..`LPT9`), and illegal characters; pair with UTF-8 length truncation and canonical MIME extension fallback. |
| **Streaming Multipart Uploads & `send_file` HTTP `Range`** | `topcoat::multipart` + [`tokio-util`](https://crates.io/crates/tokio-util) (`ReaderStream`) | [uploads.rs](src/routes/uploads.rs), [downloads.rs](src/routes/downloads.rs) | Streams multi-hundred-MB uploads and `206 Partial Content` downloads in 64 KiB chunks under 20 MiB RSS. |

### D. Authentication, Cryptography & Passkeys

| Rails / Ruby Subsystem | Rust Crate / Topcoat Feature | FrankMega Location | Notes for Migrators |
|---|---|---|---|
| **`has_secure_password`** | [`bcrypt`](https://crates.io/crates/bcrypt) (`0.19`) | [passwords.rs](src/crypto/passwords.rs) | Hash and verify inside `tokio::task::spawn_blocking` so 100 ms bcrypt work never blocks async worker threads; pre-compute a dummy hash at startup for constant-time unknown-user login rejection. |
| **`generates_token_for :password_reset`** | [`jsonwebtoken`](https://crates.io/crates/jsonwebtoken) (`12`, `default-features = false, features = ["aws_lc_rs"]`) | [reset_tokens.rs](src/crypto/reset_tokens.rs) | Stateless expiring HS256 JWT carrying `sub` (`user_id`), `exp` (15 min), and a prefix of the current `password_digest` (`pfg`) so tokens auto-invalidate the instant the password changes—identical semantics to Rails 7.1+ `generates_token_for` without custom `MessageVerifier` framing. |
| **`ActiveRecord::Encryption` (`encrypts :otp_secret`)** | [`fernet`](https://crates.io/crates/fernet) (`0.2`, `default-features = false, features = ["rustcrypto"]`) | [ar_encryption.rs](src/crypto/ar_encryption.rs) | Audited authenticated symmetric token format (AES-128-CBC + HMAC-SHA256 + timestamp + IV) using pure-Rust `RustCrypto`, replacing 385 lines of Rails PBKDF2/zlib/AES-GCM JSON envelope code. |
| **`rotp` + `rqrcode` (TOTP 2FA & QR SVG)** | [`totp-rs`](https://crates.io/crates/totp-rs) (`6`, `features = ["otpauth", "gen_secret"]`) + [`qrcode`](https://crates.io/crates/qrcode) (`0.15`, `svg`) | [totp.rs](src/crypto/totp.rs) | `totp_rs::Secret` handles CSPRNG secret generation, RFC 4648 Base32 encoding/decoding, and `otpauth://` URL generation natively. |
| **`webauthn-ruby` (Passkeys / Conditional UI)** | [`webauthn-rs`](https://crates.io/crates/webauthn-rs) (`0.6`, `features = ["conditional-ui", "danger-allow-state-serialisation"]`) | [webauthn.rs](src/services/webauthn.rs) | Use the high-level safe `Webauthn` struct (`start_passkey_registration`, `finish_passkey_registration`, `start_discoverable_authentication`) and store `serde_json::to_string(&passkey)` in SQLite. Do **not** use `danger-credential-internals` unless migrating legacy `webauthn-ruby` raw COSE CBOR blobs. |
| **`SecureRandom.urlsafe_base64` + `secure_compare`** | [`rand`](https://crates.io/crates/rand) (`0.10`) + [`base64`](https://crates.io/crates/base64) (`0.23`, `URL_SAFE_NO_PAD`) + [`subtle`](https://crates.io/crates/subtle) (`2.6`, `ConstantTimeEq`) | [tokens.rs](src/crypto/tokens.rs) | Capability URL hashes (`download_hash`, invitation `code`) and constant-time setup-token comparison. |

### E. Mail, Validation, Configuration & Logging

| Rails / Ruby Subsystem | Rust Crate / Topcoat Feature | FrankMega Location | Notes for Migrators |
|---|---|---|---|
| **ActionMailer + `deliver_later`** | `topcoat::mail` (`mail`, `mail-smtp`, backed by `lettre`) + `tokio::spawn` | [mailer.rs](src/services/mailer.rs) | Supports `MemoryTransport` in tests/dev, STARTTLS / implicit TLS SMTP in production, and `view!` HTML email templates. |
| **`URI::MailTo::EMAIL_REGEXP`** | [`email_address`](https://crates.io/crates/email_address) (`0.2`, `default-features = false`) | [users.rs](src/db/users.rs) | Already in the dependency tree via `lettre`; pair `EmailAddress::is_valid` with an ASCII bare-address guard (`!contains(['<', '>', '"', '[', ']'])`) to reject display-name headers and IP literals in signup forms. |
| **`ENV.fetch` / `Rails.application.credentials`** | [`envy`](https://crates.io/crates/envy) (`0.4`, **0 extra deps beyond `serde`**) | [config.rs](src/config.rs) | Deserializes environment variables directly into a typed `#[derive(Deserialize)]` struct (`u16`, `u64`, `usize`, `IpAddr`, `PathBuf`), replacing hundreds of lines of manual `env::var(...).parse()` boilerplate. |
| **`Rails.logger` + `config.filter_parameters`** | [`tracing`](https://crates.io/crates/tracing) + [`tracing-subscriber`](https://crates.io/crates/tracing-subscriber) (`env-filter`, `fmt`) | [redacted_log.rs](src/middleware/redacted_log.rs) | Structured request/job logging; use an outer middleware layer to redact capability URLs (`/d/:hash`, `/register/:code`, `/passwords/:token`) so bearer links never enter container logs. |

---

## 3. Dependency Hygiene Rules Learned Along the Way

When adding crates during a Rails-to-Rust migration, run `cargo info <crate>` and `cargo audit` on **every** addition:

1. **Check default feature flags before adding a crate:**
   - `timeago` enables `chrono` and `isolang` by default (`chrono` triggers `RUSTSEC-2026-0543` unmaintained advisory warnings in `cargo audit`). Setting `default-features = false, features = ["translations"]` gives **zero transitive dependencies**.
   - `fernet` enables C `openssl` (`openssl-sys`) by default. Setting `default-features = false, features = ["rustcrypto"]` keeps the build 100% pure Rust and cross-/container-compile friendly.
   - `jsonwebtoken` v12 supports pluggable crypto backends; setting `default-features = false, features = ["aws_lc_rs"]` reuses the `aws-lc-rs` backend already compiled for `rustls`/Topcoat instead of pulling a second crypto stack.
2. **Favor zero-transitive-dependency utility crates:** `humansize`, `deunicode`, `file-format` (even with `features = ["reader"]`), `woothee`, and `envy` each added **0 transitive crates** to `Cargo.lock` while deleting ~1,400 lines of bespoke code.
3. **Reuse crates already present in `Cargo.lock`:** `email_address` (via `lettre`/`topcoat-mail`) and `tempfile` were already compiled in `Cargo.lock`, costing zero extra compile time when promoted to direct dependencies.
4. **Understand what still belongs in your application code:** Even with the best crates, Rust does not hide templates, SQL queries, or domain validation message ordering behind runtime reflection. Expect **HTML `view!` components** (~3,500 LOC) and **explicit `sqlx` queries + domain validations** (~2,800 LOC) to form the bulk of an idiomatic Rust web app—and unlike hand-rolled crypto or parsers, that code is straightforward, compile-time checked domain logic.

---

## 4. Three-Way Comparison: Rails v1.0.2 vs. Rust v2.0.0 vs. Idiomatic Rust v2.1

### Codebase, Schema & Dependency Metrics

| Metric | Rails `v1.0.2` | Rust `v2.0.0` (1:1 Rails Wire-Compat) | Rust `v2.1` (Idiomatic Crate-Backed) | `v2.0.0` → `v2.1` Delta |
|---|---|---|---|---|
| **Application code (non-blank/non-comment)** | ~4,016 lines (2,233 Ruby + 1,329 ERB + 454 JS) + 852 YAML | 14,604 lines (13,975 Rust + 629 JS) | **12,319 lines** (11,698 Rust + 621 JS) | **-2,285 lines (-16.3% Rust prod code)** |
| **Test code (non-blank/non-comment)** | 2,036 lines | 8,764 lines (5,192 unit + 3,572 integration) | **5,458 lines** (1,916 unit + 3,542 integration) | **-3,306 lines** (shim & duplicated unit tests removed; full integration suite kept) |
| **Total raw Rust lines (`src/` + `tests/`)** | — | 26,104 lines (64 `.rs` files) | **19,465 lines** (62 `.rs` files) | **-6,639 raw Rust lines (-25.4%)** |
| **SQLite tables** | 12 (incl. 3 Active Storage + 2 Rails meta tables) | 12 (byte-identical to Rails) | **7** (`users`, `sessions`, `webauthn_credentials`, `invitations`, `shared_files`, `allowed_mime_types`, `bans`) | **-5 Rails framework tables** |
| **Low-level compat crates / unsafe WebAuthn APIs** | — | 10 crates + `WebauthnCore::new_unsafe_experts_only` | **0** | **All 10 compat crates & unsafe internals removed** |
| **Direct dependencies** | 25 gems (~150 in `Gemfile.lock`) | 30 crates (479 in `Cargo.lock`) | **38 crates** (500 in `Cargo.lock`) | +13 focused high-level crates, -5 low-level/redundant direct crates |

### Container & Runtime Performance (Isolated Host Benchmark)

| Metric | Rails `v1.0.2` | Rust / Topcoat | Improvement |
|---|---|---|---|
| Container image size | 689 MiB (11 layers) | 100 MiB (5 layers) | **6.9× smaller** |
| Cold boot (empty volume → `/up` 200) | 2,864 ms | 253 ms | **11× faster** |
| Warm boot | 2,394 ms | 158 ms | **15× faster** |
| Idle memory (cgroup RSS) | 120 MiB | 5 MiB | **24× less** |
| Peak memory after load & 600 MB stream | 215 MiB | ≤ 40 MiB (< 20 MiB for 600 MB stream) | **5.4× less** |
| `GET /up`, sequential | 672 req/s (p50 0.73 ms) | 4,898 req/s (p50 0.18 ms) | **7.3×** |
| Login page, 16 concurrent | 747 req/s (p99 58.8 ms) | 4,967 req/s (p99 6.0 ms) | **6.6×** |
| Logged-in dashboard, 16 concurrent | 371 req/s (p50 37.7 ms) | 4,023 req/s (p50 3.7 ms) | **10.8×** |
| 1 MiB upload → landing page → download | 17 cycles/s (p99 302 ms) | 88 cycles/s (p99 13.8 ms) | **5.2×** |

---

## 5. Upgrading Existing Installs to Idiomatic `v2.1`

If upgrading an existing `v1.0.2` or `v2.0.0` SQLite volume to `v2.1`:

1. **Back up `production.sqlite3` and `/rails/storage/uploads`** before upgrading (schema changes in `v2.1` are one-way).
2. **Automatic SQLite Schema Migration on Boot:** `schema::bootstrap` ([schema.rs](src/db/schema.rs)) automatically adds `sessions.token_hash` on pre-existing `sessions` tables (`upgrade_existing_table_columns`), detects legacy `active_storage_attachments` / `active_storage_blobs` tables, adds `shared_files.storage_key`, copies every file's sharded disk key across in-place, drops the 5 legacy Rails tables (`active_storage_variant_records`, `active_storage_attachments`, `active_storage_blobs`, `schema_migrations`, `ar_internal_metadata`), and leaves all sharded blob files on disk untouched (`<storage>/<key[0..2]>/<key[2..4]>/<key>`).
3. **Cookie & 2FA Format Reset:**
   - Persistent logins now use `topcoat::session` (`frank_mega_session_token` cookie hashed with SHA-256 into `sessions.token_hash`), ephemeral flash/2FA step-up state uses Topcoat's encrypted `cookie_store` (`_frank_mega_session`), and password-reset emails use HS256 JWTs (`jsonwebtoken`), so active browser sessions are logged out once on deploy and users sign back in with their existing `bcrypt` passwords.
   - `users.otp_secret` now uses `fernet` tokens and `webauthn_credentials.public_key` now stores `webauthn-rs` `Passkey` JSON. Any user with legacy Rails-encrypted 2FA or legacy `webauthn-ruby` COSE credentials should re-enroll TOTP/passkeys after upgrade.
4. **Simplified Environment Variables:**
   - `RAILS_MASTER_KEY` and `ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY` are removed (ignored if still present in `.env` / `docker-compose.yml`).
   - `ENCRYPTION_PRIMARY_KEY` / `ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY` and `ENCRYPTION_KEY_DERIVATION_SALT` / `ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT` are now **optional** in production (defaulting to `SECRET_KEY_BASE` derivation when omitted, while still honored if provided).
