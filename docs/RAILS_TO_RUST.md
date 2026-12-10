# From Rails to Rust: FrankMega v1 vs v2

FrankMega v1.x was a Rails 8.1 app. v2.0.0 is a rewrite in Rust on the [Topcoat](https://crates.io/crates/topcoat) web framework. This document records what changed, what deliberately did not, and how the two versions compare.

## Goal: a drop-in replacement

The rewrite had one hard constraint: an existing install must upgrade by swapping the container image, with no migration step and no user-visible change. Everything below stays compatible:

| Compatibility surface | How the Rust version matches it |
|---|---|
| SQLite schema | Same tables, columns and indexes, including `schema_migrations` and `ar_internal_metadata` (`src/db/schema.rs`). |
| Uploaded files | Active Storage layout: `<storage>/<key[0..2]>/<key[2..4]>/<key>`, 28-char base36 keys, base64 MD5 checksums. |
| Logged-in sessions | Rails signed cookies are verified and issued with the same `SECRET_KEY_BASE` key derivation (`src/crypto/rails_verifier.rs`). |
| 2FA secrets | `otp_secret` is decrypted and encrypted with ActiveRecord Encryption's AES-256-GCM envelope and key derivation (`src/crypto/ar_encryption.rs`). |
| Passwords | bcrypt digests (`has_secure_password`) verify unchanged. |
| Passkeys | Stored WebAuthn credentials are rehydrated from the Rails `webauthn-ruby` format. |
| Container contract | Same env vars, UID/GID 1000, port 80, `/rails/storage` and `/rails/storage/uploads` volumes. |
| Behaviour | Routes, status codes, redirects, flash messages, validation messages (in order), and the HTML/CSS markup. |

This was verified with a live cutover test before release. A v1.0.2 container creates an admin, uploads a file, creates an invitation and enables TOTP. Then the v2 image starts on the same volume. The Rails session cookie stays logged in, the password and TOTP login works against the Rails-encrypted secret, the file downloads byte-identical, and the invitation is listed. Production was upgraded the same way on 2026-12-10.

## Architecture mapping

| Concern | Rails v1 | Rust v2 |
|---|---|---|
| Web framework | Rails 8.1, Puma, Thruster | Topcoat 0.12 router on tokio/hyper; one binary |
| Views | ERB + Turbo + Stimulus | Topcoat `view!` components (server-rendered HTML) + one vanilla `frontend/js/app.js` |
| CSS | tailwindcss-rails | Tailwind v4 CLI run by `build.rs`, bundled with hashed filenames |
| Database access | ActiveRecord | sqlx with hand-written SQL (`src/db/*.rs`) |
| Background jobs | Solid Queue recurring jobs | tokio interval tasks in the same process (`src/jobs.rs`) |
| Real-time notifications | Turbo Streams over Action Cable (Solid Cable) | Server-sent events (`GET /notifications/stream`) |
| Rate limiting and IP bans | Rack::Attack + `Ban` model | `RateLimitLayer` with in-memory counters + the same `bans` table |
| Security headers / CSP | `secure_headers` gem | `SecurityHeadersLayer` (strict nonce CSP, no `unsafe-eval`) |
| CSRF, sessions, flash | Rails built-ins | `SessionCsrfLayer` (Rails-compatible cookies and tokens) |
| File type detection | Marcel | `src/services/mime_sniffer.rs` (content sniffing first, extension as fallback) |
| i18n | `config/locales/*.yml` | Fluent files `l10n/en.ftl`, `l10n/pt-BR.ftl` |
| Mail | Action Mailer | Topcoat mail (lettre) |
| Tests | Minitest + FactoryBot | Rust unit tests + integration tests driving the full router |

The request pipeline is a fixed stack of layers, outermost first: `RedactedLog` → `HostAndSsl` → `RateLimit` → `BrowserGate` → `SecurityHeaders` → `SessionCsrf` → routes.

## Measured results

The benchmark (`bench_container.py`) runs each image in an isolated container on the same host.

| Metric | Rails v1.0.2 | Rust v2.0.0 | Change |
|---|---|---|---|
| Image size | 689 MiB (11 layers) | 100 MiB (5 layers) | 6.9× smaller |
| Cold boot (empty volume → `/up` 200) | 2,864 ms | 253 ms | 11× faster |
| Warm boot | 2,394 ms | 158 ms | 15× faster |
| Idle memory (cgroup) | 120 MiB | 5 MiB | 24× less |
| Peak memory after the load run | 215 MiB | 40 MiB | 5.4× less |
| `GET /up`, sequential | 672 req/s, p50 0.73 ms | 4,898 req/s, p50 0.18 ms | 7.3× |
| Login page, 16 concurrent | 747 req/s, p99 58.8 ms | 4,967 req/s, p99 6.0 ms | 6.6× |
| Logged-in dashboard, sequential | 278 req/s, p50 2.7 ms | 1,906 req/s, p50 0.50 ms | 6.9× |
| Logged-in dashboard, 16 concurrent | 371 req/s, p50 37.7 ms | 4,023 req/s, p50 3.7 ms | 10.8× |
| 1 MiB upload → landing page → download | 17 cycles/s, p99 302 ms | 88 cycles/s, p99 13.8 ms | 5.2× |

Large uploads are streamed straight to disk in both directions. A 600 MB upload and download kept the Rust process under 20 MB of resident memory.

## Code and tests

| | Rails v1.0.2 | Rust v2.0.0 |
|---|---|---|
| Application code | ~4,000 lines (2,233 Ruby + 1,329 ERB + 454 JS), plus 852 lines of YAML config | ~14,600 lines (13,995 Rust + 629 JS) |
| Test code | 2,036 lines | 8,761 lines (5,177 unit + 3,584 integration) |
| Tests | 248 | 254 (217 unit + 37 integration) |
| Line coverage | 92.73% | 95.18% (`cargo llvm-cov`) |
| Direct dependencies | 25 gems (~150 in the lockfile) | 30 crates (~480 in the lockfile) |

The Rust codebase is about 3.5× larger. Most of the difference is code that Rails supplied for free and that had to be reimplemented byte-compatibly: signed-cookie verification, ActiveRecord Encryption, session/flash/CSRF handling, multipart parsing limits, rate limiting, file type sniffing, `number_to_human_size`-style formatting, and the WebAuthn credential format. The Rust crate graph is also larger, though it compiles to one static binary with no runtime interpreter.

## Bugs found during the rewrite

Porting every behaviour exactly, and testing it more thoroughly, surfaced problems in both versions:

- **Expired files were not being purged in production.** The Rails recurring cleanup job was not running inside the container. On its first boot v2 removed 24 files that had expired between September and November 2026. v2 runs cleanup in-process every 15 minutes.
- **Filenames like `oké.txt` crashed the upload request** in an early v2 build (a byte-slicing bug in the Windows reserved-name check). Found by the coverage work, fixed before release.
- **Missing CSS/JS bundle.** The first v2 image would have served pages with no stylesheet and no JavaScript. The cutover test caught it. The image now ships the bundle, and the server logs an error if it is ever missing.
- **Vulnerable bundled SQLite** (RUSTSEC-2026-0459) in the first v2 dependency set. Flagged by `cargo audit` in CI and fixed before deploy by moving to sqlx 0.9.

## Trade-offs

What v2 gains:
- An order of magnitude less memory and much faster boot, which matters on a small home server.
- A single binary with no Ruby, gems or JS build step at runtime, and a smaller image and attack surface.
- Compile-time checking of routes, templates and translation keys (`topcoat l10n check` fails on missing or unused keys).

What v2 costs:
- More code to own, because framework features had to be written by hand.
- Slower builds: a clean release build takes minutes, versus seconds for a Rails image rebuild with cached gems.
- Less familiar to contributors who know Rails conventions. `CLAUDE.md` documents the new layout and conventions.

## Upgrading an existing install

1. Back up `production.sqlite3` (the schema is unchanged, but back up anyway).
2. Keep `SECRET_KEY_BASE` and the three `ACTIVE_RECORD_ENCRYPTION_*` values exactly as they were. Changing them logs everyone out and makes stored 2FA secrets unreadable.
3. `RAILS_MASTER_KEY` is no longer used and can be removed.
4. Point the compose file at `akitaonrails/frankmega:v2.0.0` and restart.

To roll back, point the compose file back at the v1.0.2 image. v2 does not change the schema, so the same database works with either version.
