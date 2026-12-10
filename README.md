# FrankMega

Self-hosted, security-hardened file sharing service designed for sharing files with family and friends. Upload a file, get a time-limited download link with a counter, share it. Files auto-expire after a configurable TTL (max 24h) or when the download limit is reached.

Not intended for public-facing or large-scale deployments — the primary use case is a personal home server behind a Cloudflare Tunnel, where you control who gets an account via invite-only registration.

Built with Rust and the [Topcoat](https://crates.io/crates/topcoat) web framework, SQLite3, and Tailwind CSS: a single static binary in a small container. Zero external services required — no Redis, no Postgres, no S3.

> FrankMega started as a Rails 8.1 app (up to v1.0.2). v2 is a Rust rewrite and a drop-in replacement: it reads the same SQLite database, upload directory, session cookies, encrypted 2FA secrets, and passkeys, so an existing install upgrades by swapping the image.

Compared with the Rails version on the same host, v2 has a 100 MiB image (was 689 MiB), boots in 0.25 s (was 2.9 s), idles at 5 MiB of memory (was 120 MiB), and serves the logged-in dashboard about 10× faster under concurrency. See [docs/RAILS_TO_RUST.md](docs/RAILS_TO_RUST.md) for the full comparison, the architecture mapping, and the upgrade notes.

![Upload screen](docs/upload_screen.png)

## Features

- **Time-limited sharing** — configurable TTL (1–24h) and download counter (1–100)
- **Two-step downloads** — public landing page shows file info before consuming a download
- **Invite-only registration** — first user becomes admin, everyone else needs an invitation code
- **Passkey / WebAuthn support** — passwordless login via hardware keys or platform authenticators
- **TOTP 2FA** — optional authenticator app verification with QR code setup
- **Admin panel** — manage users, invitations, files, and allowed MIME types
- **Upload validation** — client-side file size, quota, and filename checks before upload; server-side filename sanitization strips traversal paths, control characters, and Windows reserved names
- **Chunked large uploads** — large files are split into Cloudflare-friendly chunks in the browser, then merged server-side into a normal stored file
- **Aggressive rate limiting** — request throttles + automatic IP banning on suspicious behavior
- **Cloudflare-aware** — trusts Cloudflare proxy IPs so rate limits and bans apply to the real client IP
- **Dark mode** — toggle with system preference fallback
- **QR codes** — generated for every download link
- **Real-time notifications** — server-sent events notify uploaders when their files are downloaded
- **Auto-cleanup** — background tasks purge expired files every 15 minutes and expired bans hourly

## Production Deployment (Docker Compose + Cloudflare Tunnel)

The recommended setup runs FrankMega behind a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) — no open ports, no self-managed TLS certificates, and Cloudflare's edge protections in front of your home server. This is an intentional part of the security model: the origin should stay private, and public traffic should arrive through Cloudflare. The included `docker-compose.yml` runs both the app and the `cloudflared` connector as a sidecar.

Cloudflare plans impose a maximum request body size, commonly 100 MB on Free/Pro zones. FrankMega keeps the Cloudflare protection layer in place by chunking large uploads in the browser. Each chunk is posted below the proxy limit, stored temporarily on the server, and then merged into a normal stored file after every chunk arrives. The final file still follows the app's usual quota, MIME type, expiration, and download-count rules.

### 1. Create a Cloudflare Tunnel

1. In the [Cloudflare Zero Trust dashboard](https://one.dash.cloudflare.com/), go to **Networks > Tunnels** and create a new tunnel
2. Choose **Cloudflared** as the connector type
3. Copy the **tunnel token** (you'll need it for the `.env` file)
4. Add a public hostname rule:
   - **Subdomain:** `frankmega` (or your choice)
   - **Domain:** `yourdomain.com`
   - **Service:** `http://web:80` (this is the Docker internal hostname)
5. Under your domain's **SSL/TLS** settings, set encryption mode to **Full**

### 2. Generate secrets

```bash
# Secret key base
openssl rand -hex 64

# Encryption keys for 2FA secrets (run 3 times: primary, deterministic, salt)
openssl rand -hex 32

# First-run setup token
openssl rand -hex 32
```

### 3. Create a `.env` file

> **Upgrading from the Rails image:** keep your existing `SECRET_KEY_BASE` and `ACTIVE_RECORD_ENCRYPTION_*` values. They sign session cookies and decrypt stored 2FA secrets; changing them logs everyone out and breaks 2FA. `RAILS_MASTER_KEY` is no longer used and can be removed.

```env
SECRET_KEY_BASE=<generated above>
# Required to access /setup on a new installation; use the generated value above.
SETUP_TOKEN=<generated above>

# Must match the domain configured in the Cloudflare Tunnel
HOST=frankmega.yourdomain.com
WEBAUTHN_ORIGIN=https://frankmega.yourdomain.com
WEBAUTHN_RP_ID=frankmega.yourdomain.com

ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY=<first key>
ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY=<second key>
ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT=<third key>

# Cloudflare Tunnel token (from Zero Trust dashboard)
TUNNEL_TOKEN=<your tunnel token>

# SMTP (optional — omit or leave blank to disable email delivery)
SMTP_ADDRESS=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=you@gmail.com
SMTP_PASSWORD=your-app-password

# Optional limits (defaults shown)
SESSION_LIFETIME_HOURS=720
MAX_ACTIVE_FILES_PER_USER=1000
# Enforced by the server (~1.1 GiB); override only if needed.
MAX_REQUEST_BODY=1181116006

# Required when using docker-compose.prod.yml. Use the reviewed release image digest.
FRANKMEGA_IMAGE_DIGEST=sha256:<release digest>
```

> **WebAuthn:** The `HOST`, `WEBAUTHN_ORIGIN`, and `WEBAUTHN_RP_ID` must match the domain in your Cloudflare Tunnel. Passkey registration/authentication will fail silently if these don't match.

### 4. Start the stack

```bash
docker compose up -d
```

Or build from source instead of pulling from Docker Hub:

```bash
docker compose build
docker compose up -d
```

For production deployments using the pre-built image, supply its immutable digest:

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml up -d
```

The pre-built image is available at [`akitaonrails/frankmega`](https://hub.docker.com/r/akitaonrails/frankmega) on Docker Hub.

On first visit to `https://frankmega.yourdomain.com`, you'll be prompted to create the admin account.

Data is persisted in two Docker volumes: `uploads` (files) and `db_data` (the SQLite database, `production.sqlite3`). Leftover `production_cache`/`queue`/`cable` databases from the Rails version are no longer used.

The app automatically trusts [Cloudflare IP ranges](https://www.cloudflare.com/ips/) so that rate limiting and IP banning work against real client IPs, not Cloudflare's.

> **Local testing without Cloudflare:** The web container also exposes port 3100 for direct access (`http://localhost:3100`). Set `FORCE_SSL=false` in your `.env` if testing locally without TLS.

## Project Layout

```
src/
  main.rs, lib.rs      # entry point, AppState, router + security layer stack
  config.rs            # every environment variable and its defaults
  routes/              # one module per area (uploads, downloads, sessions, admin, ...)
  middleware/          # logging, host/SSL, rate limiting + bans, browser gate, headers, session/CSRF
  db/                  # SQLite queries and validations (schema in db/schema.rs)
  services/            # file storage, chunked uploads, MIME sniffing, filename sanitizer, mail, SSE hub, WebAuthn
  crypto/              # Rails-compatible cookies, ActiveRecord Encryption, passwords, TOTP, tokens
  jobs.rs              # recurring cleanup tasks
  ui.rs, ui/           # shared view components
frontend/              # app.js (all client-side behaviour) + Tailwind styles
l10n/                  # en and pt-BR translations (Fluent)
public/                # static error pages and icons (embedded in the binary)
tests/                 # integration tests against the full router
```

Requests pass through a fixed layer stack before reaching a route: request-log redaction, host/SSL enforcement, rate limiting and IP bans, browser gate, security headers (strict CSP), then session/CSRF. `CLAUDE.md` describes the conventions in more detail.

## Local Development

### Prerequisites

- Rust 1.99+ (`rustup`)
- [`topcoat-cli`](https://crates.io/crates/topcoat-cli) 0.12.1 for template formatting and translation checks: `cargo install topcoat-cli --version 0.12.1 --locked`

The Tailwind CLI is downloaded (checksum-verified) by `build.rs` on the first build.

### Setup

```bash
topcoat asset bundle # builds and writes the CSS/JS bundle to target/debug/assets
cargo run            # creates storage/development.sqlite3, seeds MIME types, serves on :3000
```

Re-run `topcoat asset bundle` after changing `frontend/` or any template classes; the server serves the bundle found next to its executable.

The schema and default MIME types are created automatically on startup. Visit `/setup` to create the admin account.

### Security settings in development

Rate limits are 10x more lenient and IP banning is disabled by default. Each setting can be overridden with an environment variable (see `src/config.rs`):

| Setting                     | Production | Development | Variable                    |
|-----------------------------|------------|-------------|-----------------------------|
| Rate limit multiplier       | 1x         | 10x         | `RATE_LIMIT_MULTIPLIER`     |
| Ban duration                | 1 hour     | 1 minute    | `BAN_DURATION_SECONDS`      |
| IP banning enabled          | yes        | no          | `ENABLE_BANNING`            |
| Invalid hash attempts limit | 3          | 10          | `MAX_INVALID_HASH_ATTEMPTS` |
| Minimum password length     | 12 chars   | 12 chars    |                             |

## Running Tests

```bash
topcoat asset bundle && cargo test          # unit + integration tests (some assert served assets)
cargo test --test phase4_admin              # one integration file
# line coverage (the asset bundle must come from the instrumented build)
source <(cargo llvm-cov show-env --export-prefix) && topcoat asset bundle && cargo test && cargo llvm-cov report --summary-only
```

### Linters and security checks

```bash
cargo fmt --check && topcoat fmt --check    # formatting (Rust + view! templates)
cargo clippy --all-targets -- -D warnings   # clippy, pedantic enabled in Cargo.toml
topcoat l10n check                          # en / pt-BR translation keys
cargo audit                                 # vulnerable crate detection
```

CI runs all of these on every pull request.

## License

MIT
