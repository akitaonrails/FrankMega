pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod i18n;
pub mod jobs;
pub mod middleware;
pub mod routes;
pub mod services;
pub mod ui;

use std::{sync::Arc, time::Duration};

use topcoat::{
    asset::RouterBuilderAssetExt,
    router::{BodyLimit, OriginPolicy, Router, TrustedProxies},
    session::{SessionLifetime, SessionTokenStore},
};

use crate::{
    config::AppConfig,
    crypto::{ArEncryptor, ResetTokenSigner},
    db::DbPool,
    error::AppResult,
    middleware::{
        AppSessionTokenStore, BrowserGateLayer, HostAndSslLayer, RateLimitLayer, RateLimitState,
        RedactedLogLayer, SecurityHeadersLayer, SessionCsrfLayer, derive_cookie_key,
    },
    services::{
        chunked_upload_store::ChunkedUploadStore, mailer::MailerService,
        notifications::NotificationHub, storage_disk::StorageDisk, webauthn::WebauthnService,
    },
};

pub use routes::static_icons::health_up;

/// Shared application state injected into the Topcoat router context.
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: DbPool,
    pub ar_encryptor: ArEncryptor,
    pub reset_tokens: ResetTokenSigner,
    pub storage_disk: StorageDisk,
    pub chunked_uploads: ChunkedUploadStore,
    pub notifications: NotificationHub,
    pub mailer: MailerService,
    pub rate_limiter: Arc<RateLimitState>,
    pub cookie_key: topcoat::cookie::Key,
    pub webauthn: Arc<WebauthnService>,
}

impl AppState {
    pub async fn from_config(config: AppConfig) -> AppResult<Self> {
        tokio::fs::create_dir_all(&config.storage_path).await?;
        tokio::fs::create_dir_all(&config.tmp_chunk_dir).await?;

        let db = DbPool::connect_and_bootstrap(&config.database_path, config.env.as_str()).await?;
        let ar_encryptor = ArEncryptor::new(
            &config.ar_encryption_primary_key,
            &config.ar_encryption_key_derivation_salt,
        );
        let reset_tokens = ResetTokenSigner::new(&config.secret_key_base);
        let storage_disk = StorageDisk::new(&config.storage_path);
        let chunked_uploads = ChunkedUploadStore::new(&config.tmp_chunk_dir);
        let notifications = NotificationHub::new();
        let mailer = MailerService::from_config(&config)?;
        let rate_limiter = Arc::new(RateLimitState::new());
        let cookie_key = derive_cookie_key(&config.secret_key_base);
        let webauthn = Arc::new(WebauthnService::new(
            &config.webauthn_rp_id,
            &config.webauthn_origin,
        ));

        Ok(Self {
            config: Arc::new(config),
            db,
            ar_encryptor,
            reset_tokens,
            storage_disk,
            chunked_uploads,
            notifications,
            mailer,
            rate_limiter,
            cookie_key,
            webauthn,
        })
    }
}

fn build_origin_policy(config: &AppConfig) -> OriginPolicy {
    let raw_host = config.host.trim();
    let bare_host =
        crate::middleware::host_and_ssl::split_host_and_port(raw_host).map_or(raw_host, |(h, _)| h);

    let mut origins = vec![
        config.base_url(),
        format!("https://{raw_host}"),
        format!("https://{bare_host}"),
    ];

    if !config.force_ssl {
        origins.push(format!("http://{raw_host}"));
        origins.push(format!("http://{bare_host}"));
    }

    let webauthn_origin = config
        .webauthn_origin
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    if !webauthn_origin.is_empty() && (!config.force_ssl || webauthn_origin.starts_with("https://"))
    {
        origins.push(webauthn_origin);
    }

    if !config.env.is_production() {
        for dev_host in ["localhost", "127.0.0.1", "[::1]"] {
            origins.push(format!("https://{dev_host}"));
            origins.push(format!("https://{dev_host}:{}", config.port));
            origins.push(format!("https://{dev_host}:3000"));
            if !config.force_ssl {
                origins.push(format!("http://{dev_host}"));
                origins.push(format!("http://{dev_host}:{}", config.port));
                origins.push(format!("http://{dev_host}:3000"));
            }
        }
    }

    origins.sort();
    origins.dedup();
    OriginPolicy::trust_origins(origins)
}

/// Builds the Topcoat router with the 6-layer security stack, bundled assets, and all routes.
///
/// Note on Topcoat pathless layer execution order: `RouterBuilder::layer` pushes onto an internal
/// `Vec` that `topcoat-router` wraps in registration order around the terminal handler, meaning
/// the **last** `.layer(...)` registered executes **first** (outermost). Registering layers 6..1
/// below produces the exact outer-to-inner runtime execution order 1..6:
/// 1. `RedactedLogLayer` (`GET /up` fast-path + capability-token redacting request log)
/// 2. `HostAndSslLayer` (`Host` authorization + `AssumeSSL` / `FORCE_SSL` `RequestMeta`)
/// 3. `RateLimitLayer` (Cloudflare trusted-proxy IP + 60s `Ban` cache + 9 `Rack::Attack` throttles)
/// 4. `BrowserGateLayer` (`allow_browser versions: :modern` -> `406 Not Acceptable`)
/// 5. `SecurityHeadersLayer` (`Locale` + fresh 16-byte `CspNonce` + strict CSP & HSTS headers)
/// 6. `SessionCsrfLayer` (Cookies + encrypted `_frank_mega_session` + signed `session_id` + `_method` + CSRF)
pub fn build_router(state: AppState) -> Router {
    let locale = state.config.locale();
    let max_body = state.config.max_request_body;
    let origin_policy = build_origin_policy(&state.config);
    let cookie_key = state.cookie_key.clone();
    let session_lifetime = SessionLifetime(Duration::from_secs(
        state.config.session_lifetime_hours.saturating_mul(3600),
    ));
    let topcoat_mailer = state.mailer.to_topcoat_mailer();

    let builder = Router::builder()
        .trusted_proxies(TrustedProxies::new().networks(middleware::TRUSTED_PROXY_CIDRS))
        .with(BodyLimit::max(max_body))
        .with(origin_policy)
        .with(locale)
        .with(cookie_key)
        .with(session_lifetime)
        .with(SessionTokenStore::new(AppSessionTokenStore))
        .with(topcoat_mailer)
        .assets(ui::load_asset_config())
        .with(state);

    routes::register_routes(builder)
        .layer(SessionCsrfLayer)
        .layer(SecurityHeadersLayer)
        .layer(BrowserGateLayer)
        .layer(RateLimitLayer)
        .layer(HostAndSslLayer)
        .layer(RedactedLogLayer)
        .build()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn health_up_endpoint_serves_200_ok_over_tcp_without_topcoat_start() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("test.sqlite3");
        let storage_path = dir.path().join("uploads");
        let chunk_dir = dir.path().join("chunks");

        let mut cfg = AppConfig::from_pairs(&[], false).unwrap();
        cfg.host = "mega.akitando.io".to_owned();
        cfg.database_path = db_path;
        cfg.storage_path = storage_path;
        cfg.tmp_chunk_dir = chunk_dir;

        let state = AppState::from_config(cfg.clone()).await.unwrap();
        let router = build_router(state);

        // Bind using `cfg.bind_addr` (127.0.0.1) on ephemeral port 0, even though `cfg.host` is a domain name!
        let listener = tokio::net::TcpListener::bind((cfg.bind_addr, 0))
            .await
            .unwrap();
        let local_addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            topcoat::serve_until(listener, router, async {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let mut stream = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        stream
            .write_all(b"GET /up HTTP/1.1\r\nHost: mega.akitando.io\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected response: {resp}"
        );
        assert!(resp.contains("background-color: green"));

        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }
}
