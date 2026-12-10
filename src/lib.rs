pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod i18n;
pub mod services;

use std::sync::Arc;

use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    router::{BodyLimit, Router, header, response::IntoResponse, route},
};

use crate::{
    config::AppConfig,
    crypto::{ArEncryptor, RailsVerifier},
    db::DbPool,
    error::AppResult,
    services::storage_disk::StorageDisk,
};

/// Shared application state injected into the Topcoat router context.
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: DbPool,
    pub ar_encryptor: ArEncryptor,
    pub rails_verifier: RailsVerifier,
    pub storage_disk: StorageDisk,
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
        let rails_verifier = RailsVerifier::new(&config.secret_key_base);
        let storage_disk = StorageDisk::new(&config.storage_path);

        Ok(Self {
            config: Arc::new(config),
            db,
            ar_encryptor,
            rails_verifier,
            storage_disk,
        })
    }
}

/// Builds the Topcoat router with shared state and the `GET /up` health endpoint.
pub fn build_router(state: AppState) -> Router {
    let locale = state.config.locale();
    let max_body = state.config.max_request_body;

    Router::builder()
        .with(BodyLimit::max(max_body))
        .with(locale)
        .with(state)
        .route(health_up)
        .build()
}

/// Rails-compatible health check endpoint (`GET /up` -> `200 OK` HTML).
#[route(GET "/up")]
pub async fn health_up(cx: &Cx) -> TopcoatResult<impl IntoResponse> {
    let _ = cx;
    Ok((
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<!DOCTYPE html><html><body style=\"background-color: green\"></body></html>",
    ))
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

        let mut cfg = AppConfig::from_lookup_with_fs(|_| None, false).unwrap();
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
