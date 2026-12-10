use frank_mega::{AppState, build_router, config::AppConfig};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("frank_mega=info,info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = AppConfig::from_env()?;
    let bind_addr = config.bind_addr;
    let port = config.port;
    let public_host = config.host.clone();

    let state = AppState::from_config(config).await?;
    let _jobs = frank_mega::jobs::spawn_recurring_jobs(&state);
    let router = build_router(state);

    // CRITICAL: Never call `topcoat::start(router)`, because `topcoat::start()` attempts
    // to parse `ENV["HOST"]` (which in FrankMega is `mega.akitando.io`) as a TCP bind IP!
    let listener = TcpListener::bind((bind_addr, port)).await?;
    tracing::info!(
        %bind_addr,
        port,
        public_host = %public_host,
        "FrankMega Topcoat server listening"
    );

    topcoat::serve(listener, router).await?;
    Ok(())
}
