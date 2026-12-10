//! In-process replacements for the Solid Queue recurring jobs (`config/recurring.yml`) and the
//! one-shot `InvalidHashAccessJob` / `DownloadNotificationJob`.

use std::time::{Duration, SystemTime};

use tokio::task::JoinHandle;

use crate::{
    AppState,
    db::{bans, shared_files, timestamp::SqliteTimestamp},
    services::notifications::DownloadEvent,
};

pub const EXPIRED_FILES_INTERVAL: Duration = Duration::from_secs(15 * 60);
pub const EXPIRED_BANS_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub const CHUNKED_UPLOADS_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// `InvalidHashAccessJob` counting window (`Rails.cache.increment(..., expires_in: 1.hour)`).
pub const INVALID_HASH_WINDOW: Duration = Duration::from_secs(60 * 60);

/// `CleanupExpiredFilesJob`.
pub async fn cleanup_expired_files(state: &AppState) -> usize {
    shared_files::cleanup_expired_files(
        &state.db,
        SqliteTimestamp::now(),
        Some(state.storage_disk.root()),
    )
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cleanup_expired_files failed");
        0
    })
}

/// `CleanupExpiredBansJob`.
pub async fn cleanup_expired_bans(state: &AppState) -> u64 {
    let removed = bans::cleanup_expired_bans(state.db.pool(), SqliteTimestamp::now())
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "cleanup_expired_bans failed");
            0
        });
    if removed > 0 {
        state.rate_limiter.clear_ban_cache();
    }
    removed
}

/// `CleanupChunkedUploadsJob`.
pub async fn cleanup_chunked_uploads(state: &AppState) -> usize {
    state.chunked_uploads.prune_expired(SystemTime::now()).await
}

fn every<F, Fut>(period: Duration, state: AppState, job: F) -> JoinHandle<()>
where
    F: Fn(AppState) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            job(state.clone()).await;
        }
    })
}

/// Spawns the recurring maintenance tasks; each runs once immediately and then on its interval.
pub fn spawn_recurring_jobs(state: &AppState) -> Vec<JoinHandle<()>> {
    vec![
        every(EXPIRED_FILES_INTERVAL, state.clone(), |s| async move {
            let n = cleanup_expired_files(&s).await;
            if n > 0 {
                tracing::info!(purged = n, "expired shared files purged");
            }
        }),
        every(EXPIRED_BANS_INTERVAL, state.clone(), |s| async move {
            cleanup_expired_bans(&s).await;
        }),
        every(CHUNKED_UPLOADS_INTERVAL, state.clone(), |s| async move {
            cleanup_chunked_uploads(&s).await;
        }),
    ]
}

/// `InvalidHashAccessJob`: counts invalid download-hash hits per IP and bans repeat offenders.
pub async fn record_invalid_hash_access(state: &AppState, ip: &str) -> bool {
    let cfg = &state.config;
    if !cfg.enable_banning || ip.trim().is_empty() {
        return false;
    }
    if !state.rate_limiter.record_invalid_hash_access(
        ip,
        cfg.max_invalid_hash_attempts,
        INVALID_HASH_WINDOW,
    ) {
        return false;
    }
    match bans::ban_ip(
        state.db.pool(),
        ip,
        Some("Repeated invalid download hash access"),
        cfg.ban_duration,
        SqliteTimestamp::now(),
    )
    .await
    {
        Ok(_) => {
            state.rate_limiter.invalidate_ban_cache(ip);
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to ban IP after invalid hash access");
            false
        }
    }
}

/// `DownloadNotificationJob`: reloads the file and publishes it to the owner's SSE subscribers.
pub async fn notify_download(state: &AppState, shared_file_id: i64) {
    let Ok(Some(file)) = shared_files::find_by_id(state.db.pool(), shared_file_id).await else {
        return;
    };
    state.notifications.notify_download(DownloadEvent {
        user_id: file.user_id,
        file_id: file.id,
        original_filename: file.original_filename,
        file_size: file.file_size,
        download_count: file.download_count,
        max_downloads: file.max_downloads,
        expires_at: file.expires_at,
    });
}
