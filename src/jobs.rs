//! In-process replacements for the Solid Queue recurring jobs (`config/recurring.yml`) and the
//! one-shot `InvalidHashAccessJob` / `DownloadNotificationJob`.

use std::time::{Duration, SystemTime};

use tokio::task::JoinHandle;

use crate::{
    AppState,
    db::{bans, shared_files, timestamp::SqliteTimestamp},
    services::notifications::DownloadEvent,
};

pub const EXPIRED_FILES_INTERVAL: Duration = Duration::from_mins(15);
pub const EXPIRED_BANS_INTERVAL: Duration = Duration::from_hours(1);
pub const CHUNKED_UPLOADS_INTERVAL: Duration = Duration::from_hours(1);
/// `InvalidHashAccessJob` counting window (`Rails.cache.increment(..., expires_in: 1.hour)`).
pub const INVALID_HASH_WINDOW: Duration = Duration::from_hours(1);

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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use url::Url;

    use super::*;
    use crate::{
        config::{AppConfig, AppEnv},
        db::{
            shared_files::{CreateSharedFileInput, NumericInput, SharedFileRow},
            users,
        },
        services::notifications::NotificationEvent,
    };

    async fn test_state(configure: impl FnOnce(&mut AppConfig)) -> (TempDir, AppState) {
        let dir = TempDir::new().unwrap();
        let mut cfg = AppConfig::from_lookup_with_fs(|_| None, false).unwrap();
        cfg.env = AppEnv::Test;
        cfg.host = "mega.akitando.io".to_owned();
        cfg.database_path = dir.path().join("test.sqlite3");
        cfg.storage_path = dir.path().join("uploads");
        cfg.tmp_chunk_dir = dir.path().join("chunks");
        cfg.webauthn_rp_id = "mega.akitando.io".to_owned();
        cfg.webauthn_origin = Url::parse("https://mega.akitando.io").unwrap();
        cfg.smtp_address = "memory".to_owned();
        configure(&mut cfg);
        let state = AppState::from_config(cfg).await.unwrap();
        (dir, state)
    }

    async fn make_file(state: &AppState, email: &str, name: &str) -> SharedFileRow {
        let user = users::create_user_direct(state.db.pool(), email, "password-123", "user", None)
            .await
            .unwrap();
        let cfg = &state.config;
        shared_files::create_with_blob(
            &state.db,
            &CreateSharedFileInput {
                user_id: user.id,
                original_filename: name,
                content_type: "text/plain",
                file_size: 12,
                max_downloads: NumericInput::Value(5),
                ttl_hours: NumericInput::Value(2),
                blob_key: &format!("blob-{name}"),
                blob_checksum: "checksum",
                service_name: "local",
                default_disk_quota_bytes: cfg.user_disk_quota_bytes,
                disk_quota_grace_bytes: cfg.disk_quota_grace_bytes,
                max_upload_size_bytes: cfg.max_upload_size_bytes,
                max_active_files_per_user: cfg.max_active_files_per_user,
            },
        )
        .await
        .unwrap()
    }

    async fn expire_file(state: &AppState, id: i64) {
        sqlx::query("UPDATE shared_files SET expires_at = '2000-01-01 00:00:00' WHERE id = ?")
            .bind(id)
            .execute(state.db.pool())
            .await
            .unwrap();
    }

    async fn ban_in_past(state: &AppState, ip: &str) {
        bans::ban_ip(
            state.db.pool(),
            ip,
            None,
            Duration::from_secs(1),
            SqliteTimestamp::now().add_seconds(-10),
        )
        .await
        .unwrap();
    }

    #[test]
    fn job_intervals_match_rails_recurring_schedule() {
        assert_eq!(EXPIRED_FILES_INTERVAL, Duration::from_mins(15));
        assert_eq!(EXPIRED_BANS_INTERVAL, Duration::from_hours(1));
        assert_eq!(CHUNKED_UPLOADS_INTERVAL, Duration::from_hours(1));
        assert_eq!(INVALID_HASH_WINDOW, Duration::from_hours(1));
    }

    #[tokio::test]
    async fn cleanup_expired_files_only_purges_expired_records() {
        let (_dir, state) = test_state(|_| {}).await;
        let keep = make_file(&state, "keep@example.com", "keep.txt").await;
        let gone = make_file(&state, "gone@example.com", "gone.txt").await;
        expire_file(&state, gone.id).await;

        assert_eq!(cleanup_expired_files(&state).await, 1);
        assert!(
            shared_files::find_by_id(state.db.pool(), gone.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            shared_files::find_by_id(state.db.pool(), keep.id)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(cleanup_expired_files(&state).await, 0);
    }

    #[tokio::test]
    async fn cleanup_expired_files_returns_zero_when_database_is_unavailable() {
        let (_dir, state) = test_state(|_| {}).await;
        state.db.pool().close().await;
        assert_eq!(cleanup_expired_files(&state).await, 0);
    }

    #[tokio::test]
    async fn cleanup_expired_bans_removes_expired_and_clears_ban_cache() {
        let (_dir, state) = test_state(|cfg| cfg.enable_banning = true).await;
        ban_in_past(&state, "192.0.2.10").await;
        bans::ban_ip(
            state.db.pool(),
            "192.0.2.11",
            Some("active"),
            Duration::from_secs(3600),
            SqliteTimestamp::now(),
        )
        .await
        .unwrap();

        // Prime the cache with a stale "banned" verdict for a ban that is already expired.
        sqlx::query("UPDATE bans SET expires_at = ? WHERE ip_address = '192.0.2.10'")
            .bind(SqliteTimestamp::now().add_seconds(60))
            .execute(state.db.pool())
            .await
            .unwrap();
        assert!(state.rate_limiter.is_ip_banned(&state, "192.0.2.10").await);
        sqlx::query("UPDATE bans SET expires_at = ? WHERE ip_address = '192.0.2.10'")
            .bind(SqliteTimestamp::now().add_seconds(-10))
            .execute(state.db.pool())
            .await
            .unwrap();
        assert!(state.rate_limiter.is_ip_banned(&state, "192.0.2.10").await);

        assert_eq!(cleanup_expired_bans(&state).await, 1);
        assert!(!state.rate_limiter.is_ip_banned(&state, "192.0.2.10").await);
        assert!(state.rate_limiter.is_ip_banned(&state, "192.0.2.11").await);
        assert_eq!(cleanup_expired_bans(&state).await, 0);
    }

    #[tokio::test]
    async fn cleanup_expired_bans_returns_zero_when_database_is_unavailable() {
        let (_dir, state) = test_state(|_| {}).await;
        state.db.pool().close().await;
        assert_eq!(cleanup_expired_bans(&state).await, 0);
    }

    #[tokio::test]
    async fn cleanup_chunked_uploads_with_nothing_stale_returns_zero() {
        let (_dir, state) = test_state(|_| {}).await;
        assert_eq!(cleanup_chunked_uploads(&state).await, 0);
    }

    #[tokio::test]
    async fn record_invalid_hash_access_bans_after_threshold_and_invalidates_cache() {
        let (_dir, state) = test_state(|cfg| {
            cfg.enable_banning = true;
            cfg.max_invalid_hash_attempts = 3;
            cfg.ban_duration = Duration::from_secs(600);
        })
        .await;
        let ip = "198.51.100.7";
        assert!(!state.rate_limiter.is_ip_banned(&state, ip).await);

        assert!(!record_invalid_hash_access(&state, ip).await);
        assert!(!record_invalid_hash_access(&state, ip).await);
        assert!(record_invalid_hash_access(&state, ip).await);

        assert!(
            bans::is_ip_banned(state.db.pool(), ip, SqliteTimestamp::now())
                .await
                .unwrap()
        );
        // The cached "not banned" verdict was invalidated by the job.
        assert!(state.rate_limiter.is_ip_banned(&state, ip).await);
        // Other IPs are unaffected.
        assert!(!record_invalid_hash_access(&state, "198.51.100.8").await);
    }

    #[tokio::test]
    async fn record_invalid_hash_access_is_a_noop_when_banning_disabled_or_ip_blank() {
        let (_dir, state) = test_state(|cfg| {
            cfg.enable_banning = false;
            cfg.max_invalid_hash_attempts = 1;
        })
        .await;
        assert!(!record_invalid_hash_access(&state, "198.51.100.9").await);
        assert!(
            !bans::is_ip_banned(state.db.pool(), "198.51.100.9", SqliteTimestamp::now())
                .await
                .unwrap()
        );

        let (_dir2, enabled) = test_state(|cfg| {
            cfg.enable_banning = true;
            cfg.max_invalid_hash_attempts = 1;
        })
        .await;
        assert!(!record_invalid_hash_access(&enabled, "   ").await);
        assert!(!record_invalid_hash_access(&enabled, "").await);
    }

    #[tokio::test]
    async fn record_invalid_hash_access_reports_false_when_ban_insert_fails() {
        let (_dir, state) = test_state(|cfg| {
            cfg.enable_banning = true;
            cfg.max_invalid_hash_attempts = 1;
        })
        .await;
        state.db.pool().close().await;
        assert!(!record_invalid_hash_access(&state, "198.51.100.20").await);
    }

    #[tokio::test]
    async fn notify_download_publishes_current_file_state_to_subscribers() {
        let (_dir, state) = test_state(|_| {}).await;
        let file = make_file(&state, "owner@example.com", "report.txt").await;
        let mut rx = state.notifications.subscribe();

        notify_download(&state, file.id).await;

        match rx.try_recv().unwrap() {
            NotificationEvent::Download(event) => {
                assert_eq!(event.user_id, file.user_id);
                assert_eq!(event.file_id, file.id);
                assert_eq!(event.original_filename, "report.txt");
                assert_eq!(event.file_size, file.file_size);
                assert_eq!(event.download_count, file.download_count);
                assert_eq!(event.max_downloads, 5);
                assert_eq!(event.expires_at, file.expires_at);
            }
            other @ NotificationEvent::UserDisconnected { .. } => {
                panic!("unexpected event {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn notify_download_ignores_missing_files_and_database_errors() {
        let (_dir, state) = test_state(|_| {}).await;
        let mut rx = state.notifications.subscribe();
        notify_download(&state, 987_654).await;
        assert!(rx.try_recv().is_err());

        let file = make_file(&state, "owner2@example.com", "x.txt").await;
        state.db.pool().close().await;
        notify_download(&state, file.id).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn spawn_recurring_jobs_runs_each_job_immediately() {
        let (_dir, state) = test_state(|_| {}).await;
        let gone = make_file(&state, "gone@example.com", "gone.txt").await;
        expire_file(&state, gone.id).await;
        ban_in_past(&state, "192.0.2.50").await;

        let handles = spawn_recurring_jobs(&state);
        assert_eq!(handles.len(), 3);

        let mut file_gone = false;
        let mut ban_gone = false;
        for _ in 0..300 {
            file_gone = shared_files::find_by_id(state.db.pool(), gone.id)
                .await
                .unwrap()
                .is_none();
            let remaining: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM bans")
                .fetch_one(state.db.pool())
                .await
                .unwrap();
            ban_gone = remaining.0 == 0;
            if file_gone && ban_gone {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for handle in &handles {
            handle.abort();
        }
        assert!(
            file_gone,
            "expired file was not purged by the recurring job"
        );
        assert!(ban_gone, "expired ban was not purged by the recurring job");
    }
}
