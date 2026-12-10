use tokio::sync::broadcast;

use crate::db::timestamp::SqliteTimestamp;

const DEFAULT_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadEvent {
    pub user_id: i64,
    pub file_id: i64,
    pub original_filename: String,
    pub file_size: i64,
    pub download_count: i64,
    pub max_downloads: i64,
    pub expires_at: SqliteTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEvent {
    Download(DownloadEvent),
    UserDisconnected { user_id: i64 },
}

/// In-process `tokio::sync::broadcast` notification hub replacing `ActionCable` + `SolidCable`.
///
/// Publishes real-time file download events and immediate user session revocation events
/// (on account ban or deletion) to active `/notifications/stream` SSE subscribers.
#[derive(Debug, Clone)]
pub struct NotificationHub {
    sender: broadcast::Sender<NotificationEvent>,
}

impl Default for NotificationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationHub {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CHANNEL_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(16));
        Self { sender }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NotificationEvent> {
        self.sender.subscribe()
    }

    pub fn notify_download(&self, event: DownloadEvent) {
        let _ = self.sender.send(NotificationEvent::Download(event));
    }

    pub fn disconnect_user(&self, user_id: i64) {
        let _ = self
            .sender
            .send(NotificationEvent::UserDisconnected { user_id });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn broadcasts_download_and_user_disconnect_events() {
        let hub = NotificationHub::new();
        let mut rx = hub.subscribe();

        let expires = SqliteTimestamp::now().add_hours(12);
        let dl = DownloadEvent {
            user_id: 7,
            file_id: 42,
            original_filename: "report.pdf".to_owned(),
            file_size: 2048,
            download_count: 1,
            max_downloads: 5,
            expires_at: expires,
        };

        hub.notify_download(dl.clone());
        assert_eq!(rx.recv().await.unwrap(), NotificationEvent::Download(dl));

        hub.disconnect_user(7);
        assert_eq!(
            rx.recv().await.unwrap(),
            NotificationEvent::UserDisconnected { user_id: 7 }
        );
    }
}
