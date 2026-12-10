//! `GET /notifications/stream`: Server-Sent Events replacing the Turbo Streams / Action Cable
//! `user_<id>_notifications` channel.
//!
//! Each `download` event carries `{type, file_id, card_html, toast_html}` so `frontend/js/app.js`
//! can replace `#shared_file_<id>` and append a toast. The stream re-validates the session every
//! [`REVALIDATE_INTERVAL`] and emits a `disconnect` event (then closes) when the session expires,
//! the user is banned or deleted, or an admin action revokes the user.

use std::time::Duration;

use futures_core::Stream;
use serde_json::json;
use tokio::sync::broadcast::{Receiver, error::RecvError};
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{
        content::sse::{Event, KeepAlive, Sse},
        route,
    },
    view::{View, ViewExt, view},
};

use crate::{
    AppState,
    db::{sessions, shared_files, timestamp::SqliteTimestamp},
    middleware::require_user,
    services::notifications::{DownloadEvent, NotificationEvent},
    ui::{download_toast, shared_file_card},
};

/// How often an open stream re-checks that its session is still valid.
pub const REVALIDATE_INTERVAL: Duration = Duration::from_secs(30);

struct StreamState {
    cx: Cx,
    rx: Receiver<NotificationEvent>,
    ticker: tokio::time::Interval,
    user_id: i64,
    session_id: i64,
    finished: bool,
}

fn disconnect_event() -> Event {
    Event::new()
        .event("disconnect")
        .data(json!({ "type": "disconnect" }).to_string())
}

async fn render_download(cx: &Cx, event: &DownloadEvent) -> Option<Event> {
    let state = context::<AppState>(cx);
    let file = shared_files::find_by_id_for_user(state.db.pool(), event.file_id, event.user_id)
        .await
        .ok()
        .flatten()?;
    let now = SqliteTimestamp::now();
    let filename = file.original_filename.clone();
    let (count, max) = (file.download_count, file.max_downloads);
    let card = render_to_string(cx, view! { shared_file_card(file: file, now: now) }).await?;
    let toast = render_to_string(
        cx,
        view! {
            download_toast(
                original_filename: filename,
                download_count: count,
                max_downloads: max
            )
        },
    )
    .await?;
    let payload = json!({
        "type": "download",
        "file_id": event.file_id,
        "card_html": card,
        "toast_html": toast,
    });
    Some(Event::new().event("download").data(payload.to_string()))
}

async fn render_to_string(cx: &Cx, v: impl View) -> Option<String> {
    v.single().await.ok().map(|r| r.render(cx).to_string())
}

async fn session_still_valid(cx: &Cx, session_id: i64) -> bool {
    let state = context::<AppState>(cx);
    matches!(
        sessions::authenticate_active_session(state.db.pool(), session_id, SqliteTimestamp::now())
            .await,
        Ok(Some(_))
    )
}

async fn next_event(mut st: StreamState) -> Option<(TopcoatResult<Event>, StreamState)> {
    if st.finished {
        return None;
    }
    loop {
        tokio::select! {
            received = st.rx.recv() => match received {
                Ok(NotificationEvent::Download(ev)) if ev.user_id == st.user_id => {
                    if let Some(event) = render_download(&st.cx, &ev).await {
                        return Some((Ok(event), st));
                    }
                }
                Ok(NotificationEvent::UserDisconnected { user_id }) if user_id == st.user_id => {
                    st.finished = true;
                    return Some((Ok(disconnect_event()), st));
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return None,
            },
            _ = st.ticker.tick() => {
                if !session_still_valid(&st.cx, st.session_id).await {
                    st.finished = true;
                    return Some((Ok(disconnect_event()), st));
                }
            }
        }
    }
}

#[route(GET "/notifications/stream")]
pub async fn notifications_stream(
    cx: &Cx,
) -> TopcoatResult<Sse<impl Stream<Item = TopcoatResult<Event>> + use<>>> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let rx = state.notifications.subscribe();

    let start = tokio::time::Instant::now() + REVALIDATE_INTERVAL;
    let mut ticker = tokio::time::interval_at(start, REVALIDATE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let initial = StreamState {
        cx: cx.clone(),
        rx,
        ticker,
        user_id: auth.user.id,
        session_id: auth.session.id,
        finished: false,
    };
    let events = futures_util::stream::unfold(initial, next_event);
    Ok(Sse::new(events).keep_alive(KeepAlive::new()))
}
