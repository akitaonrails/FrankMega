//! `DownloadsController`: public `/d/:hash` landing page, counted download, and inline preview.

use bytes::Bytes;
use futures_util::StreamExt;
use http_body::Frame;
use http_body_util::StreamBody;
use jiff::Timestamp;
use std::fmt::Write as _;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{
        Body, StatusCode,
        header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue},
        path_param,
        response::Response,
        route,
    },
    view::{View, component, view},
};

use crate::{
    AppState,
    db::{
        active_storage,
        shared_files::{self, SharedFileRow, SharedFileWithOwner},
        timestamp::SqliteTimestamp,
    },
    i18n::{format_human_size, t, truncate_chars},
    jobs,
    middleware::{read_ephemeral_session, request_meta, with_ephemeral_session},
    routes::internal_error,
    ui::{PRIMARY_BTN_FULL_CLASS, app_shell, csrf_input, render_html_response},
};

path_param!(hash);

/// `DownloadsController::PREVIEW_CLAIM_TTL` (seconds).
pub const PREVIEW_CLAIM_TTL_SECS: i64 = 5 * 60;
/// `DownloadsController::PREVIEW_CLAIM_LIMIT`.
pub const PREVIEW_CLAIM_LIMIT: usize = 20;

async fn find_file(cx: &Cx) -> TopcoatResult<Option<SharedFileWithOwner>> {
    let state = context::<AppState>(cx);
    shared_files::find_by_download_hash_with_owner(state.db.pool(), hash(cx))
        .await
        .map_err(internal_error)
}

/// `InvalidHashAccessJob.perform_later(request.remote_ip)`.
fn record_invalid_access(cx: &Cx) {
    let state = context::<AppState>(cx).clone();
    let ip = request_meta(cx).client_ip.clone();
    tokio::spawn(async move {
        jobs::record_invalid_hash_access(&state, &ip).await;
    });
}

#[route(GET "/d/{hash}")]
pub async fn download_show(cx: &Cx) -> TopcoatResult<Response> {
    let now = SqliteTimestamp::now();
    match find_file(cx).await? {
        None => {
            record_invalid_access(cx);
            render_status_page(cx, StatusCode::NOT_FOUND, StatusPage::NotFound).await
        }
        Some(f) if f.owner_banned || !f.to_row().is_active(now) => {
            render_status_page(cx, StatusCode::GONE, StatusPage::Expired).await
        }
        Some(f) => {
            render_html_response(
                cx,
                StatusCode::OK,
                view! { app_shell(download_show_view(file: f.to_row())) },
            )
            .await
        }
    }
}

#[route(POST "/d/{hash}/file")]
pub async fn download_file(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let Some(f) = find_file(cx).await? else {
        record_invalid_access(cx);
        return render_status_page(cx, StatusCode::NOT_FOUND, StatusPage::NotFound).await;
    };
    if f.owner_banned {
        return render_status_page(cx, StatusCode::GONE, StatusPage::Expired).await;
    }
    let counted = shared_files::increment_download(state.db.pool(), f.id, SqliteTimestamp::now())
        .await
        .map_err(internal_error)?;
    if !counted {
        return render_status_page(cx, StatusCode::GONE, StatusPage::Expired).await;
    }

    let notify_state = state.clone();
    let file_id = f.id;
    tokio::spawn(async move { jobs::notify_download(&notify_state, file_id).await });

    send_blob(state, &f.to_row(), "attachment").await
}

#[route(GET "/d/{hash}/preview")]
pub async fn download_preview(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let now = SqliteTimestamp::now();
    let Some(f) = find_file(cx).await? else {
        record_invalid_access(cx);
        return Ok(empty_plain(StatusCode::NOT_FOUND));
    };
    if f.owner_banned || f.expires_at <= now {
        return render_status_page(cx, StatusCode::GONE, StatusPage::Expired).await;
    }
    let row = f.to_row();
    if !row.is_previewable() {
        return Ok(empty_plain(StatusCode::NOT_FOUND));
    }

    let now_secs = Timestamp::now().as_second();
    let claimed = prune_preview_claims(cx, now_secs, &row.download_hash);
    if !claimed {
        let counted = shared_files::increment_download(state.db.pool(), row.id, now)
            .await
            .map_err(internal_error)?;
        if !counted {
            return render_status_page(cx, StatusCode::GONE, StatusPage::Expired).await;
        }
        with_ephemeral_session(cx, |sess| {
            while sess.preview_claims.len() >= PREVIEW_CLAIM_LIMIT {
                sess.preview_claims.shift_remove_index(0);
            }
            sess.preview_claims
                .insert(row.download_hash.clone(), now_secs);
        });
    }

    send_blob(state, &row, "inline").await
}

/// `DownloadsController#preview_claims`: drops claims older than the TTL, caps the list, writes it
/// back to the session, and reports whether `download_hash` is still claimed.
fn prune_preview_claims(cx: &Cx, now_secs: i64, download_hash: &str) -> bool {
    let cutoff = now_secs - PREVIEW_CLAIM_TTL_SECS;
    let needs_write = read_ephemeral_session(cx, |sess| {
        sess.preview_claims.len() > PREVIEW_CLAIM_LIMIT
            || sess.preview_claims.values().any(|&at| at <= cutoff)
    });
    if needs_write {
        with_ephemeral_session(cx, |sess| {
            sess.preview_claims.retain(|_, at| *at > cutoff);
            while sess.preview_claims.len() > PREVIEW_CLAIM_LIMIT {
                sess.preview_claims.shift_remove_index(0);
            }
        });
    }
    read_ephemeral_session(cx, |sess| sess.preview_claims.contains_key(download_hash))
}

fn empty_plain(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// `send_file path, filename:, type:, disposition:` streamed from disk in 64 KiB frames.
async fn send_blob(
    state: &AppState,
    file: &SharedFileRow,
    disposition: &str,
) -> TopcoatResult<Response> {
    let blob = active_storage::find_blob_for_shared_file(state.db.pool(), file.id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| internal_error("shared file has no attached blob"))?;
    let (stream, len) = state
        .storage_disk
        .open_stream(&blob.key)
        .await
        .map_err(internal_error)?;

    let body = StreamBody::new(stream.map(|r: std::io::Result<Bytes>| r.map(Frame::data)));
    let mut resp = Response::new(Body::new(body));
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&file.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&content_disposition(disposition, &file.original_filename))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    headers.insert(
        "content-transfer-encoding",
        HeaderValue::from_static("binary"),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    Ok(resp)
}

/// `ActionDispatch::Http::ContentDisposition.format(disposition:, filename:)`.
pub fn content_disposition(disposition: &str, filename: &str) -> String {
    const TRADITIONAL_OK: &[u8] = b" !#$+.^_`|~-";
    const RFC5987_OK: &[u8] = b"!#$&+.^_`|~-";

    fn escape(input: &str, allowed: &[u8]) -> String {
        let mut out = String::with_capacity(input.len());
        for &b in input.as_bytes() {
            if b.is_ascii_alphanumeric() || allowed.contains(&b) {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        out
    }

    let ascii = transliterate(filename);
    format!(
        "{disposition}; filename=\"{}\"; filename*=UTF-8''{}",
        escape(&ascii, TRADITIONAL_OK),
        escape(filename, RFC5987_OK)
    )
}

/// `I18n.transliterate`: folds common Latin accents to ASCII and replaces anything else with `?`.
fn transliterate(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii() {
                return c.to_string();
            }
            let folded = match c {
                'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => "A",
                'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => "a",
                'Æ' => "AE",
                'æ' => "ae",
                'Ç' => "C",
                'ç' => "c",
                'È' | 'É' | 'Ê' | 'Ë' => "E",
                'è' | 'é' | 'ê' | 'ë' => "e",
                'Ì' | 'Í' | 'Î' | 'Ï' => "I",
                'ì' | 'í' | 'î' | 'ï' => "i",
                'Ð' => "D",
                'ð' => "d",
                'Ñ' => "N",
                'ñ' => "n",
                'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' => "O",
                'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' => "o",
                'Ù' | 'Ú' | 'Û' | 'Ü' => "U",
                'ù' | 'ú' | 'û' | 'ü' => "u",
                'Ý' => "Y",
                'ý' | 'ÿ' => "y",
                'Þ' => "Th",
                'þ' => "th",
                'ß' => "ss",
                _ => "?",
            };
            folded.to_owned()
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusPage {
    NotFound,
    Expired,
}

async fn render_status_page(
    cx: &Cx,
    status: StatusCode,
    page: StatusPage,
) -> TopcoatResult<Response> {
    render_html_response(
        cx,
        status,
        view! { app_shell(download_status_view(page: page)) },
    )
    .await
}

#[component]
async fn download_status_view(cx: &Cx, page: StatusPage) -> TopcoatResult<impl View> {
    let _ = cx;
    let is_expired = page == StatusPage::Expired;
    Ok(view! {
        <div class="min-h-screen flex items-center justify-center px-4">
            <div class="w-full max-w-md">
                <div
                    class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8 text-center"
                >
                    <h1 class="text-3xl font-bold text-primary mb-2">(t!(app_name))</h1>

                    <div class="my-8">
                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            class="mx-auto h-16 w-16 text-gray-400 dark:text-gray-500"
                            fill="none"
                            viewBox="0 0 24 24"
                            stroke="currentColor"
                        >
                            if is_expired {
                                <path
                                    stroke-linecap="round"
                                    stroke-linejoin="round"
                                    stroke-width="2"
                                    d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"
                                ></path>
                            } else {
                                <path
                                    stroke-linecap="round"
                                    stroke-linejoin="round"
                                    stroke-width="2"
                                    d="M9.172 16.172a4 4 0 015.656 0M9 10h.01M15 10h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
                                ></path>
                            }
                        </svg>
                    </div>

                    if is_expired {
                        <h2
                            class="text-xl font-semibold text-gray-900 dark:text-white mb-2"
                        >
                            (t!(downloads_expired_heading))
                        </h2>
                        <p class="text-gray-500 dark:text-gray-400 mb-6">
                            (t!(downloads_expired_message))
                        </p>
                    } else {
                        <h2
                            class="text-xl font-semibold text-gray-900 dark:text-white mb-2"
                        >
                            (t!(downloads_not_found_heading))
                        </h2>
                        <p class="text-gray-500 dark:text-gray-400 mb-6">
                            (t!(downloads_not_found_message))
                        </p>
                    }
                </div>
            </div>
        </div>
    })
}

#[component]
async fn download_show_view(cx: &Cx, file: SharedFileRow) -> TopcoatResult<impl View> {
    let _ = cx;
    let width_cls = if file.is_previewable() {
        "w-full max-w-2xl"
    } else {
        "w-full max-w-md"
    };
    let preview_url = format!("/d/{}/preview", file.download_hash);
    let file_url = format!("/d/{}/file", file.download_hash);
    let size = format_human_size(u64::try_from(file.file_size.max(0)).unwrap_or(0));
    let title = truncate_chars(&file.original_filename, 60);
    let remaining = file.downloads_remaining();
    let download_btn_cls = format!("{PRIMARY_BTN_FULL_CLASS} text-lg text-center");

    Ok(view! {
        <div class="min-h-screen flex items-center justify-center px-4">
            <div class=(width_cls)>
                <div
                    class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8 text-center"
                >
                    <h1 class="text-3xl font-bold text-primary mb-2">(t!(app_name))</h1>

                    <div class="my-8">
                        if file.is_image() {
                            <img
                                src=(&preview_url)
                                alt=(&file.original_filename)
                                class="mx-auto max-w-full max-h-96 rounded-lg object-contain"
                            >
                        } else if file.is_video() {
                            <video
                                controls=""
                                autoplay=""
                                muted=""
                                playsinline=""
                                preload="metadata"
                                class="mx-auto max-w-full max-h-96 rounded-lg"
                            >
                                <source src=(&preview_url) type=(&file.content_type)>
                                <p>(t!(downloads_show_video_not_supported))</p>
                            </video>
                        } else if file.is_audio() {
                            <audio
                                controls=""
                                autoplay=""
                                preload="metadata"
                                class="w-full"
                            >
                                <source src=(&preview_url) type=(&file.content_type)>
                                <p>(t!(downloads_show_audio_not_supported))</p>
                            </audio>
                        } else {
                            <svg
                                xmlns="http://www.w3.org/2000/svg"
                                class="mx-auto h-16 w-16 text-gray-400 dark:text-gray-500"
                                fill="none"
                                viewBox="0 0 24 24"
                                stroke="currentColor"
                            >
                                <path
                                    stroke-linecap="round"
                                    stroke-linejoin="round"
                                    stroke-width="2"
                                    d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M9 19l3 3m0 0l3-3m-3 3V10"
                                ></path>
                            </svg>
                        }
                    </div>

                    <h2
                        class="text-xl font-semibold text-gray-900 dark:text-white mb-2 truncate"
                        title=(&file.original_filename)
                    >
                        (title)
                    </h2>

                    <div
                        class="bg-gray-50 dark:bg-gray-800 rounded-lg p-4 mb-6 text-sm"
                    >
                        <dl class="space-y-2">
                            <div class="flex justify-between">
                                <dt class="text-gray-500 dark:text-gray-400">
                                    (t!(downloads_show_size))
                                </dt>
                                <dd class="font-medium text-gray-900 dark:text-white">
                                    (size)
                                </dd>
                            </div>
                            <div class="flex justify-between">
                                <dt class="text-gray-500 dark:text-gray-400">
                                    (t!(downloads_show_downloads_remaining))
                                </dt>
                                <dd class="font-medium text-gray-900 dark:text-white">
                                    (remaining)
                                </dd>
                            </div>
                        </dl>
                    </div>

                    <form
                        data-turbo="false"
                        class="button_to"
                        method="post"
                        action=(&file_url)
                    >
                        <button class=(download_btn_cls) type="submit">
                            (t!(downloads_show_download))
                        </button>
                        csrf_input()
                    </form>

                    <p class="mt-4 text-xs text-gray-400 dark:text-gray-500">
                        (t!(downloads_show_expiry_note))
                    </p>
                </div>
            </div>
        </div>
    })
}

#[cfg(test)]
mod tests {
    use super::content_disposition;

    #[test]
    fn content_disposition_matches_rails_format() {
        assert_eq!(
            content_disposition("attachment", "report final.pdf"),
            "attachment; filename=\"report final.pdf\"; filename*=UTF-8''report%20final.pdf"
        );
        assert_eq!(
            content_disposition("inline", "café \"x\".png"),
            "inline; filename=\"cafe %22x%22.png\"; filename*=UTF-8''caf%C3%A9%20%22x%22.png"
        );
        assert_eq!(
            content_disposition("attachment", "日本.txt"),
            "attachment; filename=\"%3F%3F.txt\"; filename*=UTF-8''%E6%97%A5%E6%9C%AC.txt"
        );
    }
}
