//! `UploadsController`: dashboard (`/`, `/uploads/new`), direct multipart upload, share page, delete.

use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    l10n::locale,
    router::{StatusCode, content::multipart::Multipart, path_param, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    db::{
        allowed_mime_types,
        shared_files::{
            self, CreateSharedFileInput, NumericInput, SharedFileLimits, SharedFileRow,
            SharedFileViolation,
        },
        timestamp::SqliteTimestamp,
        users,
    },
    error::AppError,
    i18n::{format_human_size, t, time_ago_in_words},
    middleware::{
        found_redirect, is_csrf_verified, request_meta, require_user,
        session_csrf::invalid_csrf_response, set_flash_notice, verify_csrf_token,
    },
    routes::{bad_request, internal_error, record_not_found, shared_file_error_messages},
    services::{
        filename_sanitizer::sanitize_filename,
        mime_sniffer::sniff_file,
        upload_streams::{StreamedBlob, TEXT_FIELD_CAP, drain, read_capped_text, stream_into_blob},
    },
    ui::{
        INPUT_CLASS, LABEL_CLASS, PRIMARY_BTN_FULL_CLASS, app_shell, clipboard_box, csrf_input,
        form_errors, render_html_response, shared_file_card, trusted_html,
    },
};

path_param!(upload_id);

#[route(GET "/")]
pub async fn root_dashboard(cx: &Cx) -> TopcoatResult<Response> {
    render_dashboard(cx, StatusCode::OK, Vec::new()).await
}

#[route(GET "/uploads/new")]
pub async fn uploads_new(cx: &Cx) -> TopcoatResult<Response> {
    render_dashboard(cx, StatusCode::OK, Vec::new()).await
}

pub(crate) fn shared_file_limits(state: &AppState) -> SharedFileLimits {
    let cfg = &state.config;
    SharedFileLimits {
        default_disk_quota_bytes: cfg.user_disk_quota_bytes,
        disk_quota_grace_bytes: cfg.disk_quota_grace_bytes,
        max_upload_size_bytes: cfg.max_upload_size_bytes,
        max_active_files_per_user: cfg.max_active_files_per_user,
    }
}

/// What the direct-upload form submitted.
#[derive(Default)]
struct DirectUpload {
    blob: Option<(String, u64, String)>,
    /// A file field with a filename but zero bytes (`uploaded.tempfile.size <= 0`).
    empty_file: bool,
    /// The file exceeded `max_upload_size_bytes`; its bytes were discarded.
    too_large: bool,
    filename: String,
    max_downloads: Option<String>,
    ttl_hours: Option<String>,
    saw_shared_file_param: bool,
}

/// `POST /uploads`: streams the `file` field straight into Active Storage.
///
/// Browser forms send `multipart/form-data` without `X-CSRF-Token`, so `SessionCsrfLayer` defers
/// verification to here: the `authenticity_token` field must be verified before any other field
/// (in particular the file body) is read.
#[route(POST "/uploads")]
pub async fn uploads_create(cx: &Cx, multipart: Option<Multipart>) -> TopcoatResult<Response> {
    let Some(mut multipart) = multipart else {
        let _auth = require_user(cx).await?;
        return Ok(bad_request());
    };

    let mut upload = DirectUpload::default();
    let state = context::<AppState>(cx);
    let mut authed: Option<i64> = None;

    let outcome: TopcoatResult<()> = async {
        while let Some(mut field) = multipart.next_field().await? {
            let name = field.name().unwrap_or_default().to_owned();

            if !is_csrf_verified(cx) {
                if name != "authenticity_token" {
                    return Err(CsrfRejected.into());
                }
                let token = read_capped_text(&mut field, TEXT_FIELD_CAP)
                    .await
                    .map_err(internal_error)?;
                if !verify_csrf_token(cx, &token) {
                    return Err(CsrfRejected.into());
                }
                continue;
            }

            if authed.is_none() {
                authed = Some(require_user(cx).await?.user.id);
            }

            match name.as_str() {
                "file" => {
                    let filename = field.file_name().unwrap_or_default().to_owned();
                    if filename.is_empty() || upload.blob.is_some() || upload.too_large {
                        drain(&mut field).await.map_err(internal_error)?;
                        continue;
                    }
                    upload.filename = filename;
                    match stream_into_blob(
                        &state.storage_disk,
                        &mut field,
                        state.config.max_upload_size_bytes,
                    )
                    .await
                    .map_err(internal_error)?
                    {
                        StreamedBlob::Stored { key, blob } if blob.byte_size == 0 => {
                            let _ = state.storage_disk.unlink(&key).await;
                            upload.empty_file = true;
                        }
                        StreamedBlob::Stored { key, blob } => {
                            upload.blob = Some((key, blob.byte_size, blob.checksum_md5_b64));
                        }
                        StreamedBlob::TooLarge { .. } => {
                            upload.too_large = true;
                        }
                    }
                }
                "shared_file[max_downloads]" => {
                    upload.saw_shared_file_param = true;
                    upload.max_downloads = Some(
                        read_capped_text(&mut field, TEXT_FIELD_CAP)
                            .await
                            .map_err(internal_error)?,
                    );
                }
                "shared_file[ttl_hours]" => {
                    upload.saw_shared_file_param = true;
                    upload.ttl_hours = Some(
                        read_capped_text(&mut field, TEXT_FIELD_CAP)
                            .await
                            .map_err(internal_error)?,
                    );
                }
                _ => drain(&mut field).await.map_err(internal_error)?,
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = outcome {
        if let Some((key, _, _)) = upload.blob.take() {
            let _ = state.storage_disk.unlink(&key).await;
        }
        if err.is::<CsrfRejected>() {
            return Ok(invalid_csrf_response());
        }
        return Err(err);
    }

    if !is_csrf_verified(cx) {
        return Ok(invalid_csrf_response());
    }
    let user_id = match authed {
        Some(id) => id,
        None => require_user(cx).await?.user.id,
    };

    if !upload.saw_shared_file_param {
        if let Some((key, _, _)) = upload.blob.take() {
            let _ = state.storage_disk.unlink(&key).await;
        }
        return Ok(bad_request());
    }

    let max_downloads = NumericInput::parse(upload.max_downloads.as_deref());
    let ttl_hours = NumericInput::parse(upload.ttl_hours.as_deref());
    let limits = shared_file_limits(state);

    if upload.empty_file {
        return render_dashboard(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![SharedFileViolation::FileSizePositive],
        )
        .await;
    }

    if upload.too_large {
        // Mirrors model validations for an oversized attachment without keeping its bytes.
        let mut violations = shared_files::validate_without_file(
            &state.db,
            user_id,
            max_downloads,
            ttl_hours,
            limits,
        )
        .await
        .map_err(internal_error)?;
        violations.retain(|v| {
            !matches!(
                v,
                SharedFileViolation::OriginalFilenameBlank
                    | SharedFileViolation::ContentTypeBlank
                    | SharedFileViolation::FileSizeBlank
                    | SharedFileViolation::FileSizeNotANumber
                    | SharedFileViolation::FileMustBeAttached
            )
        });
        let pos = violations
            .iter()
            .position(|v| matches!(v, SharedFileViolation::FileLimitExceeded))
            .unwrap_or(violations.len());
        violations.insert(
            pos,
            SharedFileViolation::FileSizeTooLarge {
                max: limits.max_upload_size_bytes,
            },
        );
        return render_dashboard(cx, StatusCode::UNPROCESSABLE_ENTITY, violations).await;
    }

    let Some((key, byte_size, checksum)) = upload.blob.take() else {
        let violations = shared_files::validate_without_file(
            &state.db,
            user_id,
            max_downloads,
            ttl_hours,
            limits,
        )
        .await
        .map_err(internal_error)?;
        return render_dashboard(cx, StatusCode::UNPROCESSABLE_ENTITY, violations).await;
    };

    match persist_blob_as_shared_file(
        state,
        user_id,
        &key,
        byte_size,
        &checksum,
        &upload.filename,
        max_downloads,
        ttl_hours,
    )
    .await
    {
        Ok(file) => Ok(found_redirect(format!("/uploads/{}", file.id))),
        Err(AppError::SharedFileInvalid(violations)) => {
            render_dashboard(cx, StatusCode::UNPROCESSABLE_ENTITY, violations).await
        }
        Err(e) => Err(internal_error(e)),
    }
}

#[derive(Debug)]
struct CsrfRejected;

impl std::fmt::Display for CsrfRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid authenticity token")
    }
}

impl std::error::Error for CsrfRejected {}

/// Sniffs the stored blob's MIME type, sanitizes the filename, and inserts the `SharedFile`.
/// Removes the blob from disk when validation or the insert fails.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_blob_as_shared_file(
    state: &AppState,
    user_id: i64,
    key: &str,
    byte_size: u64,
    checksum: &str,
    raw_filename: &str,
    max_downloads: NumericInput,
    ttl_hours: NumericInput,
) -> Result<SharedFileRow, AppError> {
    let result = async {
        let path = state.storage_disk.path_for(key)?;
        let content_type = sniff_file(&path, Some(raw_filename)).await?;
        let filename = sanitize_filename(raw_filename, Some(&content_type));
        let limits = shared_file_limits(state);
        shared_files::create_with_blob(
            &state.db,
            &CreateSharedFileInput {
                user_id,
                original_filename: &filename,
                content_type: &content_type,
                file_size: byte_size,
                max_downloads,
                ttl_hours,
                blob_key: key,
                blob_checksum: checksum,
                service_name: "local",
                default_disk_quota_bytes: limits.default_disk_quota_bytes,
                disk_quota_grace_bytes: limits.disk_quota_grace_bytes,
                max_upload_size_bytes: limits.max_upload_size_bytes,
                max_active_files_per_user: limits.max_active_files_per_user,
            },
        )
        .await
    }
    .await;
    if result.is_err() {
        let _ = state.storage_disk.unlink(key).await;
    }
    result
}

#[route(GET "/uploads/{upload_id}")]
pub async fn uploads_show(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let Some(file) = find_own_file(state, upload_id(cx), auth.user.id).await? else {
        return Ok(record_not_found());
    };
    let share_url = format!("{}/d/{}", request_meta(cx).base_url, file.download_hash);
    let qr_svg = crate::crypto::totp::render_qr_svg(&share_url).map_err(internal_error)?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(
                upload_show_view(file: file, share_url: share_url, qr_svg: qr_svg)
            )
        },
    )
    .await
}

#[route(DELETE "/uploads/{upload_id}")]
pub async fn uploads_destroy(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let Some(file) = find_own_file(state, upload_id(cx), auth.user.id).await? else {
        return Ok(record_not_found());
    };
    match shared_files::purge_shared_file(&state.db, file.id, Some(state.storage_disk.root())).await
    {
        Ok(_) | Err(AppError::NotFound(_)) => {}
        Err(e) => return Err(internal_error(e)),
    }
    set_flash_notice(
        cx,
        crate::i18n::resolve_plain(&t!(flash_uploads_destroy_notice), cx),
    );
    Ok(found_redirect("/uploads/new"))
}

/// `current_user.shared_files.find(params[:id])` (`Integer`-like ids only).
async fn find_own_file(
    state: &AppState,
    raw_id: &str,
    user_id: i64,
) -> TopcoatResult<Option<SharedFileRow>> {
    let Ok(id) = raw_id.trim().parse::<i64>() else {
        return Ok(None);
    };
    shared_files::find_by_id_for_user(state.db.pool(), id, user_id)
        .await
        .map_err(internal_error)
}

pub(crate) async fn render_dashboard(
    cx: &Cx,
    status: StatusCode,
    violations: Vec<SharedFileViolation>,
) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let now = SqliteTimestamp::now();
    let pool = state.db.pool();

    let storage_used = users::storage_used(pool, auth.user.id)
        .await
        .map_err(internal_error)?;
    let disk_quota = auth
        .user
        .effective_disk_quota(state.config.user_disk_quota_bytes);
    let active_files = shared_files::list_active_for_user(pool, auth.user.id, now)
        .await
        .map_err(internal_error)?;
    let inactive_files = shared_files::list_inactive_for_user(pool, auth.user.id, now)
        .await
        .map_err(internal_error)?;
    let accept = allowed_mime_types::enabled_types(pool)
        .await
        .map_err(internal_error)?
        .join(",");
    let errors = shared_file_error_messages(cx, &violations);

    render_html_response(
        cx,
        status,
        view! {
            app_shell(
                dashboard_view(
                    storage_used: storage_used,
                    disk_quota: disk_quota,
                    active_files: active_files,
                    inactive_files: inactive_files,
                    now: now,
                    accept: accept,
                    errors: errors
                )
            )
        },
    )
    .await
}

#[component]
#[allow(clippy::too_many_arguments)]
async fn dashboard_view(
    cx: &Cx,
    storage_used: u64,
    disk_quota: u64,
    active_files: Vec<SharedFileRow>,
    inactive_files: Vec<SharedFileRow>,
    now: SqliteTimestamp,
    accept: String,
    errors: Vec<String>,
) -> TopcoatResult<impl View> {
    let state = context::<AppState>(cx);
    #[allow(clippy::cast_precision_loss)]
    let usage_pct = if disk_quota > 0 {
        ((storage_used as f64 / disk_quota as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let bar_color = if usage_pct > 90.0 {
        "bg-danger"
    } else if usage_pct > 70.0 {
        "bg-warning"
    } else {
        "bg-success"
    };
    let bar_cls = format!("{bar_color} h-2.5 rounded-full transition-all duration-300");
    let width_style = format!("width: {}%", format_ruby_float(usage_pct));
    let used_human = format_human_size(storage_used);
    let total_human = format_human_size(disk_quota);

    let max_upload = state.config.max_upload_size_bytes;
    let max_upload_human = format_human_size(max_upload);
    let storage_remaining = disk_quota.saturating_sub(storage_used);
    let notice = crate::middleware::current_flash(cx).notice;

    Ok(view! {
        <div class="max-w-2xl mx-auto py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white mb-6">
                    (t!(uploads_new_heading))
                </h1>

                <div class="mb-6 p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                    <div class="flex justify-between items-center mb-2">
                        <span
                            class="text-sm font-medium text-gray-700 dark:text-gray-300"
                        >
                            (t!(shared_storage_label))
                        </span>
                        <span class="text-sm text-gray-500 dark:text-gray-400">
                            (t!(shared_storage_used, used: used_human, total: total_human))
                        </span>
                    </div>
                    <div class="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-2.5">
                        <div class=(bar_cls) style=(width_style)></div>
                    </div>
                    if usage_pct > 90.0 {
                        <p class="mt-2 text-xs text-danger font-medium">
                            (t!(shared_storage_almost_full))
                        </p>
                    }
                </div>

                if let Some(msg) = notice {
                    <div
                        class="bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg p-3 mb-4 text-sm text-green-700 dark:text-green-300"
                    >
                        (msg)
                    </div>
                }

                form_errors(errors: errors)

                <form
                    class="space-y-6"
                    data-controller="upload"
                    data-action="submit->upload#submit"
                    data-upload-max-file-size-value=(max_upload.to_string())
                    data-upload-chunk-size-value=(state.config.upload_chunk_size_bytes.to_string(

                    ))
                    data-upload-chunk-start-url-value="/uploads/chunked/start"
                    data-upload-chunk-url-template-value="/uploads/chunked/:id/chunks"
                    data-upload-chunk-complete-url-template-value="/uploads/chunked/:id/complete"
                    data-upload-storage-remaining-value=(storage_remaining.to_string())
                    data-upload-error-too-large-value=(t!(
                        uploads_new_error_too_large,
                        size: max_upload_human.clone(),
                    ))
                    data-upload-error-quota-exceeded-value=(t!(uploads_new_error_quota_exceeded))
                    data-upload-error-invalid-filename-value=(t!(uploads_new_error_invalid_filename))
                    data-upload-progress-preparing-value=(t!(uploads_new_progress_preparing))
                    data-upload-progress-uploading-value=(t!(uploads_new_progress_uploading))
                    data-upload-progress-processing-value=(t!(uploads_new_progress_processing))
                    enctype="multipart/form-data"
                    action="/uploads"
                    accept-charset="UTF-8"
                    method="post"
                >
                    csrf_input()

                    <div
                        class="border-2 border-dashed border-gray-300 dark:border-gray-600 rounded-xl p-8 text-center transition-colors"
                        data-upload-target="dropzone"
                        data-action="dragover->upload#dragover dragenter->upload#dragenter dragleave->upload#dragleave drop->upload#drop"
                    >
                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            class="mx-auto h-12 w-12 text-gray-400"
                            fill="none"
                            viewBox="0 0 24 24"
                            stroke="currentColor"
                        >
                            <path
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                stroke-width="2"
                                d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12"
                            ></path>
                        </svg>
                        <p class="mt-2 text-gray-600 dark:text-gray-400">
                            (t!(uploads_new_drag_drop))
                        </p>
                        <input
                            accept=(accept)
                            class="mt-2 block mx-auto text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-sm file:font-semibold file:bg-primary file:text-white hover:file:bg-primary-hover file:cursor-pointer"
                            data-upload-target="input"
                            data-action="change->upload#fileSelected"
                            type="file"
                            name="file"
                            id="file"
                        >
                        <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                            (t!(uploads_new_max_file_size, size: max_upload_human))
                        </p>

                        <div
                            data-upload-target="error"
                            class="hidden mt-4 p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg text-sm text-red-700 dark:text-red-300 font-medium"
                        ></div>

                        <div
                            data-upload-target="preview"
                            class="hidden mt-4 p-3 bg-gray-50 dark:bg-gray-800 rounded-lg text-left"
                        >
                            <p
                                class="text-sm font-medium text-gray-900 dark:text-white"
                                data-upload-target="filename"
                            ></p>
                            <p
                                class="text-xs text-gray-500 dark:text-gray-400"
                                data-upload-target="filesize"
                            ></p>
                        </div>

                        <div data-upload-target="progress" class="hidden mt-4">
                            <div
                                class="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-2"
                            >
                                <div
                                    data-upload-target="progressBar"
                                    class="bg-primary h-2 rounded-full transition-all duration-300"
                                    style="width: 0%"
                                ></div>
                            </div>
                            <p
                                class="text-sm text-gray-500 dark:text-gray-400 mt-1"
                                data-upload-target="progressText"
                            >
                                (t!(uploads_new_progress_idle))
                            </p>
                        </div>
                    </div>

                    <div class="grid grid-cols-2 gap-4">
                        <div>
                            <label class=(LABEL_CLASS) for="shared_file_max_downloads">
                                (t!(uploads_new_max_downloads))
                            </label>
                            <input
                                min="1"
                                max="10"
                                value="5"
                                class=(INPUT_CLASS)
                                type="number"
                                name="shared_file[max_downloads]"
                                id="shared_file_max_downloads"
                            >
                        </div>
                        <div>
                            <label class=(LABEL_CLASS) for="shared_file_ttl_hours">
                                (t!(uploads_new_ttl_hours))
                            </label>
                            <input
                                min="1"
                                max="24"
                                value="24"
                                class=(INPUT_CLASS)
                                type="number"
                                name="shared_file[ttl_hours]"
                                id="shared_file_ttl_hours"
                            >
                        </div>
                    </div>

                    <input
                        type="submit"
                        name="commit"
                        value=(t!(uploads_new_submit))
                        class=(PRIMARY_BTN_FULL_CLASS)
                        data-upload-target="submit"
                        data-disable-with=(t!(uploads_new_submit))
                    >
                </form>
            </div>

            <div id="toast_notifications" class="fixed top-20 right-4 z-50 space-y-2"></div>

            if !active_files.is_empty() {
                <h2
                    class="text-lg font-semibold text-gray-900 dark:text-white mt-8 mb-3"
                >
                    (t!(uploads_new_active_files))
                </h2>
                <div class="space-y-3">
                    for file in active_files {
                        shared_file_card(file: file, now: now)
                    }
                </div>
            }

            if !inactive_files.is_empty() {
                <h2
                    class="text-lg font-semibold text-gray-500 dark:text-gray-400 mt-8 mb-3"
                >
                    (t!(uploads_new_expired_exhausted))
                </h2>
                <div class="space-y-3 opacity-60">
                    for file in inactive_files {
                        shared_file_card(file: file, now: now)
                    }
                </div>
            }
        </div>
    })
}

/// Ruby `Float#to_s` for the usage percentage (`0.0`, `12.5`, `33.33333333333333`).
fn format_ruby_float(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}

#[component]
async fn upload_show_view(
    cx: &Cx,
    file: SharedFileRow,
    share_url: String,
    qr_svg: String,
) -> TopcoatResult<impl View> {
    let size = format_human_size(u64::try_from(file.file_size.max(0)).unwrap_or(0));
    let loc_code = locale(cx).id().to_string();
    let expires = time_ago_in_words(
        file.expires_at.as_timestamp(),
        SqliteTimestamp::now().as_timestamp(),
        &loc_code,
    );
    let downloads = format!("{}/{}", file.download_count, file.max_downloads);

    Ok(view! {
        <div class="max-w-2xl mx-auto py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <div class="text-center mb-6">
                    <div
                        class="inline-flex items-center justify-center w-16 h-16 rounded-full bg-green-100 dark:bg-green-900/30 mb-4"
                    >
                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            class="h-8 w-8 text-green-600 dark:text-green-400"
                            fill="none"
                            viewBox="0 0 24 24"
                            stroke="currentColor"
                        >
                            <path
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                stroke-width="2"
                                d="M5 13l4 4L19 7"
                            ></path>
                        </svg>
                    </div>
                    <h1 class="text-2xl font-bold text-gray-900 dark:text-white">
                        (t!(uploads_show_heading))
                    </h1>
                </div>

                <div class="bg-gray-50 dark:bg-gray-800 rounded-lg p-4 mb-6">
                    <dl class="space-y-2 text-sm">
                        <div class="flex justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">
                                (t!(uploads_show_filename))
                            </dt>
                            <dd class="font-medium text-gray-900 dark:text-white">
                                (file.original_filename)
                            </dd>
                        </div>
                        <div class="flex justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">
                                (t!(uploads_show_size))
                            </dt>
                            <dd class="font-medium text-gray-900 dark:text-white">
                                (size)
                            </dd>
                        </div>
                        <div class="flex justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">
                                (t!(uploads_show_downloads))
                            </dt>
                            <dd class="font-medium text-gray-900 dark:text-white">
                                (downloads)
                            </dd>
                        </div>
                        <div class="flex justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">
                                (t!(uploads_show_expires))
                            </dt>
                            <dd class="font-medium text-gray-900 dark:text-white">
                                (expires)
                            </dd>
                        </div>
                    </dl>
                </div>

                clipboard_box(
                    value: share_url,
                    label: Some(
                        crate::i18n::resolve_plain(&t!(uploads_show_share_link), cx),
                    )
                )

                <div class="text-center mb-6">
                    <p
                        class="text-sm font-medium text-gray-700 dark:text-gray-300 mb-3"
                    >
                        (t!(uploads_show_qr_code))
                    </p>
                    <div class="inline-block bg-white p-4 rounded-lg">
                        (trusted_html(qr_svg))
                    </div>
                </div>

                <div class="flex justify-center">
                    <a
                        class="py-3 px-8 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors text-center"
                        href="/uploads/new"
                    >
                        (t!(uploads_show_back_to_home))
                    </a>
                </div>
            </div>
        </div>
    })
}

#[cfg(test)]
mod tests {
    use super::format_ruby_float;

    #[test]
    fn ruby_float_formatting() {
        assert_eq!(format_ruby_float(0.0), "0.0");
        assert_eq!(format_ruby_float(100.0), "100.0");
        assert_eq!(format_ruby_float(12.5), "12.5");
    }
}
