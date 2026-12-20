//! `Admin::*` controllers: users, invitations, shared files, allowed MIME types.
//! Every action runs `require_admin` first (`Admin::ApplicationController`).

use jiff::civil::DateTime;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, path_param, request::uri, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::tokens::random_hex,
    db::{
        allowed_mime_types::{self, AllowedMimeTypeRow},
        invitations::{self, InvitationWithUsedBy},
        shared_files::{self, SharedFileRow, SharedFileWithOwner},
        timestamp::SqliteTimestamp,
        users::{self, AdminUserSummary, UserRow, is_valid_email, normalize_email},
    },
    error::AppError,
    i18n::{format_human_size, resolve_plain, t, truncate_chars},
    middleware::{
        UrlForm, current_flash, found_redirect, request_meta, require_admin, set_flash_alert,
        set_flash_invitation_url, set_flash_notice, set_flash_temp_password,
    },
    routes::{bad_request, internal_error, record_not_found},
    ui::{
        INPUT_CLASS, LABEL_CLASS, StatusBadgeKind, app_shell, clipboard_box, flash_banners,
        form_errors, render_html_response, status_badge,
    },
};

path_param!(admin_id);

const GIGABYTE: f64 = 1_073_741_824.0;
const TH_CLASS: &str = "px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider";
const SECONDARY_BTN_CLASS: &str = "py-2 px-4 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 font-semibold rounded-lg hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors";
const SUBMIT_BTN_CLASS: &str = "py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer";
const DANGER_LINK_CLASS: &str = "text-red-600 hover:text-red-800 dark:text-red-400";

/// Rails' `(bytes.to_f / 1.gigabyte).round(1)` as shown in the quota field.
fn quota_gb_string(bytes: i64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let gb = bytes as f64 / GIGABYTE;
    format!("{:.1}", (gb * 10.0).round() / 10.0)
}

fn parse_id(raw: &str) -> Option<i64> {
    raw.trim().parse().ok()
}

fn plain(cx: &Cx, tr: &topcoat::l10n::Translation<'_>) -> String {
    resolve_plain(tr, cx)
}

// ============================================================================
// Users
// ============================================================================

#[route(GET "/admin")]
pub async fn admin_root(cx: &Cx) -> TopcoatResult<Response> {
    users_index_response(cx).await
}

#[route(GET "/admin/users")]
pub async fn admin_users_index(cx: &Cx) -> TopcoatResult<Response> {
    users_index_response(cx).await
}

async fn users_index_response(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let state = context::<AppState>(cx);
    let rows = users::list_admin_summaries(state.db.pool())
        .await
        .map_err(internal_error)?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(users_index_view(users: rows)) },
    )
    .await
}

/// `resources :users` routes `new`/`create`, but the controller has no such actions
/// (`AbstractController::ActionNotFound` -> 404 page, raised before any callback).
#[route(GET "/admin/users/new")]
pub async fn admin_users_new(cx: &Cx) -> TopcoatResult<Response> {
    let _ = cx;
    Ok(record_not_found())
}

#[route(POST "/admin/users")]
pub async fn admin_users_create(cx: &Cx) -> TopcoatResult<Response> {
    let _ = cx;
    Ok(record_not_found())
}

async fn find_user(cx: &Cx) -> TopcoatResult<Option<UserRow>> {
    let Some(id) = parse_id(admin_id(cx)) else {
        return Ok(None);
    };
    users::find_by_id(context::<AppState>(cx).db.pool(), id)
        .await
        .map_err(internal_error)
}

#[route(GET "/admin/users/{admin_id}")]
pub async fn admin_users_show(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    let state = context::<AppState>(cx);
    let files = shared_files::list_all_for_user(state.db.pool(), user.id)
        .await
        .map_err(internal_error)?;
    let used_bytes = users::storage_used(state.db.pool(), user.id)
        .await
        .map_err(internal_error)?;
    let quota = user.effective_disk_quota(state.config.user_disk_quota_bytes);
    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(
                user_show_view(
                    user: user,
                    files: files,
                    used_bytes: used_bytes,
                    quota: quota
                )
            )
        },
    )
    .await
}

#[route(GET "/admin/users/{admin_id}/edit")]
pub async fn admin_users_edit(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    let quota_gb = user.disk_quota_bytes.map(quota_gb_string);
    let form = UserForm {
        id: user.id,
        email_address: user.email_address,
        role: user.role,
        quota_gb,
    };
    render_user_edit(cx, StatusCode::OK, form, Vec::new()).await
}

struct UserForm {
    id: i64,
    email_address: String,
    role: String,
    quota_gb: Option<String>,
}

async fn render_user_edit(
    cx: &Cx,
    status: StatusCode,
    form: UserForm,
    errors: Vec<String>,
) -> TopcoatResult<Response> {
    let default_bytes = context::<AppState>(cx).config.user_disk_quota_bytes;
    let default_gb = quota_gb_string(i64::try_from(default_bytes).unwrap_or(i64::MAX));
    render_html_response(
        cx,
        status,
        view! {
            app_shell(
                user_edit_view(
                    id: form.id,
                    email_address: form.email_address,
                    role: form.role,
                    quota_gb: form.quota_gb,
                    default_gb: default_gb,
                    errors: errors
                )
            )
        },
    )
    .await
}

/// Ruby `String#to_f`: parses the longest leading decimal number, `0.0` when there is none.
fn ruby_to_f(raw: &str) -> f64 {
    let s = raw.trim_start();
    let bytes = s.as_bytes();
    let mut end = 0;
    if end < bytes.len() && (bytes[end] == b'+' || bytes[end] == b'-') {
        end += 1;
    }
    let digits_start = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end < bytes.len() && bytes[end] == b'.' {
        let mut frac = end + 1;
        while frac < bytes.len() && bytes[frac].is_ascii_digit() {
            frac += 1;
        }
        if frac > end + 1 {
            end = frac;
        }
    }
    if end == digits_start {
        return 0.0;
    }
    s[..end].parse().unwrap_or(0.0)
}

#[route([POST, PATCH, PUT] "/admin/users/{admin_id}")]
pub async fn admin_users_update(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    if !form.has_group("user") {
        return Ok(bad_request());
    }

    let email = form
        .get("user[email_address]")
        .map_or_else(|| user.email_address.clone(), normalize_email);
    let role = form
        .get("user[role]")
        .map_or_else(|| user.role.clone(), str::to_owned);
    let quota_bytes = match form.get("user[disk_quota_gb]") {
        None => user.disk_quota_bytes,
        Some(raw) if raw.trim().is_empty() => None,
        #[allow(clippy::cast_possible_truncation)]
        Some(raw) => Some((ruby_to_f(raw) * GIGABYTE).round() as i64),
    };
    let user_path = format!("/admin/users/{}", user.id);
    let state = context::<AppState>(cx);

    let mut errors = Vec::new();
    if email.is_empty() {
        errors.push(plain(cx, &t!(validation_email_blank)));
    }
    if !is_valid_email(&email) {
        errors.push(plain(cx, &t!(validation_email_invalid)));
    }
    if role != "admin" && role != "user" {
        errors.push(plain(cx, &t!(validation_role_invalid)));
    }

    // The last-admin check runs before validations (`removing_last_admin?`).
    if user.is_admin()
        && role == "user"
        && users::count_admins(state.db.pool())
            .await
            .map_err(internal_error)?
            <= 1
    {
        set_flash_alert(cx, plain(cx, &t!(flash_admin_users_update_last_admin_role)));
        return Ok(found_redirect(user_path));
    }

    if errors.is_empty() {
        match users::update_admin_fields(&state.db, user.id, &email, &role, quota_bytes).await {
            Ok(_) => {
                set_flash_notice(cx, plain(cx, &t!(flash_admin_users_update_notice)));
                return Ok(found_redirect(user_path));
            }
            Err(AppError::Forbidden(_)) => {
                set_flash_alert(cx, plain(cx, &t!(flash_admin_users_update_last_admin_role)));
                return Ok(found_redirect(user_path));
            }
            Err(AppError::Validation(msg)) if msg.contains("taken") => {
                errors.push(plain(cx, &t!(validation_email_taken)));
            }
            Err(AppError::NotFound(_)) => return Ok(record_not_found()),
            Err(e) => return Err(internal_error(e)),
        }
    }

    let quota_gb = form
        .get("user[disk_quota_gb]")
        .map(str::to_owned)
        .or_else(|| user.disk_quota_bytes.map(quota_gb_string))
        .filter(|s| !s.trim().is_empty());
    let form = UserForm {
        id: user.id,
        email_address: email,
        role,
        quota_gb,
    };
    render_user_edit(cx, StatusCode::UNPROCESSABLE_ENTITY, form, errors).await
}

#[route(POST "/admin/users/{admin_id}/delete")]
pub async fn admin_users_destroy_post(cx: &Cx) -> TopcoatResult<Response> {
    destroy_admin_user_handler(cx).await
}

#[route(DELETE "/admin/users/{admin_id}")]
pub async fn admin_users_destroy(cx: &Cx) -> TopcoatResult<Response> {
    destroy_admin_user_handler(cx).await
}

async fn destroy_admin_user_handler(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    let state = context::<AppState>(cx);
    match users::delete_user_cascade(&state.db, user.id, Some(state.storage_disk.root())).await {
        Ok(_) => {
            state.notifications.disconnect_user(user.id);
            set_flash_notice(cx, plain(cx, &t!(flash_admin_users_destroy_notice)));
            Ok(found_redirect("/admin/users"))
        }
        Err(AppError::Forbidden(_)) => {
            set_flash_alert(cx, plain(cx, &t!(flash_admin_users_destroy_last_admin)));
            Ok(found_redirect(format!("/admin/users/{}", user.id)))
        }
        Err(AppError::NotFound(_)) => Ok(record_not_found()),
        Err(e) => Err(internal_error(e)),
    }
}

#[route(POST "/admin/users/{admin_id}/ban")]
pub async fn admin_users_ban(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    let state = context::<AppState>(cx);
    let user_path = format!("/admin/users/{}", user.id);
    match users::ban_user(&state.db, user.id).await {
        Ok(()) => {
            state.notifications.disconnect_user(user.id);
            set_flash_notice(cx, plain(cx, &t!(flash_admin_users_ban_notice)));
        }
        Err(AppError::Forbidden(_)) => {
            set_flash_alert(cx, plain(cx, &t!(flash_admin_users_ban_last_admin)));
        }
        Err(AppError::NotFound(_)) => return Ok(record_not_found()),
        Err(e) => return Err(internal_error(e)),
    }
    Ok(found_redirect(user_path))
}

#[route(POST "/admin/users/{admin_id}/unban")]
pub async fn admin_users_unban(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    users::unban_user(context::<AppState>(cx).db.pool(), user.id)
        .await
        .map_err(internal_error)?;
    set_flash_notice(cx, plain(cx, &t!(flash_admin_users_unban_notice)));
    Ok(found_redirect(format!("/admin/users/{}", user.id)))
}

#[route(POST "/admin/users/{admin_id}/reset_password")]
pub async fn admin_users_reset_password(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(user) = find_user(cx).await? else {
        return Ok(record_not_found());
    };
    let state = context::<AppState>(cx);
    let new_password = random_hex(8);
    if !users::admin_reset_password(&state.db, user.id, &new_password)
        .await
        .map_err(internal_error)?
    {
        return Ok(record_not_found());
    }
    state.notifications.disconnect_user(user.id);
    set_flash_temp_password(cx, new_password);
    Ok(found_redirect(format!("/admin/users/{}", user.id)))
}

// ============================================================================
// Invitations
// ============================================================================

#[route(GET "/admin/invitations")]
pub async fn admin_invitations_index(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let rows = invitations::list_all_with_used_by(context::<AppState>(cx).db.pool())
        .await
        .map_err(internal_error)?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(invitations_index_view(invitations: rows)) },
    )
    .await
}

#[route(GET "/admin/invitations/new")]
pub async fn admin_invitations_new(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(invitation_new_view()) },
    )
    .await
}

/// Parses a `datetime-local` value (`YYYY-MM-DDTHH:MM[:SS]`) in UTC (`config.time_zone = "UTC"`).
fn parse_datetime_local(raw: &str) -> Option<SqliteTimestamp> {
    let trimmed = raw.trim();
    let dt = DateTime::strptime("%Y-%m-%dT%H:%M:%S", trimmed)
        .or_else(|_| DateTime::strptime("%Y-%m-%dT%H:%M", trimmed))
        .or_else(|_| DateTime::strptime("%Y-%m-%d %H:%M:%S", trimmed))
        .ok()?;
    let ts = dt
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .ok()?
        .timestamp();
    Some(SqliteTimestamp::from_timestamp(ts))
}

#[route(POST "/admin/invitations")]
pub async fn admin_invitations_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_admin(cx).await?;
    let state = context::<AppState>(cx);
    let expires_at = match form.get("invitation[expires_at]") {
        None => Some(SqliteTimestamp::now().add_hours(7 * 24)),
        Some(raw) => parse_datetime_local(raw),
    };
    let Some(expires_at) = expires_at else {
        return render_html_response(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            view! { app_shell(invitation_new_view()) },
        )
        .await;
    };
    let invitation = invitations::create(state.db.pool(), auth.user.id, expires_at)
        .await
        .map_err(internal_error)?;
    set_flash_notice(cx, plain(cx, &t!(flash_admin_invitations_create_notice)));
    set_flash_invitation_url(
        cx,
        format!("{}/register/{}", request_meta(cx).base_url, invitation.code),
    );
    Ok(found_redirect("/admin/invitations"))
}

#[route([POST, DELETE] "/admin/invitations/{admin_id}")]
pub async fn admin_invitations_destroy(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(id) = parse_id(admin_id(cx)) else {
        return Ok(record_not_found());
    };
    let deleted = invitations::delete(context::<AppState>(cx).db.pool(), id)
        .await
        .map_err(internal_error)?;
    if !deleted {
        return Ok(record_not_found());
    }
    set_flash_notice(cx, plain(cx, &t!(flash_admin_invitations_destroy_notice)));
    Ok(found_redirect("/admin/invitations"))
}

// ============================================================================
// Shared files
// ============================================================================

#[route(GET "/admin/shared_files")]
pub async fn admin_shared_files_index(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let rows = shared_files::list_all_with_owner(context::<AppState>(cx).db.pool())
        .await
        .map_err(internal_error)?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(shared_files_index_view(files: rows, now: SqliteTimestamp::now()))
        },
    )
    .await
}

async fn find_shared_file(cx: &Cx) -> TopcoatResult<Option<SharedFileWithOwner>> {
    let Some(id) = parse_id(admin_id(cx)) else {
        return Ok(None);
    };
    shared_files::find_by_id_with_owner(context::<AppState>(cx).db.pool(), id)
        .await
        .map_err(internal_error)
}

#[route(GET "/admin/shared_files/{admin_id}")]
pub async fn admin_shared_files_show(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(file) = find_shared_file(cx).await? else {
        return Ok(record_not_found());
    };
    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(shared_file_show_view(file: file, now: SqliteTimestamp::now()))
        },
    )
    .await
}

#[route([POST, DELETE] "/admin/shared_files/{admin_id}")]
pub async fn admin_shared_files_destroy(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(file) = find_shared_file(cx).await? else {
        return Ok(record_not_found());
    };
    let state = context::<AppState>(cx);
    match shared_files::purge_shared_file(&state.db, file.id, Some(state.storage_disk.root())).await
    {
        Ok(_) | Err(AppError::NotFound(_)) => {}
        Err(e) => return Err(internal_error(e)),
    }
    set_flash_notice(cx, plain(cx, &t!(flash_admin_shared_files_destroy_notice)));
    Ok(found_redirect("/admin/shared_files"))
}

// ============================================================================
// Allowed MIME types
// ============================================================================

#[route(GET "/admin/allowed_mime_types")]
pub async fn admin_mime_types_index(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let rows = allowed_mime_types::list_all(context::<AppState>(cx).db.pool())
        .await
        .map_err(internal_error)?;
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(mime_types_index_view(mime_types: rows)) },
    )
    .await
}

#[route(GET "/admin/allowed_mime_types/new")]
pub async fn admin_mime_types_new(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    render_mime_type_new(cx, StatusCode::OK, MimeForm::default(), Vec::new()).await
}

#[derive(Default)]
struct MimeForm {
    mime_type: String,
    description: String,
    enabled: bool,
}

async fn render_mime_type_new(
    cx: &Cx,
    status: StatusCode,
    form: MimeForm,
    errors: Vec<String>,
) -> TopcoatResult<Response> {
    render_html_response(
        cx,
        status,
        view! {
            app_shell(
                mime_type_new_view(
                    mime_type: form.mime_type,
                    description: form.description,
                    enabled: form.enabled,
                    errors: errors
                )
            )
        },
    )
    .await
}

#[route(POST "/admin/allowed_mime_types")]
pub async fn admin_mime_types_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    if !form.has_group("allowed_mime_type") {
        return Ok(bad_request());
    }
    let mime_type = form
        .get_str("allowed_mime_type[mime_type]")
        .trim()
        .to_owned();
    let description = form.get_str("allowed_mime_type[description]").to_owned();
    let enabled = form
        .get("allowed_mime_type[enabled]")
        .is_none_or(|_| form.get_bool("allowed_mime_type[enabled]"));

    let result = allowed_mime_types::create(
        context::<AppState>(cx).db.pool(),
        &mime_type,
        Some(&description),
        enabled,
    )
    .await;
    let error = match result {
        Ok(_) => {
            set_flash_notice(
                cx,
                plain(cx, &t!(flash_admin_allowed_mime_types_create_notice)),
            );
            return Ok(found_redirect("/admin/allowed_mime_types"));
        }
        Err(AppError::Validation(msg)) if msg.contains("blank") => {
            plain(cx, &t!(validation_mime_type_blank))
        }
        Err(AppError::Validation(msg)) if msg.contains("taken") => {
            plain(cx, &t!(validation_mime_type_taken))
        }
        Err(e) => return Err(internal_error(e)),
    };
    let form = MimeForm {
        mime_type,
        description,
        enabled,
    };
    render_mime_type_new(cx, StatusCode::UNPROCESSABLE_ENTITY, form, vec![error]).await
}

#[route([POST, DELETE] "/admin/allowed_mime_types/{admin_id}")]
pub async fn admin_mime_types_destroy(cx: &Cx) -> TopcoatResult<Response> {
    require_admin(cx).await?;
    let Some(id) = parse_id(admin_id(cx)) else {
        return Ok(record_not_found());
    };
    let deleted = allowed_mime_types::delete(context::<AppState>(cx).db.pool(), id)
        .await
        .map_err(internal_error)?;
    if !deleted {
        return Ok(record_not_found());
    }
    set_flash_notice(
        cx,
        plain(cx, &t!(flash_admin_allowed_mime_types_destroy_notice)),
    );
    Ok(found_redirect("/admin/allowed_mime_types"))
}

// ============================================================================
// Views
// ============================================================================

#[component]
async fn admin_nav(cx: &Cx) -> TopcoatResult<impl View> {
    let path = uri(cx).path().to_owned();
    let tab = |prefix: &str| {
        let active = path.starts_with(prefix);
        let state_cls = if active {
            "border-primary text-primary"
        } else {
            "border-transparent text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:border-gray-300"
        };
        format!("px-4 py-3 text-sm font-medium border-b-2 -mb-px transition-colors {state_cls}")
    };
    let (users_cls, inv_cls, files_cls, mime_cls) = (
        tab("/admin/users"),
        tab("/admin/invitations"),
        tab("/admin/shared_files"),
        tab("/admin/allowed_mime_types"),
    );
    Ok(view! {
        <nav
            class="mb-6 flex items-center gap-1 border-b border-gray-200 dark:border-gray-700"
        >
            <a class=(users_cls) href="/admin/users">(t!(admin_nav_users))</a>
            <a class=(inv_cls) href="/admin/invitations">(t!(admin_nav_invitations))</a>
            <a class=(files_cls) href="/admin/shared_files">(t!(admin_nav_files))</a>
            <a class=(mime_cls) href="/admin/allowed_mime_types">
                (t!(admin_nav_mime_types))
            </a>
        </nav>
    })
}

/// `button_to label, path, method:, class:, data: { turbo_confirm: }`.
#[component]
async fn button_to(
    cx: &Cx,
    label: String,
    action: String,
    class: &'static str,
    #[default] method: Option<&'static str>,
    #[default] confirm: Option<String>,
) -> TopcoatResult<impl View> {
    let _ = (cx, method);
    Ok(view! {
        <form class="button_to" method="post" action=(action)>
            <button class=(class) data-turbo-confirm=(confirm) type="submit">
                (label)
            </button>
        </form>
    })
}

#[component]
async fn users_index_view(cx: &Cx, users: Vec<AdminUserSummary>) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <div class="max-w-6xl mx-auto px-4 py-8">
            admin_nav()
            <h1 class="text-3xl font-bold text-gray-900 dark:text-white mb-6">
                (t!(admin_users_index_heading))
            </h1>

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow overflow-hidden"
            >
                <table class="w-full">
                    <thead class="bg-gray-50 dark:bg-gray-800">
                        <tr>
                            <th class=(TH_CLASS)>(t!(admin_users_index_email))</th>
                            <th class=(TH_CLASS)>(t!(admin_users_index_role))</th>
                            <th class=(TH_CLASS)>(t!(admin_users_index_status))</th>
                            <th class=(TH_CLASS)>(t!(admin_users_index_usage))</th>
                            <th class=(TH_CLASS)>(t!(admin_users_index_created))</th>
                            <th class=(TH_CLASS)>(t!(admin_users_index_actions))</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                        for user in users {
                            let role_cls = if user.role == "admin" {
                                "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-purple-100 text-purple-800 dark:bg-purple-900/30 dark:text-purple-300"
                            } else {
                                "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300"
                            };
                            let usage = format!(
                                "{} {} / {}",
                                user.files_count,
                                if user.files_count == 1 { "file" } else { "files" },
                                format_human_size(
                                    u64::try_from(user.total_storage.max(0)).unwrap_or(0),
                                ),
                            );
                            let created = user
                                .created_at
                                .as_timestamp()
                                .strftime("%Y-%m-%d")
                                .to_string();
                            let show_url = format!("/admin/users/{}", user.id);
                            <tr>
                                <td
                                    class="px-6 py-4 text-sm text-gray-900 dark:text-white"
                                >
                                    (user.email_address)
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    <span class=(role_cls)>(user.role)</span>
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    if user.banned {
                                        status_badge(kind: StatusBadgeKind::Banned)
                                    } else {
                                        status_badge(kind: StatusBadgeKind::Active)
                                    }
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (usage)
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (created)
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    <a class="text-primary hover:underline" href=(show_url)>
                                        (t!(shared_actions_view))
                                    </a>
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    })
}

#[component]
async fn user_show_view(
    cx: &Cx,
    user: UserRow,
    files: Vec<SharedFileRow>,
    used_bytes: u64,
    quota: u64,
) -> TopcoatResult<impl View> {
    let temp_password = current_flash(cx).temp_password;
    let base = format!("/admin/users/{}", user.id);
    let storage = format!(
        "{} / {}",
        format_human_size(used_bytes),
        format_human_size(quota)
    );
    let file_count = files.len();
    let banned = user.banned;
    Ok(view! {
        <div class="max-w-4xl mx-auto px-4 py-8 space-y-6">
            <div class="flex items-center justify-between">
                <h1 class="text-3xl font-bold text-gray-900 dark:text-white">
                    (&user.email_address)
                </h1>
                <a class="text-primary hover:underline" href="/admin/users">
                    (t!(shared_actions_back))
                </a>
            </div>

            flash_banners(with_margin_bottom: false)

            if let Some(pw) = temp_password {
                <div
                    class="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg p-4 text-sm"
                >
                    <p class="font-semibold text-yellow-800 dark:text-yellow-300">
                        (t!(admin_users_show_temp_password_heading))
                    </p>
                    <code
                        class="block mt-1 font-mono text-lg text-yellow-900 dark:text-yellow-100 select-all"
                    >
                        (pw)
                    </code>
                    <p class="mt-2 text-yellow-600 dark:text-yellow-400">
                        (t!(admin_users_show_temp_password_warning))
                    </p>
                </div>
            }

            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6">
                <dl class="grid grid-cols-2 gap-4 text-sm">
                    <div>
                        <dt class="text-gray-500 dark:text-gray-400">
                            (t!(admin_users_show_role))
                        </dt>
                        <dd class="font-medium text-gray-900 dark:text-white">
                            (&user.role)
                        </dd>
                    </div>
                    <div>
                        <dt class="text-gray-500 dark:text-gray-400">
                            (t!(admin_users_show_status))
                        </dt>
                        <dd class="font-medium">
                            if banned {
                                (t!(shared_status_banned))
                            } else {
                                (t!(shared_status_active))
                            }
                        </dd>
                    </div>
                    <div>
                        <dt class="text-gray-500 dark:text-gray-400">
                            (t!(admin_users_show_two_factor))
                        </dt>
                        <dd class="font-medium">
                            if user.otp_required {
                                (t!(shared_status_enabled))
                            } else {
                                (t!(shared_status_disabled))
                            }
                        </dd>
                    </div>
                    <div>
                        <dt class="text-gray-500 dark:text-gray-400">
                            (t!(admin_users_show_files))
                        </dt>
                        <dd class="font-medium">(file_count)</dd>
                    </div>
                    <div>
                        <dt class="text-gray-500 dark:text-gray-400">
                            (t!(admin_users_show_storage))
                        </dt>
                        <dd class="font-medium">
                            (storage)
                            if user.disk_quota_bytes.is_some() {
                                " "
                                <span class="text-xs text-gray-400">
                                    (t!(admin_users_show_custom_quota))
                                </span>
                            }
                        </dd>
                    </div>
                </dl>
            </div>

            <div class="flex gap-3">
                if banned {
                    button_to(
                        label: plain(cx, &t!(admin_users_show_unban)),
                        action: format!("{base}/unban"),
                        class: "py-2 px-4 bg-green-600 hover:bg-green-700 text-white font-semibold rounded-lg transition-colors"
                    )
                } else {
                    button_to(
                        label: plain(cx, &t!(admin_users_show_ban)),
                        action: format!("{base}/ban"),
                        class: "py-2 px-4 bg-red-600 hover:bg-red-700 text-white font-semibold rounded-lg transition-colors",
                        confirm: Some(plain(cx, &t!(shared_confirm_ban_user)))
                    )
                }
                button_to(
                    label: plain(cx, &t!(admin_users_show_reset_password)),
                    action: format!("{base}/reset_password"),
                    class: "py-2 px-4 bg-yellow-600 hover:bg-yellow-700 text-white font-semibold rounded-lg transition-colors",
                    confirm: Some(plain(cx, &t!(shared_confirm_reset_password)))
                )
                <a class=(SECONDARY_BTN_CLASS) href=(format!("{base}/edit"))>
                    (t!(shared_actions_edit))
                </a>
            </div>

            if !files.is_empty() {
                <h2 class="text-xl font-semibold text-gray-900 dark:text-white">
                    (t!(admin_users_show_files))
                </h2>
                <div class="space-y-2">
                    for sf in files {
                        <div
                            class="bg-gray-50 dark:bg-gray-800 rounded-lg p-3 flex items-center justify-between text-sm"
                        >
                            <span class="text-gray-900 dark:text-white">
                                (sf.original_filename)
                            </span>
                            <span class="text-gray-500 dark:text-gray-400">
                                (format!("{}/{}", sf.download_count, sf.max_downloads))
                            </span>
                        </div>
                    }
                </div>
            }
        </div>
    })
}

#[component]
#[allow(clippy::too_many_arguments)]
async fn user_edit_view(
    cx: &Cx,
    id: i64,
    email_address: String,
    role: String,
    quota_gb: Option<String>,
    default_gb: String,
    errors: Vec<String>,
) -> TopcoatResult<impl View> {
    let _ = cx;
    let action = format!("/admin/users/{id}");
    let placeholder = format!("{default_gb} (system default)");
    Ok(view! {
        <div class="max-w-lg mx-auto px-4 py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white mb-6">
                    (t!(admin_users_edit_heading))
                </h1>

                form_errors(errors: errors)

                <form
                    class="space-y-6"
                    action=(&action)
                    accept-charset="UTF-8"
                    method="post"
                >
                    <div>
                        <label class=(LABEL_CLASS) for="user_email_address">
                            "Email address"
                        </label>
                        <input
                            class=(INPUT_CLASS)
                            type="email"
                            value=(email_address)
                            name="user[email_address]"
                            id="user_email_address"
                        >
                    </div>

                    <div>
                        <label class=(LABEL_CLASS) for="user_role">"Role"</label>
                        <select class=(INPUT_CLASS) name="user[role]" id="user_role">
                            for opt in ["user", "admin"] {
                                if role == opt {
                                    <option selected="selected" value=(opt)>(opt)</option>
                                } else {
                                    <option value=(opt)>(opt)</option>
                                }
                            }
                        </select>
                    </div>

                    <div>
                        <label class=(LABEL_CLASS) for="user_disk_quota_gb">
                            (t!(admin_users_edit_disk_quota_label))
                        </label>
                        <input
                            value=(quota_gb)
                            step="0.1"
                            min="0.1"
                            placeholder=(placeholder)
                            class=(INPUT_CLASS)
                            type="number"
                            name="user[disk_quota_gb]"
                            id="user_disk_quota_gb"
                        >
                        <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                            (t!(admin_users_edit_disk_quota_hint))
                        </p>
                    </div>

                    <div class="flex gap-4">
                        <input
                            type="submit"
                            name="commit"
                            value=(t!(shared_actions_update))
                            class=(SUBMIT_BTN_CLASS)
                            data-disable-with=(t!(shared_actions_update))
                        >
                        <a class=(SECONDARY_BTN_CLASS) href=(&action)>
                            (t!(shared_actions_cancel))
                        </a>
                    </div>
                </form>
            </div>
        </div>
    })
}

#[component]
async fn invitations_index_view(
    cx: &Cx,
    invitations: Vec<InvitationWithUsedBy>,
) -> TopcoatResult<impl View> {
    let flash = current_flash(cx);
    let now = SqliteTimestamp::now();
    Ok(view! {
        <div class="max-w-6xl mx-auto px-4 py-8">
            admin_nav()
            <div class="flex items-center justify-between mb-6">
                <h1 class="text-3xl font-bold text-gray-900 dark:text-white">
                    (t!(admin_invitations_index_heading))
                </h1>
                <a
                    class="py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors"
                    href="/admin/invitations/new"
                >
                    (t!(admin_invitations_index_create_invitation))
                </a>
            </div>

            if let Some(notice) = flash.notice {
                <div
                    class="bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg p-3 mb-4 text-sm text-green-700 dark:text-green-300"
                >
                    <p>(notice)</p>
                    if let Some(url) = flash.invitation_url {
                        clipboard_box(value: url, compact: true)
                    }
                </div>
            }

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow overflow-hidden"
            >
                <table class="w-full">
                    <thead class="bg-gray-50 dark:bg-gray-800">
                        <tr>
                            <th class=(TH_CLASS)>(t!(admin_invitations_index_code))</th>
                            <th class=(TH_CLASS)>
                                (t!(admin_invitations_index_used_by))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_invitations_index_status))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_invitations_index_expires))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_invitations_index_actions))
                            </th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                        for inv in invitations {
                            let status = inv.status(now);
                            let badge_cls = match status {
                                "pending" => "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300",
                                "used" => "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300",
                                _ => "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300",
                            };
                            let expires = inv
                                .expires_at
                                .as_timestamp()
                                .strftime("%Y-%m-%d %H:%M")
                                .to_string();
                            let destroy_url = format!("/admin/invitations/{}", inv.id);
                            <tr>
                                <td
                                    class="px-6 py-4 text-sm text-gray-900 dark:text-white font-mono"
                                >
                                    (truncate_chars(&inv.code, 16))
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (inv.used_by_email)
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    <span class=(badge_cls)>
                                        match status {
                                            "pending" => (t!(shared_status_pending)),
                                            "used" => (t!(shared_status_used)),
                                            _ => (t!(shared_status_expired)),
                                        }
                                    </span>
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (expires)
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    if status == "pending" {
                                        button_to(
                                            label: plain(cx, &t!(admin_invitations_index_revoke)),
                                            action: destroy_url,
                                            class: DANGER_LINK_CLASS,
                                            method: Some("delete"),
                                            confirm: Some(
                                                plain(cx, &t!(shared_confirm_revoke_invitation)),
                                            )
                                        )
                                    }
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    })
}

#[component]
async fn invitation_new_view(cx: &Cx) -> TopcoatResult<impl View> {
    let _ = cx;
    let default_expiry = SqliteTimestamp::now()
        .add_hours(7 * 24)
        .as_timestamp()
        .strftime("%Y-%m-%dT%H:%M")
        .to_string();
    Ok(view! {
        <div class="max-w-lg mx-auto px-4 py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white mb-6">
                    (t!(admin_invitations_new_heading))
                </h1>

                <form
                    class="space-y-6"
                    action="/admin/invitations"
                    accept-charset="UTF-8"
                    method="post"
                >
                    <div>
                        <label class=(LABEL_CLASS) for="invitation_expires_at">
                            (t!(admin_invitations_new_expires_at))
                        </label>
                        <input
                            value=(default_expiry)
                            class=(INPUT_CLASS)
                            type="datetime-local"
                            name="invitation[expires_at]"
                            id="invitation_expires_at"
                        >
                    </div>

                    <div class="flex gap-4">
                        <input
                            type="submit"
                            name="commit"
                            value=(t!(shared_actions_create))
                            class=(SUBMIT_BTN_CLASS)
                            data-disable-with=(t!(shared_actions_create))
                        >
                        <a class=(SECONDARY_BTN_CLASS) href="/admin/invitations">
                            (t!(shared_actions_cancel))
                        </a>
                    </div>
                </form>
            </div>
        </div>
    })
}

#[component]
async fn shared_files_index_view(
    cx: &Cx,
    files: Vec<SharedFileWithOwner>,
    now: SqliteTimestamp,
) -> TopcoatResult<impl View> {
    Ok(view! {
        <div class="max-w-6xl mx-auto px-4 py-8">
            admin_nav()
            <h1 class="text-3xl font-bold text-gray-900 dark:text-white mb-6">
                (t!(admin_shared_files_index_heading))
            </h1>

            flash_banners(show_alert: false)

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow overflow-hidden"
            >
                <table class="w-full">
                    <thead class="bg-gray-50 dark:bg-gray-800">
                        <tr>
                            <th class=(TH_CLASS)>
                                (t!(admin_shared_files_index_file))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_shared_files_index_user))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_shared_files_index_downloads))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_shared_files_index_status))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_shared_files_index_actions))
                            </th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                        for sf in files {
                            let active = sf.to_row().is_active(now);
                            let destroy_url = format!("/admin/shared_files/{}", sf.id);
                            <tr>
                                <td
                                    class="px-6 py-4 text-sm text-gray-900 dark:text-white"
                                >
                                    (truncate_chars(&sf.original_filename, 40))
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (sf.owner_email)
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (format!("{}/{}", sf.download_count, sf.max_downloads))
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    if active {
                                        status_badge(kind: StatusBadgeKind::Active)
                                    } else {
                                        status_badge(kind: StatusBadgeKind::Inactive)
                                    }
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    button_to(
                                        label: plain(cx, &t!(shared_actions_delete)),
                                        action: destroy_url,
                                        class: DANGER_LINK_CLASS,
                                        method: Some("delete"),
                                        confirm: Some(plain(cx, &t!(shared_confirm_delete_file)))
                                    )
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    })
}

#[component]
async fn shared_file_show_view(
    cx: &Cx,
    file: SharedFileWithOwner,
    now: SqliteTimestamp,
) -> TopcoatResult<impl View> {
    let size = format_human_size(u64::try_from(file.file_size.max(0)).unwrap_or(0));
    let expires = file
        .expires_at
        .as_timestamp()
        .strftime("%Y-%m-%d %H:%M UTC")
        .to_string();
    let active = file.to_row().is_active(now);
    let destroy_url = format!("/admin/shared_files/{}", file.id);
    Ok(view! {
        <div class="max-w-4xl mx-auto px-4 py-8">
            admin_nav()
            <h1 class="text-3xl font-bold text-gray-900 dark:text-white mb-6">
                (t!(admin_shared_files_show_heading))
            </h1>

            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6 space-y-4">
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_filename))
                    </span>
                    <p class="text-gray-900 dark:text-white">
                        (&file.original_filename)
                    </p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_uploaded_by))
                    </span>
                    <p class="text-gray-900 dark:text-white">(&file.owner_email)</p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_content_type))
                    </span>
                    <p class="text-gray-900 dark:text-white">(&file.content_type)</p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_file_size))
                    </span>
                    <p class="text-gray-900 dark:text-white">(size)</p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_downloads))
                    </span>
                    <p class="text-gray-900 dark:text-white">
                        (format!("{} / {}", file.download_count, file.max_downloads))
                    </p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_expires_at))
                    </span>
                    <p class="text-gray-900 dark:text-white">(expires)</p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_status))
                    </span>
                    <p>
                        if active {
                            status_badge(kind: StatusBadgeKind::Active)
                        } else {
                            status_badge(kind: StatusBadgeKind::Inactive)
                        }
                    </p>
                </div>
                <div>
                    <span class="text-sm font-medium text-gray-500 dark:text-gray-400">
                        (t!(admin_shared_files_show_download_hash))
                    </span>
                    <p class="text-gray-900 dark:text-white font-mono text-sm">
                        (&file.download_hash)
                    </p>
                </div>

                <div
                    class="flex gap-4 pt-4 border-t border-gray-200 dark:border-gray-700"
                >
                    <a
                        class="text-blue-600 hover:text-blue-800 dark:text-blue-400"
                        href="/admin/shared_files"
                    >
                        (t!(admin_shared_files_show_back_to_files))
                    </a>
                    button_to(
                        label: plain(cx, &t!(shared_actions_delete)),
                        action: destroy_url,
                        class: DANGER_LINK_CLASS,
                        method: Some("delete"),
                        confirm: Some(plain(cx, &t!(shared_confirm_delete_file)))
                    )
                </div>
            </div>
        </div>
    })
}

#[component]
async fn mime_types_index_view(
    cx: &Cx,
    mime_types: Vec<AllowedMimeTypeRow>,
) -> TopcoatResult<impl View> {
    Ok(view! {
        <div class="max-w-6xl mx-auto px-4 py-8">
            admin_nav()
            <div class="flex items-center justify-between mb-6">
                <h1 class="text-3xl font-bold text-gray-900 dark:text-white">
                    (t!(admin_allowed_mime_types_index_heading))
                </h1>
                <a
                    class="py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors"
                    href="/admin/allowed_mime_types/new"
                >
                    (t!(admin_allowed_mime_types_index_add_type))
                </a>
            </div>

            flash_banners(show_alert: false)

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow overflow-hidden"
            >
                <table class="w-full">
                    <thead class="bg-gray-50 dark:bg-gray-800">
                        <tr>
                            <th class=(TH_CLASS)>
                                (t!(admin_allowed_mime_types_index_mime_type))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_allowed_mime_types_index_description))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_allowed_mime_types_index_status))
                            </th>
                            <th class=(TH_CLASS)>
                                (t!(admin_allowed_mime_types_index_actions))
                            </th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                        for mt in mime_types {
                            let destroy_url = format!(
                                "/admin/allowed_mime_types/{}",
                                mt.id,
                            );
                            <tr>
                                <td
                                    class="px-6 py-4 text-sm font-mono text-gray-900 dark:text-white"
                                >
                                    (mt.mime_type)
                                </td>
                                <td
                                    class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400"
                                >
                                    (mt.description)
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    if mt.enabled {
                                        status_badge(kind: StatusBadgeKind::Enabled)
                                    } else {
                                        status_badge(kind: StatusBadgeKind::Disabled)
                                    }
                                </td>
                                <td class="px-6 py-4 text-sm">
                                    button_to(
                                        label: plain(cx, &t!(shared_actions_remove)),
                                        action: destroy_url,
                                        class: DANGER_LINK_CLASS,
                                        method: Some("delete"),
                                        confirm: Some(
                                            plain(cx, &t!(shared_confirm_remove_mime_type)),
                                        )
                                    )
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    })
}

#[component]
async fn mime_type_new_view(
    cx: &Cx,
    mime_type: String,
    description: String,
    enabled: bool,
    errors: Vec<String>,
) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <div class="max-w-lg mx-auto px-4 py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white mb-6">
                    (t!(admin_allowed_mime_types_new_heading))
                </h1>

                form_errors(errors: errors)

                <form
                    class="space-y-6"
                    action="/admin/allowed_mime_types"
                    accept-charset="UTF-8"
                    method="post"
                >
                    <div>
                        <label class=(LABEL_CLASS) for="allowed_mime_type_mime_type">
                            "Mime type"
                        </label>
                        <input
                            placeholder=(t!(admin_allowed_mime_types_new_mime_type_placeholder))
                            class=(INPUT_CLASS)
                            type="text"
                            value=(mime_type)
                            name="allowed_mime_type[mime_type]"
                            id="allowed_mime_type_mime_type"
                        >
                    </div>

                    <div>
                        <label class=(LABEL_CLASS) for="allowed_mime_type_description">
                            "Description"
                        </label>
                        <input
                            placeholder=(t!(admin_allowed_mime_types_new_description_placeholder))
                            class=(INPUT_CLASS)
                            type="text"
                            value=(description)
                            name="allowed_mime_type[description]"
                            id="allowed_mime_type_description"
                        >
                    </div>

                    <div class="flex items-center">
                        <input
                            name="allowed_mime_type[enabled]"
                            type="hidden"
                            value="0"
                        >
                        if enabled {
                            <input
                                class="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                                type="checkbox"
                                value="1"
                                checked="checked"
                                name="allowed_mime_type[enabled]"
                                id="allowed_mime_type_enabled"
                            >
                        } else {
                            <input
                                class="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                                type="checkbox"
                                value="1"
                                name="allowed_mime_type[enabled]"
                                id="allowed_mime_type_enabled"
                            >
                        }
                        <label
                            class="ml-2 text-sm text-gray-700 dark:text-gray-300"
                            for="allowed_mime_type_enabled"
                        >
                            (t!(admin_allowed_mime_types_new_enabled))
                        </label>
                    </div>

                    <div class="flex gap-4">
                        <input
                            type="submit"
                            name="commit"
                            value=(t!(admin_allowed_mime_types_new_submit))
                            class=(SUBMIT_BTN_CLASS)
                            data-disable-with=(t!(admin_allowed_mime_types_new_submit))
                        >
                        <a class=(SECONDARY_BTN_CLASS) href="/admin/allowed_mime_types">
                            (t!(shared_actions_cancel))
                        </a>
                    </div>
                </form>
            </div>
        </div>
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_datetime_local, ruby_to_f};

    #[test]
    fn ruby_to_f_matches_ruby_prefix_parsing() {
        assert!((ruby_to_f("1.5") - 1.5).abs() < f64::EPSILON);
        assert!((ruby_to_f(" 2.25gb") - 2.25).abs() < f64::EPSILON);
        assert!((ruby_to_f("3.") - 3.0).abs() < f64::EPSILON);
        assert!(ruby_to_f("abc").abs() < f64::EPSILON);
        assert!((ruby_to_f("-1") + 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn parses_datetime_local_in_utc() {
        let ts = parse_datetime_local("2030-01-02T03:04").unwrap();
        assert!(ts.format_sqlite().starts_with("2030-01-02 03:04:00"));
        assert!(parse_datetime_local("").is_none());
        assert!(parse_datetime_local("garbage").is_none());
    }
}
