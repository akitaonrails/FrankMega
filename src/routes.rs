pub mod admin;
pub mod chunked_uploads;
pub mod downloads;
pub mod fallback;
pub mod notifications;
pub mod passwords;
pub mod profiles;
pub mod registrations;
pub mod sessions;
pub mod setup;
pub mod static_icons;
pub mod terms;
pub mod two_factor;
pub mod two_factor_sessions;
pub mod uploads;
pub mod webauthn;

use serde_json::Value as JsonValue;
use topcoat::context::Cx;
use topcoat::router::{
    Body, RouterBuilder, StatusCode,
    header::{CONTENT_TYPE, HeaderValue},
    response::Response,
};

use crate::crypto::passwords::{PasswordValidationError, validate_password};
use crate::db::users::{is_valid_email, normalize_email};
use crate::i18n::{resolve_plain, t};

/// Rails production `ActionDispatch::PublicExceptions` page for `ActiveRecord::RecordNotFound`.
const PUBLIC_404_HTML: &str = include_str!("../public/404.html");

pub fn register_routes(builder: RouterBuilder) -> RouterBuilder {
    builder
        // Health & static icons
        .route(static_icons::health_up)
        .route(static_icons::icon_png)
        .route(static_icons::icon_svg)
        .route(static_icons::robots_txt)
        // First-run setup
        .route(setup::setup_new)
        .route(setup::setup_create)
        // Sessions
        .route(sessions::session_new)
        .route(sessions::session_create)
        .route(sessions::session_destroy)
        .route(sessions::session_destroy_post)
        // TOTP 2FA management
        .route(two_factor::two_factor_new)
        .route(two_factor::two_factor_create)
        .route(two_factor::two_factor_destroy)
        .route(two_factor::two_factor_destroy_post)
        // TOTP 2FA login challenge
        .route(two_factor_sessions::two_factor_session_new)
        .route(two_factor_sessions::two_factor_session_create)
        // WebAuthn / Passkeys
        .route(webauthn::webauthn_credentials_new)
        .route(webauthn::webauthn_credentials_create)
        .route(webauthn::webauthn_credentials_destroy)
        .route(webauthn::webauthn_session_new)
        .route(webauthn::webauthn_session_create)
        // Password resets
        .route(passwords::passwords_new)
        .route(passwords::passwords_create)
        .route(passwords::passwords_edit)
        .route(passwords::passwords_update)
        // Invitation registrations
        .route(registrations::registrations_new)
        .route(registrations::registrations_create)
        // User profile
        .route(profiles::profile_show)
        .route(profiles::profile_update)
        .route(profiles::profile_destroy)
        .route(profiles::profile_destroy_post)
        // Terms of Service
        .route(terms::terms_show)
        // Uploads dashboard, direct + chunked uploads
        .route(uploads::root_dashboard)
        .route(uploads::uploads_new)
        .route(uploads::uploads_create)
        .route(uploads::uploads_show)
        .route(uploads::uploads_destroy)
        .route(chunked_uploads::chunked_start)
        .route(chunked_uploads::chunked_chunk)
        .route(chunked_uploads::chunked_complete)
        // Public downloads
        .route(downloads::download_show)
        .route(downloads::download_file)
        .route(downloads::download_preview)
        // Real-time notifications (SSE)
        .route(notifications::notifications_stream)
        // Admin
        .route(admin::admin_root)
        .route(admin::admin_users_index)
        .route(admin::admin_users_new)
        .route(admin::admin_users_create)
        .route(admin::admin_users_show)
        .route(admin::admin_users_edit)
        .route(admin::admin_users_update)
        .route(admin::admin_users_destroy)
        .route(admin::admin_users_destroy_post)
        .route(admin::admin_users_ban)
        .route(admin::admin_users_unban)
        .route(admin::admin_users_reset_password)
        .route(admin::admin_invitations_index)
        .route(admin::admin_invitations_new)
        .route(admin::admin_invitations_create)
        .route(admin::admin_invitations_destroy)
        .route(admin::admin_shared_files_index)
        .route(admin::admin_shared_files_show)
        .route(admin::admin_shared_files_destroy)
        .route(admin::admin_mime_types_index)
        .route(admin::admin_mime_types_new)
        .route(admin::admin_mime_types_create)
        .route(admin::admin_mime_types_destroy)
        // Declared-but-unimplemented Rails actions (404 page) + auth-first catch-all
        .route(fallback::session_action_not_found)
        .route(fallback::session_edit_action_not_found)
        .route(fallback::passwords_index_action_not_found)
        .route(fallback::passwords_show_action_not_found)
        .route(fallback::root_unmatched_method)
        .route(fallback::catch_all_not_found)
}

fn response_with(status: StatusCode, content_type: &'static str, body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

/// `render plain: "Not Found", status: :not_found` (`application#route_not_found`).
pub(crate) fn plain_not_found() -> Response {
    response_with(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        Body::from("Not Found"),
    )
}

/// An uncaught `ActiveRecord::RecordNotFound` (e.g. a scoped `find(params[:id])` miss), which
/// Rails production renders as `public/404.html`.
pub(crate) fn record_not_found() -> Response {
    response_with(
        StatusCode::NOT_FOUND,
        "text/html; charset=utf-8",
        Body::from(PUBLIC_404_HTML),
    )
}

/// `render json: value, status: status`.
pub(crate) fn json_response(status: StatusCode, value: &JsonValue) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    response_with(status, "application/json; charset=utf-8", Body::from(body))
}

/// Shared localized user email + password validation helper matching `ActiveRecord` `full_messages`.
pub(crate) fn collect_email_and_password_errors(
    cx: &Cx,
    raw_email: &str,
    password: Option<&str>,
    password_confirmation: Option<&str>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let norm_email = normalize_email(raw_email);
    if norm_email.is_empty() {
        errors.push(resolve_plain(&t!(validation_email_blank), cx));
    } else if !is_valid_email(&norm_email) {
        errors.push(resolve_plain(&t!(validation_email_invalid), cx));
    }

    collect_password_errors(cx, password, password_confirmation, &mut errors);
    errors
}

pub(crate) fn collect_password_errors(
    cx: &Cx,
    password: Option<&str>,
    password_confirmation: Option<&str>,
    errors: &mut Vec<String>,
) {
    let Some(pw) = password.filter(|s| !s.is_empty()) else {
        errors.push(resolve_plain(&t!(validation_password_blank), cx));
        return;
    };
    let conf = password_confirmation.unwrap_or_default();
    if let Err(err) = validate_password(pw, Some(conf)) {
        let msg = match err {
            PasswordValidationError::Blank => resolve_plain(&t!(validation_password_blank), cx),
            PasswordValidationError::TooShort { .. } => {
                resolve_plain(&t!(validation_password_too_short), cx)
            }
            PasswordValidationError::TooLong { .. } => {
                resolve_plain(&t!(validation_password_too_long), cx)
            }
            PasswordValidationError::ConfirmationMismatch => {
                resolve_plain(&t!(validation_password_confirmation), cx)
            }
        };
        errors.push(msg);
    }
}

/// Converts an internal error into a Topcoat 500 error.
pub(crate) fn internal_error(err: impl std::fmt::Display) -> topcoat::Error {
    std::io::Error::other(err.to_string()).into()
}

/// Rails production `public/400.html` (`ActionController::ParameterMissing`).
pub(crate) fn bad_request() -> Response {
    response_with(
        StatusCode::BAD_REQUEST,
        "text/html; charset=utf-8",
        Body::from(include_str!("../public/400.html")),
    )
}

/// Localized `SharedFile#errors.full_messages`.
pub(crate) fn shared_file_error_messages(
    cx: &Cx,
    violations: &[crate::db::shared_files::SharedFileViolation],
) -> Vec<String> {
    use crate::db::shared_files::SharedFileViolation as V;
    violations
        .iter()
        .map(|v| match v {
            V::MaxDownloadsBlank => resolve_plain(&t!(validation_max_downloads_blank), cx),
            V::MaxDownloadsNotANumber => {
                resolve_plain(&t!(validation_max_downloads_not_a_number), cx)
            }
            V::MaxDownloadsRange => resolve_plain(&t!(validation_max_downloads_range), cx),
            V::TtlHoursBlank => resolve_plain(&t!(validation_ttl_hours_blank), cx),
            V::TtlHoursNotANumber => resolve_plain(&t!(validation_ttl_hours_not_a_number), cx),
            V::TtlHoursRange => resolve_plain(&t!(validation_ttl_hours_range), cx),
            V::OriginalFilenameBlank => resolve_plain(&t!(validation_original_filename_blank), cx),
            V::OriginalFilenameTooLong => {
                resolve_plain(&t!(validation_original_filename_too_long), cx)
            }
            V::ContentTypeBlank => resolve_plain(&t!(validation_content_type_blank), cx),
            V::FileSizeBlank => resolve_plain(&t!(validation_file_size_blank), cx),
            V::FileSizeNotANumber => resolve_plain(&t!(validation_file_size_not_a_number), cx),
            V::FileSizePositive => resolve_plain(&t!(validation_file_size_positive), cx),
            V::FileSizeTooLarge { max } => resolve_plain(
                &t!(validation_file_size_too_large, max: max.to_string()),
                cx,
            ),
            V::ContentTypeNotAllowed { content_type } => resolve_plain(
                &t!(validation_content_type_not_allowed, mime: content_type.clone()),
                cx,
            ),
            V::FileMustBeAttached => resolve_plain(&t!(validation_file_must_be_attached), cx),
            V::QuotaExceeded { quota } => resolve_plain(
                &t!(
                    activerecord_errors_models_shared_file_attributes_base_quota_exceeded,
                    quota: crate::i18n::format_human_size(*quota),
                ),
                cx,
            ),
            V::FileLimitExceeded => resolve_plain(
                &t!(activerecord_errors_models_shared_file_attributes_base_file_limit_exceeded),
                cx,
            ),
        })
        .collect()
}
