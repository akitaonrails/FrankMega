pub mod dashboard_stub;
pub mod passwords;
pub mod profiles;
pub mod registrations;
pub mod sessions;
pub mod setup;
pub mod static_icons;
pub mod terms;
pub mod two_factor;
pub mod two_factor_sessions;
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
        // First-run setup
        .route(setup::setup_new)
        .route(setup::setup_create)
        // Sessions
        .route(sessions::session_new)
        .route(sessions::session_create)
        .route(sessions::session_destroy)
        // TOTP 2FA management
        .route(two_factor::two_factor_new)
        .route(two_factor::two_factor_create)
        .route(two_factor::two_factor_destroy)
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
        // Terms of Service
        .route(terms::terms_show)
        // Authenticated dashboard placeholder (`/` and `/uploads/new`) + Auth-first catch-all
        .route(dashboard_stub::root_dashboard)
        .route(dashboard_stub::uploads_new_placeholder)
        .route(dashboard_stub::root_unmatched_method)
        .route(dashboard_stub::catch_all_not_found)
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

/// Shared localized user email + password validation helper matching ActiveRecord `full_messages`.
pub(crate) fn collect_email_and_password_errors(
    cx: &Cx,
    raw_email: &str,
    password: &str,
    password_confirmation: &str,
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
    password: &str,
    password_confirmation: &str,
    errors: &mut Vec<String>,
) {
    if let Err(err) = validate_password(password, Some(password_confirmation)) {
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
