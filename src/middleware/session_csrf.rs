use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context, try_context},
    cookie::{
        CookieJarCell, Cookies, Key, SameSite, cookie_store, cookies, private_cookies,
        time as cookie_time, write_cookies,
    },
    router::{
        Body, Layer, LayerFuture, Next, Path, StatusCode,
        content::Form,
        error::MethodNotAllowedError,
        header::{CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION},
        request::{FromRequest, OptionalFromRequest, headers, uri},
        response::{IntoResponse, Response, response_headers},
    },
    session::{self, Token, TokenStore, TokenStoreFuture},
};
use url::Url;

use crate::{
    AppState,
    db::{
        sessions::{self, AuthenticatedSession, SessionRow},
        timestamp::SqliteTimestamp,
        users::{self, UserRow},
    },
    middleware::host_and_ssl::{request_meta, split_host_and_port},
};

pub const EPHEMERAL_SESSION_COOKIE: &str = "_frank_mega_session";
pub const SESSION_TOKEN_COOKIE: &str = "frank_mega_session_token";
const TOPCOAT_COOKIE_KEY_SALT: &[u8] = b"frankmega:topcoat-cookie-key:v1:";
const PUBLIC_500_HTML: &str = include_str!("../../public/500.html");

/// Derives a deterministic 64-byte `topcoat::cookie::Key` from `SECRET_KEY_BASE` via SHA-512.
pub fn derive_cookie_key(secret_key_base: &str) -> Key {
    let mut hasher = Sha512::new();
    hasher.update(TOPCOAT_COOKIE_KEY_SALT);
    hasher.update(secret_key_base.as_bytes());
    Key::from(&hasher.finalize())
}

/// Cookie-backed [`TokenStore`] for `topcoat::session` (`HttpOnly`, `SameSite=Lax`, `Path=/`,
/// and `Secure` automatically enabled whenever `FORCE_SSL` or HTTPS is active).
#[derive(Debug, Clone, Copy, Default)]
pub struct AppSessionTokenStore;

impl TokenStore for AppSessionTokenStore {
    fn read<'a>(&'a self, cx: &'a Cx) -> TokenStoreFuture<'a, Option<Token>> {
        Box::pin(async move {
            let Some(cookie) = cookies(cx).get(SESSION_TOKEN_COOKIE) else {
                return Ok(None);
            };
            Ok(Token::decode(cookie.value_trimmed()).ok())
        })
    }

    fn write<'a>(
        &'a self,
        cx: &'a Cx,
        token: Token,
        max_age: Duration,
    ) -> TokenStoreFuture<'a, ()> {
        Box::pin(async move {
            let max_age = cookie_time::Duration::try_from(max_age)?;
            session_token_jar(cx, is_secure_cookie(cx))
                .override_max_age(max_age)
                .add((SESSION_TOKEN_COOKIE, token.encode()));
            Ok(())
        })
    }

    fn delete<'a>(&'a self, cx: &'a Cx) -> TokenStoreFuture<'a, ()> {
        Box::pin(async move {
            session_token_jar(cx, is_secure_cookie(cx))
                .remove((SESSION_TOKEN_COOKIE, String::new()));
            Ok(())
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invitation_url: Option<String>,
}

impl FlashData {
    pub fn is_empty(&self) -> bool {
        self.notice.is_none()
            && self.alert.is_none()
            && self.temp_password.is_none()
            && self.invitation_url.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EphemeralSession {
    #[serde(default, skip_serializing_if = "FlashData::is_empty")]
    pub flash: FlashData,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_to_after_authenticating: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_user_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_challenge_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_password_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_factor_step_up_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_factor_step_up_user_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_creation_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_creation_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_authentication_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_authentication_state: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preview_claims: BTreeMap<String, i64>,
}

#[derive(Debug)]
struct RequestSessionInner {
    ephemeral: EphemeralSession,
    current_flash: FlashData,
    auth: Option<AuthenticatedSession>,
    dirty: bool,
}

#[derive(Debug)]
pub struct SessionStateCell {
    inner: Mutex<RequestSessionInner>,
}

impl SessionStateCell {
    fn lock(&self) -> std::sync::MutexGuard<'_, RequestSessionInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Pathless session & flash layer built on `topcoat::cookie` + `topcoat::session`
/// (with cross-origin CSRF protection enforced upfront by Topcoat's built-in `OriginPolicy`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionCsrfLayer;

impl Layer for SessionCsrfLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let state = context::<AppState>(cx);
            let cx = cx.with(CookieJarCell::new());
            let secure = is_secure_cookie(&cx);

            // 1. Load encrypted `_frank_mega_session` flash & step-up cookie via `topcoat::cookie::cookie_store`
            let (ephemeral, incoming_flash, dirty) = match cookie_store::<EphemeralSession, _>(
                ephemeral_jar(&cx, secure),
                EPHEMERAL_SESSION_COOKIE,
            )
            .parse()
            {
                Ok(Some(store)) => {
                    let mut sess = store.get();
                    let drained = std::mem::take(&mut sess.flash);
                    let changed = !drained.is_empty();
                    (sess, drained, changed)
                }
                Ok(None) | Err(_) => (EphemeralSession::default(), FlashData::default(), false),
            };

            // 2. Authenticate persistent session token via `topcoat::session::token_hash`
            let mut auth: Option<AuthenticatedSession> = None;
            if let Ok(Some(hash)) = session::token_hash(&cx).await {
                let encoded = sessions::encode_token_hash(&hash);
                match sessions::authenticate_active_token(
                    state.db.pool(),
                    &encoded,
                    SqliteTimestamp::now(),
                )
                .await
                {
                    Ok(Some(active)) => auth = Some(active),
                    Ok(None) => {
                        let _ = session::stop(&cx).await;
                    }
                    Err(e) => tracing::error!("failed to query session: {e}"),
                }
            } else if cookies(&cx).get(SESSION_TOKEN_COOKIE).is_some() {
                let _ = session::stop(&cx).await;
            }

            let cx = cx.with(SessionStateCell {
                inner: Mutex::new(RequestSessionInner {
                    ephemeral,
                    current_flash: incoming_flash,
                    auth,
                    dirty,
                }),
            });

            match next.run(&cx, body).await {
                Ok(mut resp) => {
                    flush_cookies_into(&cx, secure, resp.headers_mut());
                    Ok(resp)
                }
                Err(err) => {
                    let err = if err.is::<MethodNotAllowedError>() {
                        match crate::routes::fallback::route_not_found(&cx).await {
                            Ok(mut resp) => {
                                flush_cookies_into(&cx, secure, resp.headers_mut());
                                return Ok(resp);
                            }
                            Err(redirect_err) => redirect_err,
                        }
                    } else {
                        err
                    };

                    let err = match err.downcast::<FoundRedirect>() {
                        Ok(found) => {
                            let mut resp = found.into_response(&cx)?;
                            flush_cookies_into(&cx, secure, resp.headers_mut());
                            return Ok(resp);
                        }
                        Err(failed) => failed.into_error(),
                    };

                    let mut hdrs = HeaderMap::new();
                    flush_cookies_into(&cx, secure, &mut hdrs);
                    response_headers(&cx).extend(hdrs);

                    let mut resp = err.into_response(&cx)?;
                    if resp.status().is_server_error() {
                        tracing::error!(status = %resp.status(), "request failed");
                        resp = internal_error_page();
                    }
                    Ok(resp)
                }
            }
        })
    }
}

fn internal_error_page() -> Response {
    let mut resp = Response::new(Body::from(PUBLIC_500_HTML));
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

fn flush_cookies_into(cx: &Cx, secure: bool, headers: &mut HeaderMap) {
    let maybe_to_save = {
        let guard = context::<SessionStateCell>(cx).lock();
        guard.dirty.then(|| guard.ephemeral.clone())
    };
    if let Some(ephemeral) = maybe_to_save
        && let Err(e) =
            cookie_store::<EphemeralSession, _>(ephemeral_jar(cx, secure), EPHEMERAL_SESSION_COOKIE)
                .set(ephemeral)
                .commit()
    {
        tracing::error!("failed to commit _frank_mega_session cookie: {e}");
    }
    write_cookies(cx, headers);
}

fn session_token_jar(cx: &Cx, secure: bool) -> impl Cookies + '_ {
    cookies(cx)
        .override_path("/")
        .override_http_only(true)
        .override_same_site(SameSite::Lax)
        .override_secure(secure)
}

fn ephemeral_jar(cx: &Cx, secure: bool) -> impl Cookies + '_ {
    private_cookies(cx)
        .override_path("/")
        .override_http_only(true)
        .override_same_site(SameSite::Lax)
        .override_secure(secure)
}

pub fn is_secure_cookie(cx: &Cx) -> bool {
    let state = context::<AppState>(cx);
    state.config.force_ssl || request_meta(cx).effective_scheme == "https"
}

// ============================================================================
// Redirect Helpers
// ============================================================================

#[derive(Debug, Clone)]
pub struct FoundRedirect {
    location: String,
}

impl FoundRedirect {
    pub fn new(location: impl Into<String>) -> Self {
        Self {
            location: sanitize_header_location(&location.into()),
        }
    }
}

impl std::fmt::Display for FoundRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "302 Found -> {}", self.location)
    }
}

impl std::error::Error for FoundRedirect {}

impl IntoResponse for FoundRedirect {
    fn into_response(self, _cx: &Cx) -> TopcoatResult<Response> {
        Ok(redirect_response(StatusCode::FOUND, &self.location))
    }
}

pub fn found_redirect(location: impl Into<String>) -> Response {
    redirect_response(StatusCode::FOUND, &location.into())
}

pub fn see_other_redirect(location: impl Into<String>) -> Response {
    redirect_response(StatusCode::SEE_OTHER, &location.into())
}

fn redirect_response(status: StatusCode, raw_location: &str) -> Response {
    let loc = sanitize_header_location(raw_location);
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    let hv = HeaderValue::from_str(&loc).unwrap_or_else(|_| HeaderValue::from_static("/"));
    resp.headers_mut().insert(LOCATION, hv);
    resp
}

fn sanitize_header_location(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

// ============================================================================
// `UrlForm` Extractor backed by `topcoat::router::content::Form`
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct UrlForm {
    fields: BTreeMap<String, String>,
}

impl UrlForm {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let fields =
            Form::<BTreeMap<String, String>>::from_bytes(bytes).map_or_default(|Form(map)| map);
        Self { fields }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    pub fn get_str(&self, key: &str) -> &str {
        self.get(key).unwrap_or_default()
    }

    pub fn get_trimmed(&self, key: &str) -> &str {
        self.get_str(key).trim()
    }

    pub fn has_group(&self, name: &str) -> bool {
        let prefix = format!("{name}[");
        self.fields.keys().any(|k| k.starts_with(&prefix))
    }

    pub fn get_bool(&self, key: &str) -> bool {
        matches!(
            self.get_trimmed(key).to_ascii_lowercase().as_str(),
            "1" | "true" | "on" | "yes"
        )
    }
}

impl FromRequest for UrlForm {
    async fn from_request(cx: &Cx, body: Body) -> TopcoatResult<Self> {
        let parsed =
            <Form<BTreeMap<String, String>> as OptionalFromRequest>::from_request(cx, body)
                .await
                .unwrap_or(None)
                .map_or_default(|Form(fields)| fields);
        Ok(Self { fields: parsed })
    }
}

// ============================================================================
// Session, Flash & Authentication Helpers
// ============================================================================

pub fn current_auth(cx: &Cx) -> Option<AuthenticatedSession> {
    try_context::<SessionStateCell>(cx).and_then(|cell| cell.lock().auth.clone())
}

pub fn current_user(cx: &Cx) -> Option<UserRow> {
    current_auth(cx).map(|a| a.user)
}

pub fn current_flash(cx: &Cx) -> FlashData {
    try_context::<SessionStateCell>(cx)
        .map_or_else(Default::default, |cell| cell.lock().current_flash.clone())
}

pub fn set_flash_notice(cx: &Cx, message: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral.flash.notice = Some(message.into());
    guard.dirty = true;
}

pub fn set_flash_alert(cx: &Cx, message: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral.flash.alert = Some(message.into());
    guard.dirty = true;
}

pub fn set_flash_temp_password(cx: &Cx, password: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral.flash.temp_password = Some(password.into());
    guard.dirty = true;
}

pub fn set_flash_invitation_url(cx: &Cx, url: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral.flash.invitation_url = Some(url.into());
    guard.dirty = true;
}

pub fn set_flash_now_alert(cx: &Cx, message: impl Into<String>) {
    context::<SessionStateCell>(cx).lock().current_flash.alert = Some(message.into());
}

pub fn set_flash_now_notice(cx: &Cx, message: impl Into<String>) {
    context::<SessionStateCell>(cx).lock().current_flash.notice = Some(message.into());
}

pub fn read_ephemeral_session<R>(cx: &Cx, f: impl FnOnce(&EphemeralSession) -> R) -> R {
    let guard = context::<SessionStateCell>(cx).lock();
    f(&guard.ephemeral)
}

pub fn with_ephemeral_session<R, F>(cx: &Cx, f: F) -> R
where
    F: FnOnce(&mut EphemeralSession) -> R,
{
    let mut guard = context::<SessionStateCell>(cx).lock();
    let out = f(&mut guard.ephemeral);
    guard.dirty = true;
    out
}

pub fn reset_ephemeral_session(cx: &Cx) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral = EphemeralSession::default();
    guard.current_flash = FlashData::default();
    guard.dirty = true;
}

pub async fn require_user(cx: &Cx) -> TopcoatResult<AuthenticatedSession> {
    if let Some(auth) = current_auth(cx) {
        return Ok(auth);
    }

    let state = context::<AppState>(cx);
    if users::count_users(state.db.pool()).await.unwrap_or(1) == 0 {
        return Err(FoundRedirect::new("/setup").into());
    }

    let path_and_query = uri(cx)
        .path_and_query()
        .map_or_else(|| uri(cx).path().to_owned(), |pq| pq.as_str().to_owned());
    let full_url = format!("{}{path_and_query}", request_meta(cx).base_url);
    with_ephemeral_session(cx, |sess| {
        sess.return_to_after_authenticating = Some(full_url);
    });

    Err(FoundRedirect::new("/session/new").into())
}

pub async fn require_admin(cx: &Cx) -> TopcoatResult<AuthenticatedSession> {
    let auth = require_user(cx).await?;
    if !auth.user.is_admin() {
        set_flash_alert(cx, "Not authorized.");
        return Err(FoundRedirect::new("/").into());
    }
    Ok(auth)
}

/// Issues a fresh 32-byte `topcoat::session` token, persists only its SHA-256 `token_hash`
/// in SQLite `sessions`, and clears transient 2FA/step-up state.
pub async fn start_new_session_for(cx: &Cx, user: &UserRow) -> TopcoatResult<SessionRow> {
    let state = context::<AppState>(cx);
    let meta = request_meta(cx);
    let ua = headers(cx)
        .get(topcoat::router::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());

    let issued = session::start(cx).await?;
    let token_hash = sessions::encode_token_hash(&issued.token_hash);

    let new_session = sessions::create(
        state.db.pool(),
        user.id,
        &token_hash,
        Some(&meta.client_ip),
        ua,
        state.config.session_lifetime_hours,
    )
    .await
    .map_err(|e| std::io::Error::other(format!("failed to create session: {e}")))?;

    let prior_auth = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        let saved_flash = std::mem::take(&mut guard.ephemeral.flash);
        let saved_return_to = guard.ephemeral.return_to_after_authenticating.take();
        guard.ephemeral = EphemeralSession {
            flash: saved_flash,
            return_to_after_authenticating: saved_return_to,
            ..EphemeralSession::default()
        };
        guard.dirty = true;
        guard.auth.replace(AuthenticatedSession {
            session: new_session.clone(),
            user: user.clone(),
        })
    };

    if let Some(old) = prior_auth
        && old.session.id != new_session.id
    {
        let _ = sessions::delete(state.db.pool(), old.session.id).await;
    }

    Ok(new_session)
}

/// Stops the `topcoat::session` cookie token, deletes the SQLite `sessions` row,
/// and clears `_frank_mega_session`.
pub async fn terminate_session(cx: &Cx) -> TopcoatResult<()> {
    let state = context::<AppState>(cx);
    let existing = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        guard.ephemeral = EphemeralSession::default();
        guard.current_flash = FlashData::default();
        guard.dirty = true;
        guard.auth.take()
    };

    if let Some(auth) = existing {
        let _ = sessions::delete(state.db.pool(), auth.session.id).await;
    }
    if let Ok(Some(hash)) = session::stop(cx).await {
        let encoded = sessions::encode_token_hash(&hash);
        let _ = sessions::delete_by_token_hash(state.db.pool(), &encoded).await;
    }
    Ok(())
}

pub fn after_authentication_url(cx: &Cx) -> String {
    let saved = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        let val = guard.ephemeral.return_to_after_authenticating.take();
        if val.is_some() {
            guard.dirty = true;
        }
        val
    };
    saved
        .and_then(|raw| validate_safe_return_to(&raw, &request_meta(cx).host_header))
        .unwrap_or_else(|| "/".to_owned())
}

pub fn validate_safe_return_to(raw_url: &str, request_host_header: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if trimmed.starts_with('/') {
        return (!trimmed.starts_with("//") && !trimmed.contains('\\')).then(|| trimmed.to_owned());
    }

    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let url_host = parsed.host_str()?;
    let (req_hostname, req_port) = split_host_and_port(request_host_header)?;
    if !url_host.eq_ignore_ascii_case(req_hostname) {
        return None;
    }
    if let Some(url_port) = parsed.port()
        && req_port.and_then(|p| p.parse::<u16>().ok()) != Some(url_port)
    {
        return None;
    }

    let mut path_and_query = if parsed.path().is_empty() {
        "/".to_owned()
    } else {
        parsed.path().to_owned()
    };
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    Some(path_and_query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_return_to_prevents_open_redirects_and_preserves_same_host_paths() {
        assert_eq!(
            validate_safe_return_to(
                "https://mega.akitando.io/profile?tab=keys",
                "mega.akitando.io"
            ),
            Some("/profile?tab=keys".to_owned())
        );
        assert_eq!(
            validate_safe_return_to("http://localhost:3000/uploads/new", "localhost:3000"),
            Some("/uploads/new".to_owned())
        );
        assert_eq!(
            validate_safe_return_to("/uploads/new", "mega.akitando.io"),
            Some("/uploads/new".to_owned())
        );
        for bad in [
            "https://evil.example.com/phish",
            "//evil.example.com/phish",
            "/\\evil.example.com",
            "javascript:alert(1)",
            "http://localhost:3001/x",
        ] {
            assert_eq!(validate_safe_return_to(bad, "localhost:3000"), None);
        }
    }

    #[test]
    fn url_form_last_value_wins_and_parses_booleans_and_groups() {
        let unchecked = UrlForm::from_bytes(b"user%5Bterms_accepted%5D=0");
        assert!(!unchecked.get_bool("user[terms_accepted]"));

        let checked = UrlForm::from_bytes(b"user%5Bterms_accepted%5D=0&user%5Bterms_accepted%5D=1");
        assert!(checked.get_bool("user[terms_accepted]"));
        assert!(checked.has_group("user"));
        assert!(!checked.has_group("other"));
        assert_eq!(checked.get("missing"), None);
        assert_eq!(checked.get_str("missing"), "");
    }

    #[test]
    fn session_token_jar_enforces_httponly_samesite_path_and_secure_override() {
        let (parts, ()) = topcoat::router::request::Request::builder()
            .uri("/")
            .header("cookie", format!("{SESSION_TOKEN_COOKIE}=old-token"))
            .body(())
            .unwrap()
            .into_parts();
        let cx = Cx::new().with(parts).with(CookieJarCell::new());

        session_token_jar(&cx, true)
            .override_max_age(cookie_time::Duration::hours(24))
            .add((SESSION_TOKEN_COOKIE, "fresh-token".to_owned()));

        let mut hdrs = HeaderMap::new();
        write_cookies(&cx, &mut hdrs);
        let set_cookie = hdrs
            .get(topcoat::router::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("frank_mega_session_token=fresh-token"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Secure"));
        assert!(set_cookie.contains("Path=/"));
        assert!(set_cookie.contains("Max-Age=86400"));

        // Verify removal carries the exact same Path/Secure/HttpOnly/SameSite attributes
        let (parts2, ()) = topcoat::router::request::Request::builder()
            .uri("/")
            .header("cookie", format!("{SESSION_TOKEN_COOKIE}=old-token"))
            .body(())
            .unwrap()
            .into_parts();
        let cx2 = Cx::new().with(parts2).with(CookieJarCell::new());
        session_token_jar(&cx2, true).remove((SESSION_TOKEN_COOKIE, String::new()));
        let mut hdrs2 = HeaderMap::new();
        write_cookies(&cx2, &mut hdrs2);
        let rm_cookie = hdrs2
            .get(topcoat::router::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(rm_cookie.starts_with("frank_mega_session_token=;"));
        assert!(rm_cookie.contains("Secure"));
        assert!(rm_cookie.contains("HttpOnly"));
        assert!(rm_cookie.contains("Path=/"));
        assert!(rm_cookie.contains("Max-Age=0"));
    }
}
