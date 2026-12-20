use std::sync::{Mutex, PoisonError};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context, try_context},
    cookie::{
        Cookie, CookieJarCell, Cookies, Key, SameSite, cookie_store, cookies, time as cookie_time,
        write_cookies,
    },
    router::{
        Body, Layer, LayerFuture, Method, Next, Path, StatusCode, body_limit,
        error::{MethodNotAllowedError, RewriteError, rewrite},
        header::{CONTENT_TYPE, HeaderValue, LOCATION},
        request::{FromRequest, content_type, headers, method, uri},
        response::{IntoResponse, Response},
        to_bytes,
    },
};
use url::Url;

use crate::{
    AppState,
    crypto::tokens::{constant_time_eq, urlsafe_base64},
    db::{
        sessions::{self, AuthenticatedSession, SessionRow},
        timestamp::SqliteTimestamp,
        users::{self, UserRow},
    },
    middleware::host_and_ssl::{request_meta, split_host_and_port},
};

pub const EPHEMERAL_SESSION_COOKIE: &str = "_frank_mega_session";
pub const PERSISTENT_SESSION_COOKIE: &str = "session_id";
const TOPCOAT_COOKIE_KEY_SALT: &[u8] = b"frankmega:topcoat-cookie-key:v1:";

/// Derives a deterministic 64-byte `topcoat::cookie::Key` from `SECRET_KEY_BASE` via SHA-512.
pub fn derive_cookie_key(secret_key_base: &str) -> Key {
    let mut hasher = Sha512::new();
    hasher.update(TOPCOAT_COOKIE_KEY_SALT);
    hasher.update(secret_key_base.as_bytes());
    Key::from(&hasher.finalize())
}

/// Signs a `session_id` cookie value using Topcoat's `SignedJar` (used in tests and session creation).
pub fn sign_session_id_cookie_value(cookie_key: &Key, session_id: i64) -> String {
    let jar_cell = CookieJarCell::new();
    let (parts, ()) = topcoat::router::request::Request::builder()
        .uri("/")
        .body(())
        .expect("static request")
        .into_parts();
    let cx = Cx::new().with(parts).with(jar_cell);
    cookies(&cx).signed(cookie_key).add(Cookie::new(
        PERSISTENT_SESSION_COOKIE,
        session_id.to_string(),
    ));
    let mut hdrs = topcoat::router::header::HeaderMap::new();
    write_cookies(&cx, &mut hdrs);
    hdrs.get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .and_then(|kv| kv.strip_prefix("session_id="))
        .unwrap_or_default()
        .to_owned()
}

/// Marker injected into `Cx` when a `POST` request carrying `_method=delete|patch|put` has already
/// passed CSRF verification and been internally rewritten to its target HTTP method.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedMethodOverride;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralSession {
    pub csrf_token: String,
    #[serde(default)]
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
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub preview_claims: IndexMap<String, i64>,
}

impl EphemeralSession {
    pub fn new_fresh() -> Self {
        Self {
            csrf_token: urlsafe_base64(32),
            flash: FlashData::default(),
            return_to_after_authenticating: None,
            pending_user_id: None,
            pending_challenge_at: None,
            pending_password_salt: None,
            two_factor_step_up_at: None,
            two_factor_step_up_user_id: None,
            webauthn_creation_challenge: None,
            webauthn_creation_state: None,
            webauthn_authentication_challenge: None,
            webauthn_authentication_state: None,
            preview_claims: IndexMap::new(),
        }
    }

    pub fn new_with_csrf() -> Self {
        Self::new_fresh()
    }
}

impl Default for EphemeralSession {
    fn default() -> Self {
        Self::new_fresh()
    }
}

#[derive(Debug)]
struct RequestSessionInner {
    ephemeral: EphemeralSession,
    current_flash: FlashData,
    auth: Option<AuthenticatedSession>,
    csrf_verified: bool,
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

/// Layer 6 (Innermost pathless layer):
/// 1. Installs `CookieJarCell` on `Cx` (covering matched routes, catch-alls, and error paths).
/// 2. Decrypts `_frank_mega_session` (draining incoming flash for the current request's views)
///    and verifies Rails-compatible signed `session_id` against SQLite `sessions` + `users`
///    (auto-destroying expired or banned sessions and clearing stale `session_id` cookies).
/// 3. Enforces Rails-identical CSRF verification (`422 Unprocessable Entity` on missing/invalid
///    `X-CSRF-Token` or `authenticity_token`) and `_method` form override (`delete`, `patch`, `put`).
/// 4. Commits `_frank_mega_session` and writes `Set-Cookie` headers onto every response.
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionCsrfLayer;

impl Layer for SessionCsrfLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, mut body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let state = context::<AppState>(cx);
            let cx = cx.with(CookieJarCell::new());
            let secure = is_secure_cookie(&cx);

            // 1. Load encrypted `_frank_mega_session`
            let (mut ephemeral, incoming_flash, mut dirty) = {
                let pjar = configured_private_jar(&cx, &state.cookie_key, secure);
                match cookie_store::<EphemeralSession, _>(pjar, EPHEMERAL_SESSION_COOKIE).parse() {
                    Ok(Some(store)) => {
                        let mut sess = store.get();
                        let mut changed = false;
                        if sess.csrf_token.trim().is_empty() {
                            sess.csrf_token = urlsafe_base64(32);
                            changed = true;
                        }
                        let drained = std::mem::take(&mut sess.flash);
                        if !drained.is_empty() {
                            changed = true;
                        }
                        (sess, drained, changed)
                    }
                    Ok(None) | Err(_) => {
                        (EphemeralSession::new_fresh(), FlashData::default(), true)
                    }
                }
            };

            let expected_csrf = ephemeral.csrf_token.clone();

            // 2. Resolve persistent Topcoat-signed `session_id` cookie
            let mut auth: Option<AuthenticatedSession> = None;
            let raw_session_present = cookies(&cx).get(PERSISTENT_SESSION_COOKIE).is_some();
            if let Some(verified_cookie) = cookies(&cx)
                .signed(&state.cookie_key)
                .get(PERSISTENT_SESSION_COOKIE)
            {
                if let Ok(session_id) = verified_cookie.value().parse::<i64>() {
                    match sessions::authenticate_active_session(
                        state.db.pool(),
                        session_id,
                        SqliteTimestamp::now(),
                    )
                    .await
                    {
                        Ok(Some(active)) => {
                            auth = Some(active);
                        }
                        Ok(None) => {
                            remove_session_id_cookie(&cx, secure);
                        }
                        Err(e) => {
                            tracing::error!("failed to query session {session_id}: {e}");
                        }
                    }
                } else {
                    remove_session_id_cookie(&cx, secure);
                }
            } else if raw_session_present {
                remove_session_id_cookie(&cx, secure);
            }

            // 3. CSRF & `_method` verification on non-safe HTTP methods
            let req_method = method(&cx).clone();
            let already_overridden = try_context::<VerifiedMethodOverride>(&cx).is_some();
            let is_safe_method = matches!(req_method, Method::GET | Method::HEAD | Method::OPTIONS);

            let mut csrf_verified = is_safe_method || already_overridden;

            if !csrf_verified {
                let header_token = headers(&cx)
                    .get("x-csrf-token")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim);

                if let Some(candidate) = header_token {
                    if candidate.is_empty()
                        || !constant_time_eq(candidate.as_bytes(), expected_csrf.as_bytes())
                    {
                        return Ok(invalid_csrf_response());
                    }
                    csrf_verified = true;

                    // Even when X-CSRF-Token header was sent, honor `_method` on URL-encoded POSTs
                    if req_method == Method::POST && is_urlencoded_content_type(content_type(&cx)) {
                        let bytes = to_bytes(body, body_limit(&cx)).await?;
                        if let Some(override_method) = extract_form_method_override(&bytes) {
                            let target = path_and_query_string(&cx);
                            return Err(rewrite(target, Body::from(bytes))
                                .method(override_method)
                                .with(VerifiedMethodOverride)
                                .into());
                        }
                        body = Body::from(bytes);
                    }
                } else if is_urlencoded_content_type(content_type(&cx)) {
                    let bytes = to_bytes(body, body_limit(&cx)).await?;
                    let (form_token, override_opt) = extract_form_csrf_and_method(&bytes);

                    let token_ok = form_token.as_deref().is_some_and(|cand| {
                        !cand.is_empty()
                            && constant_time_eq(cand.as_bytes(), expected_csrf.as_bytes())
                    });
                    if !token_ok {
                        return Ok(invalid_csrf_response());
                    }
                    csrf_verified = true;

                    if req_method == Method::POST
                        && let Some(override_method) = override_opt
                    {
                        // Put incoming flash back so Dispatch 2 drains it normally!
                        let _ = (&mut ephemeral, &mut dirty);
                        let target = path_and_query_string(&cx);
                        return Err(rewrite(target, Body::from(bytes))
                            .method(override_method)
                            .with(VerifiedMethodOverride)
                            .into());
                    }

                    body = Body::from(bytes);
                } else if req_method == Method::POST
                    && uri(&cx).path() == "/uploads"
                    && is_multipart(content_type(&cx))
                {
                    // Direct non-JS `multipart/form-data` `POST /uploads` streams up to 1 GiB;
                    // Phase 3's multipart field loop must call `verify_csrf_token(cx, field_val)`!
                    csrf_verified = false;
                } else {
                    return Ok(invalid_csrf_response());
                }
            }

            let cell = SessionStateCell {
                inner: Mutex::new(RequestSessionInner {
                    ephemeral,
                    current_flash: incoming_flash,
                    auth,
                    csrf_verified,
                    dirty,
                }),
            };

            let cx = cx.with(cell);

            // 4. Execute inner route / page
            let mut response: Response = match next.run(&cx, body).await {
                Ok(resp) => resp,
                Err(err) => {
                    if err.is::<RewriteError>() {
                        return Err(err);
                    }
                    // A known path with an unrouted method: Rails has no such route, so the
                    // `*unmatched` catch-all answers (login redirect or plain 404).
                    let err = if err.is::<MethodNotAllowedError>() {
                        match crate::routes::fallback::route_not_found(&cx).await {
                            Ok(resp) => {
                                return Ok(finalize_cookies_and_return(
                                    &cx,
                                    &state.cookie_key,
                                    secure,
                                    resp,
                                ));
                            }
                            Err(redirect) => redirect,
                        }
                    } else {
                        err
                    };
                    let err = match err.downcast::<FoundRedirect>() {
                        Ok(found) => {
                            return Ok(finalize_cookies_and_return(
                                &cx,
                                &state.cookie_key,
                                secure,
                                found.into_response(&cx)?,
                            ));
                        }
                        Err(failed) => failed.into_error(),
                    };
                    let err = match err.downcast::<SeeOtherRedirect>() {
                        Ok(see_other) => {
                            return Ok(finalize_cookies_and_return(
                                &cx,
                                &state.cookie_key,
                                secure,
                                see_other.into_response(&cx)?,
                            ));
                        }
                        Err(failed) => failed.into_error(),
                    };
                    let resp = err.into_response(&cx)?;
                    if resp.status().is_server_error() {
                        tracing::error!(status = %resp.status(), "request failed");
                        internal_error_page()
                    } else {
                        resp
                    }
                }
            };

            commit_ephemeral_if_dirty(&cx, &state.cookie_key, secure);
            write_cookies(&cx, response.headers_mut());
            Ok(response)
        })
    }
}

/// Unhandled exceptions render production `public/500.html` (no internal details leak).
fn internal_error_page() -> Response {
    let mut resp = Response::new(Body::from(PUBLIC_500_HTML));
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

fn finalize_cookies_and_return(
    cx: &Cx,
    cookie_key: &Key,
    secure: bool,
    mut response: Response,
) -> Response {
    commit_ephemeral_if_dirty(cx, cookie_key, secure);
    write_cookies(cx, response.headers_mut());
    response
}

fn commit_ephemeral_if_dirty(cx: &Cx, cookie_key: &Key, secure: bool) {
    let maybe_to_save = {
        let cell = context::<SessionStateCell>(cx);
        let guard = cell.lock();
        if guard.dirty {
            Some(guard.ephemeral.clone())
        } else {
            None
        }
    };

    if let Some(ephemeral) = maybe_to_save {
        let pjar = configured_private_jar(cx, cookie_key, secure);
        if let Err(e) = cookie_store::<EphemeralSession, _>(pjar, EPHEMERAL_SESSION_COOKIE)
            .set(ephemeral)
            .commit()
        {
            tracing::error!("failed to commit _frank_mega_session cookie: {e}");
        }
    }
}

fn configured_private_jar<'a>(cx: &'a Cx, key: &'a Key, secure: bool) -> impl Cookies + 'a {
    cookies(cx)
        .private(key)
        .override_path("/")
        .override_http_only(true)
        .override_same_site(SameSite::Lax)
        .override_secure(secure)
}

fn remove_session_id_cookie(cx: &Cx, secure: bool) {
    cookies(cx).remove(
        Cookie::build((PERSISTENT_SESSION_COOKIE, ""))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(secure)
            .build(),
    );
}

pub fn is_secure_cookie(cx: &Cx) -> bool {
    let state = context::<AppState>(cx);
    state.config.force_ssl || request_meta(cx).effective_scheme == "https"
}

/// `ActionController::InvalidAuthenticityToken` -> production `public/422.html`.
const PUBLIC_422_HTML: &str = include_str!("../../public/422.html");
const PUBLIC_500_HTML: &str = include_str!("../../public/500.html");

pub(crate) fn invalid_csrf_response() -> Response {
    let mut resp = Response::new(Body::from(PUBLIC_422_HTML));
    *resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

pub(crate) fn is_urlencoded_content_type(ct: Option<&str>) -> bool {
    ct.is_some_and(|raw| {
        raw.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

fn is_multipart(ct: Option<&str>) -> bool {
    ct.is_some_and(|raw| {
        raw.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("multipart/form-data")
    })
}

fn extract_form_method_override(bytes: &[u8]) -> Option<Method> {
    let mut found = None;
    for (k, v) in url::form_urlencoded::parse(bytes) {
        if k == "_method" {
            found = parse_method_override(&v);
        }
    }
    found
}

fn extract_form_csrf_and_method(bytes: &[u8]) -> (Option<String>, Option<Method>) {
    let mut token = None;
    let mut method_override = None;
    for (k, v) in url::form_urlencoded::parse(bytes) {
        if k == "authenticity_token" {
            token = Some(v.into_owned());
        } else if k == "_method" {
            method_override = parse_method_override(&v);
        }
    }
    (token, method_override)
}

pub(crate) fn parse_method_override(val: &str) -> Option<Method> {
    let trimmed = val.trim();
    if trimmed.eq_ignore_ascii_case("delete") {
        Some(Method::DELETE)
    } else if trimmed.eq_ignore_ascii_case("patch") {
        Some(Method::PATCH)
    } else if trimmed.eq_ignore_ascii_case("put") {
        Some(Method::PUT)
    } else {
        None
    }
}

fn path_and_query_string(cx: &Cx) -> String {
    uri(cx)
        .path_and_query()
        .map_or_else(|| uri(cx).path().to_owned(), |pq| pq.as_str().to_owned())
}

// ============================================================================
// HTTP 302 Found & 303 See Other Redirect Types (Rails status-code parity)
// ============================================================================

/// HTTP `302 Found` redirect (usable both as `Ok(found_redirect(...))` in routes
/// and `Err(FoundRedirect::new(...).into())` via `?` in guards like `require_user`).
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
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::FOUND;
        let hv =
            HeaderValue::from_str(&self.location).unwrap_or_else(|_| HeaderValue::from_static("/"));
        resp.headers_mut().insert(LOCATION, hv);
        Ok(resp)
    }
}

/// HTTP `303 See Other` redirect (used by `DELETE /session` logout).
#[derive(Debug, Clone)]
pub struct SeeOtherRedirect {
    location: String,
}

impl SeeOtherRedirect {
    pub fn new(location: impl Into<String>) -> Self {
        Self {
            location: sanitize_header_location(&location.into()),
        }
    }
}

impl std::fmt::Display for SeeOtherRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "303 See Other -> {}", self.location)
    }
}

impl std::error::Error for SeeOtherRedirect {}

impl IntoResponse for SeeOtherRedirect {
    fn into_response(self, _cx: &Cx) -> TopcoatResult<Response> {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        let hv =
            HeaderValue::from_str(&self.location).unwrap_or_else(|_| HeaderValue::from_static("/"));
        resp.headers_mut().insert(LOCATION, hv);
        Ok(resp)
    }
}

pub fn found_redirect(location: impl Into<String>) -> Response {
    let loc = sanitize_header_location(&location.into());
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    let hv = HeaderValue::from_str(&loc).unwrap_or_else(|_| HeaderValue::from_static("/"));
    resp.headers_mut().insert(LOCATION, hv);
    resp
}

pub fn see_other_redirect(location: impl Into<String>) -> Response {
    let loc = sanitize_header_location(&location.into());
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    let hv = HeaderValue::from_str(&loc).unwrap_or_else(|_| HeaderValue::from_static("/"));
    resp.headers_mut().insert(LOCATION, hv);
    resp
}

fn sanitize_header_location(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

// ============================================================================
// Rack/Rails-Compatible `UrlForm` Extractor (last-wins on duplicate checkbox keys)
// ============================================================================

/// Parses `application/x-www-form-urlencoded` bodies (or query strings on `GET`/`HEAD`)
/// into a last-value-wins map matching Rack/Rails parameter semantics (critical for Rails
/// hidden + checkbox pairs like `user[terms_accepted]=0&user[terms_accepted]=1`).
#[derive(Debug, Clone, Default)]
pub struct UrlForm {
    fields: IndexMap<String, String>,
}

impl UrlForm {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut fields = IndexMap::new();
        for (k, v) in url::form_urlencoded::parse(bytes) {
            fields.insert(k.into_owned(), v.into_owned());
        }
        Self { fields }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    pub fn get_str(&self, key: &str) -> &str {
        self.get(key).unwrap_or("")
    }

    pub fn get_trimmed(&self, key: &str) -> &str {
        self.get_str(key).trim()
    }

    /// `params.require(:name)`: true when any `name[...]` key was submitted.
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
        if matches!(method(cx), &Method::GET | &Method::HEAD) {
            let q = uri(cx).query().unwrap_or_default();
            return Ok(Self::from_bytes(q.as_bytes()));
        }

        if content_type(cx).is_none() {
            return Ok(Self::default());
        }

        if !is_urlencoded_content_type(content_type(cx)) {
            return Ok(Self::default());
        }

        let bytes = to_bytes(body, body_limit(cx)).await?;
        Ok(Self::from_bytes(&bytes))
    }
}

// ============================================================================
// Session, Flash, CSRF & Authentication Helpers
// ============================================================================

pub fn session_csrf_token(cx: &Cx) -> String {
    context::<SessionStateCell>(cx)
        .lock()
        .ephemeral
        .csrf_token
        .clone()
}

pub fn is_csrf_verified(cx: &Cx) -> bool {
    context::<SessionStateCell>(cx).lock().csrf_verified
}

/// Verifies a candidate CSRF token (e.g. from a streaming `multipart/form-data` `authenticity_token`
/// field in Phase 3's `POST /uploads` handler) against the session's `csrf_token` in constant time.
pub fn verify_csrf_token(cx: &Cx, candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut guard = context::<SessionStateCell>(cx).lock();
    let ok = constant_time_eq(trimmed.as_bytes(), guard.ephemeral.csrf_token.as_bytes());
    if ok {
        guard.csrf_verified = true;
    }
    ok
}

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

/// Sets `flash.now[:alert]` for the current response's view without persisting into the cookie.
pub fn set_flash_now_alert(cx: &Cx, message: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.current_flash.alert = Some(message.into());
}

/// Sets `flash.now[:notice]` for the current response's view without persisting into the cookie.
pub fn set_flash_now_notice(cx: &Cx, message: impl Into<String>) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.current_flash.notice = Some(message.into());
}

/// Reads `EphemeralSession` without marking the session cookie dirty.
pub fn read_ephemeral_session<R>(cx: &Cx, f: impl FnOnce(&EphemeralSession) -> R) -> R {
    let guard = context::<SessionStateCell>(cx).lock();
    f(&guard.ephemeral)
}

/// Mutates `EphemeralSession` in-place and marks the session cookie dirty for commit.
pub fn with_ephemeral_session<R, F>(cx: &Cx, f: F) -> R
where
    F: FnOnce(&mut EphemeralSession) -> R,
{
    let mut guard = context::<SessionStateCell>(cx).lock();
    let out = f(&mut guard.ephemeral);
    guard.dirty = true;
    out
}

/// Resets the ephemeral session (generating a fresh CSRF token and clearing all transient keys,
/// including `return_to_after_authenticating`), preventing session fixation prior to 2FA challenges
/// and clearing state upon account deletion.
pub fn reset_ephemeral_session(cx: &Cx) {
    let mut guard = context::<SessionStateCell>(cx).lock();
    guard.ephemeral = EphemeralSession::new_fresh();
    guard.current_flash = FlashData::default();
    guard.dirty = true;
}

/// Requires an authenticated, non-expired, non-banned user session (`Authentication#require_authentication`).
/// - If unauthenticated and `User.count == 0`: redirects `302 -> /setup`.
/// - If unauthenticated and `User.count > 0`: stores `return_to_after_authenticating` and redirects `302 -> /session/new`.
pub async fn require_user(cx: &Cx) -> TopcoatResult<AuthenticatedSession> {
    if let Some(auth) = current_auth(cx) {
        return Ok(auth);
    }

    let state = context::<AppState>(cx);
    let user_count = users::count_users(state.db.pool()).await.unwrap_or(1);
    if user_count == 0 {
        return Err(FoundRedirect::new("/setup").into());
    }

    let full_url = format!("{}{}", request_meta(cx).base_url, path_and_query_string(cx));
    with_ephemeral_session(cx, |sess| {
        sess.return_to_after_authenticating = Some(full_url);
    });

    Err(FoundRedirect::new("/session/new").into())
}

/// Requires an authenticated admin user (`Admin::ApplicationController#require_admin`).
/// - First runs `require_user(cx)`.
/// - If `!user.is_admin()`: sets literal `flash.alert = "Not authorized."` and redirects `302 -> /`.
pub async fn require_admin(cx: &Cx) -> TopcoatResult<AuthenticatedSession> {
    let auth = require_user(cx).await?;
    if !auth.user.is_admin() {
        set_flash_alert(cx, "Not authorized.");
        return Err(FoundRedirect::new("/").into());
    }
    Ok(auth)
}

/// Creates a new persistent SQLite `sessions` row and sets the Rails-compatible signed `session_id` cookie.
pub async fn start_new_session_for(cx: &Cx, user: &UserRow) -> TopcoatResult<SessionRow> {
    let state = context::<AppState>(cx);
    let meta = request_meta(cx);
    let ua = headers(cx)
        .get(topcoat::router::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());

    let new_session = sessions::create(
        state.db.pool(),
        user.id,
        Some(&meta.client_ip),
        ua,
        state.config.session_lifetime_hours,
    )
    .await
    .map_err(|e| std::io::Error::other(format!("failed to create session: {e}")))?;

    let secure = is_secure_cookie(cx);
    let lifetime_hours = i64::try_from(state.config.session_lifetime_hours).unwrap_or(720);
    cookies(cx).signed(&state.cookie_key).add(
        Cookie::build((PERSISTENT_SESSION_COOKIE, new_session.id.to_string()))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(secure)
            .max_age(cookie_time::Duration::hours(lifetime_hours))
            .build(),
    );

    let prior_auth = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        guard.ephemeral.csrf_token = urlsafe_base64(32);
        guard.ephemeral.pending_user_id = None;
        guard.ephemeral.pending_challenge_at = None;
        guard.ephemeral.pending_password_salt = None;
        guard.ephemeral.two_factor_step_up_at = None;
        guard.ephemeral.two_factor_step_up_user_id = None;
        guard.ephemeral.webauthn_creation_challenge = None;
        guard.ephemeral.webauthn_creation_state = None;
        guard.ephemeral.webauthn_authentication_challenge = None;
        guard.ephemeral.webauthn_authentication_state = None;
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

/// Destroys the current SQLite `sessions` row, expires the `session_id` cookie,
/// and resets `_frank_mega_session` with a freshly rotated `csrf_token`.
pub async fn terminate_session(cx: &Cx) -> TopcoatResult<()> {
    let state = context::<AppState>(cx);
    let existing = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        guard.ephemeral = EphemeralSession::new_with_csrf();
        guard.current_flash = FlashData::default();
        guard.dirty = true;
        guard.auth.take()
    };

    if let Some(auth) = existing {
        let _ = sessions::delete(state.db.pool(), auth.session.id).await;
    }

    remove_session_id_cookie(cx, is_secure_cookie(cx));
    Ok(())
}

/// Pops `return_to_after_authenticating` from the ephemeral session and returns a validated
/// same-host redirect path (preventing open redirects), falling back to `"/"`.
pub fn after_authentication_url(cx: &Cx) -> String {
    let saved = {
        let mut guard = context::<SessionStateCell>(cx).lock();
        let val = guard.ephemeral.return_to_after_authenticating.take();
        if val.is_some() {
            guard.dirty = true;
        }
        val
    };

    let Some(raw) = saved else {
        return "/".to_owned();
    };

    validate_safe_return_to(&raw, &request_meta(cx).host_header).unwrap_or_else(|| "/".to_owned())
}

pub fn validate_safe_return_to(raw_url: &str, request_host_header: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }

    // Relative path (`/profile?x=1`), rejecting protocol-relative `//evil.com` and `/\evil.com`
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') {
            return None;
        }
        return Some(trimmed.to_owned());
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

    if let Some(url_port) = parsed.port() {
        let expected_port = req_port.and_then(|p| p.parse::<u16>().ok());
        if expected_port != Some(url_port) {
            return None;
        }
    }

    let mut path_and_query = parsed.path().to_owned();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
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

        // Open-redirect attack vectors rejected
        assert_eq!(
            validate_safe_return_to("https://evil.example.com/phish", "mega.akitando.io"),
            None
        );
        assert_eq!(
            validate_safe_return_to("//evil.example.com/phish", "mega.akitando.io"),
            None
        );
        assert_eq!(
            validate_safe_return_to("/\\evil.example.com", "mega.akitando.io"),
            None
        );
        assert_eq!(
            validate_safe_return_to("javascript:alert(1)", "mega.akitando.io"),
            None
        );
    }

    #[test]
    fn url_form_last_value_wins_for_rails_hidden_plus_checkbox_inputs() {
        let unchecked = UrlForm::from_bytes(b"user%5Bterms_accepted%5D=0");
        assert!(!unchecked.get_bool("user[terms_accepted]"));

        let checked = UrlForm::from_bytes(b"user%5Bterms_accepted%5D=0&user%5Bterms_accepted%5D=1");
        assert!(checked.get_bool("user[terms_accepted]"));
    }

    #[test]
    fn derive_cookie_key_is_deterministic_and_secret_dependent() {
        let a = derive_cookie_key("secret-one");
        let b = derive_cookie_key("secret-one");
        let c = derive_cookie_key("secret-two");
        assert_eq!(a.master(), b.master());
        assert_ne!(a.master(), c.master());
    }

    #[test]
    fn flash_data_is_empty_only_when_every_slot_is_unset() {
        assert!(FlashData::default().is_empty());
        for flash in [
            FlashData {
                notice: Some("n".into()),
                ..FlashData::default()
            },
            FlashData {
                alert: Some("a".into()),
                ..FlashData::default()
            },
            FlashData {
                temp_password: Some("p".into()),
                ..FlashData::default()
            },
            FlashData {
                invitation_url: Some("u".into()),
                ..FlashData::default()
            },
        ] {
            assert!(!flash.is_empty());
        }
    }

    #[test]
    fn ephemeral_session_serializes_compactly_and_round_trips() {
        let fresh = EphemeralSession::new_fresh();
        assert_ne!(fresh.csrf_token, "");
        assert_ne!(fresh.csrf_token, EphemeralSession::default().csrf_token);
        assert_ne!(
            fresh.csrf_token,
            EphemeralSession::new_with_csrf().csrf_token
        );

        let json = serde_json::to_value(&fresh).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 2, "only csrf_token and flash serialize: {obj:?}");

        let mut full = fresh.clone();
        full.flash.notice = Some("hello".into());
        full.pending_user_id = Some(9);
        full.preview_claims.insert("hash".into(), 123);
        let back: EphemeralSession =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back.flash.notice.as_deref(), Some("hello"));
        assert_eq!(back.pending_user_id, Some(9));
        assert_eq!(back.preview_claims.get("hash"), Some(&123));
        assert_eq!(back.csrf_token, full.csrf_token);

        // Missing optional fields default instead of failing to deserialize old cookies.
        let minimal: EphemeralSession = serde_json::from_str(r#"{"csrf_token":"abc"}"#).unwrap();
        assert!(minimal.flash.is_empty());
        assert!(minimal.preview_claims.is_empty());
    }

    #[test]
    fn content_type_helpers_ignore_parameters_and_case() {
        assert!(is_urlencoded_content_type(Some(
            "Application/X-WWW-Form-Urlencoded; charset=UTF-8"
        )));
        assert!(!is_urlencoded_content_type(Some("application/json")));
        assert!(!is_urlencoded_content_type(Some("multipart/form-data")));
        assert!(!is_urlencoded_content_type(None));

        assert!(is_multipart(Some("multipart/form-data; boundary=----abc")));
        assert!(is_multipart(Some(" MULTIPART/FORM-DATA ")));
        assert!(!is_multipart(Some("application/x-www-form-urlencoded")));
        assert!(!is_multipart(None));
    }

    #[test]
    fn method_override_accepts_only_delete_patch_put_case_insensitively() {
        assert_eq!(parse_method_override("delete"), Some(Method::DELETE));
        assert_eq!(parse_method_override(" PATCH "), Some(Method::PATCH));
        assert_eq!(parse_method_override("Put"), Some(Method::PUT));
        assert_eq!(parse_method_override("get"), None);
        assert_eq!(parse_method_override("post"), None);
        assert_eq!(parse_method_override(""), None);
    }

    #[test]
    fn form_body_extractors_pick_last_method_and_token() {
        assert_eq!(
            extract_form_method_override(b"a=1&_method=delete"),
            Some(Method::DELETE)
        );
        assert_eq!(extract_form_method_override(b"a=1"), None);
        assert_eq!(extract_form_method_override(b"_method=bogus"), None);
        // Last `_method` wins, including an invalid last value clearing an earlier one.
        assert_eq!(
            extract_form_method_override(b"_method=delete&_method=put"),
            Some(Method::PUT)
        );
        assert_eq!(
            extract_form_method_override(b"_method=delete&_method=nope"),
            None
        );

        assert_eq!(extract_form_csrf_and_method(b""), (None, None));
        assert_eq!(
            extract_form_csrf_and_method(b"authenticity_token=tok%2B1&_method=patch&x=y"),
            (Some("tok+1".to_owned()), Some(Method::PATCH))
        );
        assert_eq!(
            extract_form_csrf_and_method(b"authenticity_token=a&authenticity_token=b"),
            (Some("b".to_owned()), None)
        );
        assert_eq!(extract_form_csrf_and_method(b"_method=get"), (None, None));
    }

    #[test]
    fn redirect_helpers_set_status_and_strip_control_characters() {
        let found = found_redirect("/a\r\nSet-Cookie: x=1");
        assert_eq!(found.status(), StatusCode::FOUND);
        assert_eq!(found.headers()[LOCATION], "/aSet-Cookie: x=1");

        let other = see_other_redirect("/login");
        assert_eq!(other.status(), StatusCode::SEE_OTHER);
        assert_eq!(other.headers()[LOCATION], "/login");

        assert_eq!(sanitize_header_location("/x\t\u{7f}y\n"), "/xy");

        assert_eq!(FoundRedirect::new("/p\n").to_string(), "302 Found -> /p");
        assert_eq!(
            SeeOtherRedirect::new("/q").to_string(),
            "303 See Other -> /q"
        );
        let err: Box<dyn std::error::Error> = Box::new(FoundRedirect::new("/z"));
        assert_eq!(err.to_string(), "302 Found -> /z");
        let err: Box<dyn std::error::Error> = Box::new(SeeOtherRedirect::new("/z"));
        assert_eq!(err.to_string(), "303 See Other -> /z");
    }

    #[test]
    fn url_form_accessors_trim_default_and_decode() {
        let form = UrlForm::from_bytes(b"email=+a%40b.c+&empty=&flag=YES&off=no&plus=a%2Bb");
        assert_eq!(form.get("email"), Some(" a@b.c "));
        assert_eq!(form.get_trimmed("email"), "a@b.c");
        assert_eq!(form.get("missing"), None);
        assert_eq!(form.get_str("missing"), "");
        assert_eq!(form.get_str("empty"), "");
        assert_eq!(form.get("plus"), Some("a+b"));
        assert!(form.get_bool("flag"));
        assert!(!form.get_bool("off"));
        assert!(!form.get_bool("empty"));
        assert!(!form.get_bool("missing"));

        for truthy in ["1", "true", "TRUE", "on", " yes "] {
            let f = UrlForm::from_bytes(format!("k={}", truthy.replace(' ', "%20")).as_bytes());
            assert!(f.get_bool("k"), "{truthy}");
        }
        for falsy in ["0", "false", "off", "no", "2", "y"] {
            let f = UrlForm::from_bytes(format!("k={falsy}").as_bytes());
            assert!(!f.get_bool("k"), "{falsy}");
        }

        assert!(UrlForm::from_bytes(b"").get("a").is_none());
    }

    #[test]
    fn url_form_has_group_requires_bracketed_prefix() {
        let form = UrlForm::from_bytes(b"user%5Bemail%5D=a&other=1&usersx=2&user=3");
        assert!(form.has_group("user"));
        assert!(!form.has_group("other"));
        assert!(!form.has_group("users"));
        assert!(!form.has_group("missing"));
        assert!(!UrlForm::default().has_group("user"));
    }

    #[test]
    fn safe_return_to_handles_ports_schemes_and_malformed_input() {
        let host = "mega.akitando.io";
        assert_eq!(validate_safe_return_to("", host), None);
        assert_eq!(validate_safe_return_to("   ", host), None);
        assert_eq!(validate_safe_return_to("/a\nb", host), None);
        assert_eq!(validate_safe_return_to("/a\u{0}b", host), None);
        assert_eq!(
            validate_safe_return_to("  /ok?x=1  ", host),
            Some("/ok?x=1".to_owned())
        );
        assert_eq!(
            validate_safe_return_to("ftp://mega.akitando.io/x", host),
            None
        );
        assert_eq!(validate_safe_return_to("not a url", host), None);
        assert_eq!(validate_safe_return_to("mailto:a@b.c", host), None);

        // Host comparison is case-insensitive; empty path normalizes to `/`.
        assert_eq!(
            validate_safe_return_to("https://MEGA.akitando.io", host),
            Some("/".to_owned())
        );
        // Explicit port must match the request host's port.
        assert_eq!(
            validate_safe_return_to("http://localhost:3000/x", "localhost:3000"),
            Some("/x".to_owned())
        );
        assert_eq!(
            validate_safe_return_to("http://localhost:3001/x", "localhost:3000"),
            None
        );
        assert_eq!(
            validate_safe_return_to("http://localhost:3000/x", "localhost"),
            None
        );
        // Subdomain / suffix tricks rejected.
        assert_eq!(
            validate_safe_return_to("https://mega.akitando.io.evil.com/x", host),
            None
        );
        // Invalid request host header yields no match.
        assert_eq!(
            validate_safe_return_to("https://mega.akitando.io/x", ""),
            None
        );
    }
}
