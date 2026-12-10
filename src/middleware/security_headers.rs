use topcoat::{
    context::{Cx, context},
    router::{
        Body, Layer, LayerFuture, Next, Path,
        error::RewriteError,
        header::{HeaderMap, HeaderName, HeaderValue},
        response::{IntoResponse, Response},
    },
};

use crate::{AppState, crypto::tokens::random_base64_16, middleware::host_and_ssl::request_meta};

#[derive(Debug, Clone)]
pub struct CspNonce(pub String);

pub fn csp_nonce(cx: &Cx) -> &str {
    &context::<CspNonce>(cx).0
}

/// Layer 5:
/// 1. Injects the configured `Locale` (`en` or `pt-BR`) and a fresh per-request 16-byte Base64
///    `CspNonce` into `Cx`.
/// 2. Appends strict security headers (`X-Frame-Options`, `X-Content-Type-Options`,
///    `X-Download-Options`, `X-Permitted-Cross-Domain-Policies`, `Referrer-Policy`,
///    conditional `Strict-Transport-Security`, and nonce-based `Content-Security-Policy`
///    with **no `'unsafe-eval'`**).
#[derive(Debug, Clone, Copy, Default)]
pub struct SecurityHeadersLayer;

impl Layer for SecurityHeadersLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let state = context::<AppState>(cx);
            let locale = state.config.locale();
            let nonce = random_base64_16();
            let emit_hsts = state.config.force_ssl || request_meta(cx).effective_scheme == "https";

            let cx = cx.with_many((locale, CspNonce(nonce.clone())));

            let mut response: Response = match next.run(&cx, body).await {
                Ok(resp) => resp,
                Err(err) => {
                    if err.is::<RewriteError>() {
                        return Err(err);
                    }
                    err.into_response(&cx)?
                }
            };

            apply_security_headers(response.headers_mut(), &nonce, emit_hsts);
            Ok(response)
        })
    }
}

pub fn apply_security_headers(headers: &mut HeaderMap, nonce: &str, emit_hsts: bool) {
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-download-options"),
        HeaderValue::from_static("noopen"),
    );
    headers.insert(
        HeaderName::from_static("x-permitted-cross-domain-policies"),
        HeaderValue::from_static("none"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );

    if emit_hsts {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31556952; includeSubDomains"),
        );
    }

    let csp = format!(
        "default-src 'self'; font-src 'self'; img-src 'self' data:; media-src 'self'; object-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    );
    if let Ok(csp_val) = HeaderValue::from_str(&csp) {
        headers.insert(HeaderName::from_static("content-security-policy"), csp_val);
    }
}
