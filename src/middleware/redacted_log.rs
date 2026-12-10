use std::time::Instant;

use topcoat::{
    context::Cx,
    router::{
        Body, Layer, LayerFuture, Method, Next, Path, StatusCode,
        error::RewriteError,
        header::{CONTENT_TYPE, HeaderValue},
        request::{method, original_method, original_uri, uri},
        response::{IntoResponse, Response},
    },
};

pub const HEALTH_UP_HTML: &str =
    "<!DOCTYPE html><html><body style=\"background-color: green\"></body></html>";

/// Outermost Layer 1:
/// 1. Fast-paths `GET /up` and `HEAD /up` (`200 OK` HTML health check), bypassing Host checks,
///    SSL/HSTS, rate limits, browser gate, and request logging.
/// 2. Logs all other requests with capability tokens (`/d/*`, `/passwords/*`, `/register/*`)
///    redacted and query strings/cookies/parameters omitted.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedactedLogLayer;

impl Layer for RedactedLogLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let req_path = uri(cx).path();
            let req_method = method(cx);

            if req_path == "/up" && matches!(req_method, &Method::GET | &Method::HEAD) {
                let resp_body = if req_method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(HEALTH_UP_HTML)
                };
                let mut resp = Response::new(resp_body);
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                return Ok(resp);
            }

            let start = Instant::now();
            match next.run(cx, body).await {
                Ok(response) => {
                    log_redacted(cx, response.status(), start.elapsed());
                    Ok(response)
                }
                Err(err) => {
                    // Do not log intermediate `_method` internal rewrites; the rewritten
                    // dispatch logs the final HTTP status code once.
                    if err.is::<RewriteError>() {
                        return Err(err);
                    }
                    let response = err.into_response(cx)?;
                    log_redacted(cx, response.status(), start.elapsed());
                    Ok(response)
                }
            }
        })
    }
}

fn log_redacted(cx: &Cx, status: StatusCode, elapsed: std::time::Duration) {
    let orig_method = original_method(cx);
    let eff_method = method(cx);
    let redacted = redact_capability_path(original_uri(cx).path());
    let duration_ms = elapsed.as_secs_f64() * 1000.0;

    if orig_method == eff_method {
        tracing::info!(
            method = %eff_method,
            path = %redacted,
            status = status.as_u16(),
            duration_ms = format_args!("{duration_ms:.2}"),
            "HTTP request completed"
        );
    } else {
        tracing::info!(
            method = %eff_method,
            original_method = %orig_method,
            path = %redacted,
            status = status.as_u16(),
            duration_ms = format_args!("{duration_ms:.2}"),
            "HTTP request completed"
        );
    }
}

/// Scrubs capability-bearing URL segments before writing to logs, matching and extending
/// `config/initializers/redact_capability_paths.rb` (`RedactingLogFormatter`).
///
/// Never includes query strings (`?token=...`).
pub fn redact_capability_path(raw_path_or_uri: &str) -> String {
    let path_only = raw_path_or_uri
        .split_once('?')
        .map_or(raw_path_or_uri, |(p, _)| p);

    for prefix in ["/d/", "/passwords/", "/register/"] {
        if let Some(rest) = path_only.strip_prefix(prefix) {
            if rest.is_empty() {
                return path_only.to_owned();
            }
            let (token_seg, tail) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            // Keep static route `/passwords/new` readable while redacting every token segment
            // (including padded Base64 `==--hmac` and percent-encoded segments).
            if prefix == "/passwords/" && token_seg == "new" && tail.is_empty() {
                return path_only.to_owned();
            }
            if !token_seg.is_empty() {
                return format!("{prefix}[REDACTED]{tail}");
            }
        }
    }

    path_only.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_download_password_and_registration_capability_segments_and_strips_queries() {
        assert_eq!(redact_capability_path("/d/abcXYZ_123-def"), "/d/[REDACTED]");
        assert_eq!(
            redact_capability_path("/d/abcXYZ_123-def/file"),
            "/d/[REDACTED]/file"
        );
        assert_eq!(
            redact_capability_path("/d/abcXYZ_123-def/preview"),
            "/d/[REDACTED]/preview"
        );
        assert_eq!(
            redact_capability_path(
                "/passwords/eyJfcmFpbHMiOnsiZGF0YSI6WzEsIkNKIl19fQ==--55c94afc/edit"
            ),
            "/passwords/[REDACTED]/edit"
        );
        assert_eq!(
            redact_capability_path("/passwords/eyJfcmFpbHMi%3D%3D--55c94afc"),
            "/passwords/[REDACTED]"
        );
        assert_eq!(redact_capability_path("/passwords/new"), "/passwords/new");
        assert_eq!(
            redact_capability_path("/register/inv_Code-987"),
            "/register/[REDACTED]"
        );
        assert_eq!(
            redact_capability_path("/webauthn/session/new?email_address=secret@example.com"),
            "/webauthn/session/new"
        );
    }
}
