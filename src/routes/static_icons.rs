use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    router::{header, response::IntoResponse, route},
};

use crate::middleware::HEALTH_UP_HTML;

const ICON_PNG_BYTES: &[u8] = include_bytes!("../../public/icon.png");
const ICON_SVG_BYTES: &[u8] = include_bytes!("../../public/icon.svg");
const STATIC_CACHE_CONTROL: &str = "public, max-age=31556952";

/// Rails-compatible health check endpoint (`GET /up` -> `200 OK` HTML).
/// Note: `RedactedLogLayer` also fast-paths `GET /up` and `HEAD /up` before Host/SSL/rate-limit checks.
#[route(GET "/up")]
pub async fn health_up(cx: &Cx) -> TopcoatResult<impl IntoResponse> {
    let _ = cx;
    Ok((
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        HEALTH_UP_HTML,
    ))
}

#[route(GET "/icon.png")]
pub async fn icon_png(cx: &Cx) -> TopcoatResult<impl IntoResponse> {
    let _ = cx;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, STATIC_CACHE_CONTROL),
        ],
        ICON_PNG_BYTES,
    ))
}

#[route(GET "/icon.svg")]
pub async fn icon_svg(cx: &Cx) -> TopcoatResult<impl IntoResponse> {
    let _ = cx;
    Ok((
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, STATIC_CACHE_CONTROL),
        ],
        ICON_SVG_BYTES,
    ))
}

const ROBOTS_TXT: &str = include_str!("../../public/robots.txt");

#[route(GET "/robots.txt")]
pub async fn robots_txt(cx: &Cx) -> TopcoatResult<impl IntoResponse> {
    let _ = cx;
    Ok((
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        ROBOTS_TXT,
    ))
}
