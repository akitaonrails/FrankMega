use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    router::{path_param, response::Response, route},
};

use crate::{middleware::require_user, routes::plain_not_found};

path_param!(*unmatched);

/// Auth-first catch-all route matching Rails `match "*unmatched", to: "application#route_not_found", via: :all`:
/// - Unauthenticated -> `302 /setup` (when `users == 0`) or `302 /session/new`
/// - Authenticated -> `404 Not Found` plain text `"Not Found"`
#[route(* "/{*unmatched}")]
pub async fn catch_all_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = unmatched(cx);
    route_not_found(cx).await
}

#[route([POST, PUT, PATCH, DELETE] "/")]
pub async fn root_unmatched_method(cx: &Cx) -> TopcoatResult<Response> {
    route_not_found(cx).await
}

pub async fn route_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _auth = require_user(cx).await?;
    Ok(plain_not_found())
}
