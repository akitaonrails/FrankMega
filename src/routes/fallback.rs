use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    router::{path_param, response::Response, route},
};

use crate::{
    middleware::require_user,
    routes::{plain_not_found, record_not_found},
};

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

path_param!(token);

/// `resource :session` / `resources :passwords` declare actions the controllers do not
/// implement; Rails raises `AbstractController::ActionNotFound`, rendered as `public/404.html`.
#[route([GET, PATCH, PUT] "/session")]
pub async fn session_action_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = cx;
    Ok(record_not_found())
}

#[route(GET "/session/edit")]
pub async fn session_edit_action_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = cx;
    Ok(record_not_found())
}

#[route(GET "/passwords")]
pub async fn passwords_index_action_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = cx;
    Ok(record_not_found())
}

#[route([GET, DELETE] "/passwords/{token}")]
pub async fn passwords_show_action_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = token(cx);
    Ok(record_not_found())
}
