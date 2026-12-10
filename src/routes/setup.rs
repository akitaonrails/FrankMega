use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::tokens::constant_time_eq,
    db::users,
    error::AppError,
    i18n::{resolve_plain, t},
    middleware::{UrlForm, found_redirect, require_user, set_flash_notice, start_new_session_for},
    routes::{collect_email_and_password_errors, plain_not_found},
    ui::{
        INPUT_CLASS, LABEL_CLASS, PRIMARY_BTN_FULL_CLASS, app_shell, centered_card, csrf_input,
        form_errors, render_html_response,
    },
};

#[route(GET "/setup")]
pub async fn setup_new(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    if users::count_users(state.db.pool()).await.unwrap_or(0) > 0 {
        return locked_out_setup_response(cx).await;
    }

    let token_configured = is_setup_token_configured(state);
    render_html_response(
        cx,
        StatusCode::OK,
        setup_page_view(cx, token_configured, Vec::new(), String::new()),
    )
    .await
}

#[route(POST "/setup")]
pub async fn setup_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    if users::count_users(state.db.pool()).await.unwrap_or(0) > 0 {
        return locked_out_setup_response(cx).await;
    }

    let token_configured = is_setup_token_configured(state);
    let submitted_token = form.get_str("setup_token");
    let raw_email = form.get_str("user[email_address]").to_owned();
    let password = form.get_str("user[password]");
    let password_confirmation = form.get_str("user[password_confirmation]");

    let valid_token = state.config.setup_token.as_deref().is_some_and(|expected| {
        !expected.is_empty()
            && !submitted_token.is_empty()
            && constant_time_eq(expected.as_bytes(), submitted_token.as_bytes())
    });

    if !valid_token {
        let errors = vec![resolve_plain(&t!(flash_setup_create_token_required), cx)];
        return render_html_response(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            setup_page_view(cx, token_configured, errors, raw_email),
        )
        .await;
    }

    let errors = collect_email_and_password_errors(cx, &raw_email, password, password_confirmation);
    if !errors.is_empty() {
        return render_html_response(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            setup_page_view(cx, token_configured, errors, raw_email),
        )
        .await;
    }

    match users::create_first_admin(&state.db, &raw_email, password).await {
        Ok(admin) => {
            start_new_session_for(cx, &admin).await?;
            set_flash_notice(cx, resolve_plain(&t!(flash_setup_create_notice), cx));
            Ok(found_redirect("/"))
        }
        // Race condition: another request created the first admin simultaneously
        Err(AppError::Conflict(_)) => Ok(found_redirect("/")),
        Err(AppError::Validation(msg)) => {
            render_html_response(
                cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                setup_page_view(cx, token_configured, vec![msg], raw_email),
            )
            .await
        }
        Err(e) => Err(std::io::Error::other(format!("setup creation error: {e}")).into()),
    }
}

/// When `User.count > 0`, Rails' route constraint on `/setup` misses and falls through to
/// `*unmatched` (`application#route_not_found`), which runs `require_authentication`:
/// - Unauthenticated -> `302 /session/new`
/// - Authenticated -> `404 "Not Found"` plain text
async fn locked_out_setup_response(cx: &Cx) -> TopcoatResult<Response> {
    let _auth = require_user(cx).await?;
    Ok(plain_not_found())
}

fn is_setup_token_configured(state: &AppState) -> bool {
    state
        .config
        .setup_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty())
}

fn setup_page_view(
    cx: &Cx,
    setup_token_configured: bool,
    errors: Vec<String>,
    email_value: String,
) -> impl View + use<'_> {
    view! {
        app_shell(
            setup_form_card(
                setup_token_configured: setup_token_configured,
                errors: errors,
                email_value: email_value
            )
        )
    }
}

#[component]
async fn setup_form_card(
    cx: &Cx,
    setup_token_configured: bool,
    errors: Vec<String>,
    email_value: String,
) -> TopcoatResult<impl View> {
    let app_name = resolve_plain(&t!(app_name), cx);
    let subtitle = resolve_plain(&t!(setup_new_heading), cx);

    Ok(view! {
        centered_card(
            heading: app_name,
            subtitle: Some(subtitle),
            form_errors(errors: errors)

            if !setup_token_configured {
                <div
                    class="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-3 mb-4 text-sm text-red-700 dark:text-red-300"
                >
                    (t!(flash_setup_create_token_required))
                </div>
            }

            <form method="post" action="/setup" class="space-y-6">
                csrf_input()

                <div>
                    <label for="setup_token" class=(LABEL_CLASS)>
                        (t!(setup_new_token))
                    </label>
                    <input
                        type="password"
                        name="setup_token"
                        id="setup_token"
                        required=""
                        autocomplete="off"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div>
                    <label for="user_email_address" class=(LABEL_CLASS)>
                        "Email address"
                    </label>
                    <input
                        type="email"
                        name="user[email_address]"
                        id="user_email_address"
                        value=(email_value)
                        required=""
                        autofocus=""
                        autocomplete="email"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div>
                    <label for="user_password" class=(LABEL_CLASS)>"Password"</label>
                    <input
                        type="password"
                        name="user[password]"
                        id="user_password"
                        required=""
                        autocomplete="new-password"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div>
                    <label for="user_password_confirmation" class=(LABEL_CLASS)>
                        "Password confirmation"
                    </label>
                    <input
                        type="password"
                        name="user[password_confirmation]"
                        id="user_password_confirmation"
                        required=""
                        autocomplete="new-password"
                        class=(INPUT_CLASS)
                    >
                </div>

                <button type="submit" class=(PRIMARY_BTN_FULL_CLASS)>
                    (t!(setup_new_submit))
                </button>
            </form>
        )
    })
}
