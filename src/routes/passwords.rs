use jiff::Timestamp;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, path_param, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::{
        passwords::{hash_password, password_salt_tail_10, validate_password},
        tokens::constant_time_eq,
    },
    db::{timestamp::SqliteTimestamp, users},
    i18n::{resolve_plain, t},
    middleware::{UrlForm, found_redirect, request_meta, set_flash_alert, set_flash_notice},
    ui::{
        INPUT_CLASS, LABEL_CLASS, PRIMARY_BTN_FULL_CLASS, app_shell, centered_card, csrf_input,
        flash_banners, method_override_input, render_html_response,
    },
};

path_param!(token);

#[route(GET "/passwords/new")]
pub async fn passwords_new(cx: &Cx) -> TopcoatResult<Response> {
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(forgot_password_card()) },
    )
    .await
}

#[route(POST "/passwords")]
pub async fn passwords_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let ip = &request_meta(cx).client_ip;

    if !state.rate_limiter.check_passwords_create_limit(ip) {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_passwords_create_rate_limit), cx),
        );
        return Ok(found_redirect("/passwords/new"));
    }

    let email = form.get_str("email_address");
    if let Ok(Some(user)) = users::find_by_email(state.db.pool(), email).await
        && let Ok(salt_tail) = password_salt_tail_10(&user.password_digest)
    {
        let reset_tok = state.rails_verifier.generate_password_reset_token(
            user.id,
            salt_tail,
            Timestamp::now(),
        );
        let reset_url = format!("{}/passwords/{}/edit", request_meta(cx).base_url, reset_tok);
        let loc = topcoat::l10n::try_locale(cx)
            .cloned()
            .unwrap_or_else(|| state.config.locale());
        state
            .mailer
            .deliver_password_reset_later(loc, user.email_address, reset_url)
            .await;
    }

    // Anti-enumeration: identical notice & redirect regardless of whether the account exists
    set_flash_notice(cx, resolve_plain(&t!(flash_passwords_create_notice), cx));
    Ok(found_redirect("/session/new"))
}

#[route(GET "/passwords/{token}/edit")]
pub async fn passwords_edit(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let raw_tok = token(cx);

    if verify_active_reset_token(state, raw_tok).await.is_none() {
        set_flash_alert(cx, resolve_plain(&t!(flash_passwords_invalid_token), cx));
        return Ok(found_redirect("/passwords/new"));
    }

    let tok_owned = raw_tok.to_owned();
    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(reset_password_card(token: tok_owned)) },
    )
    .await
}

#[route([PATCH, PUT] "/passwords/{token}")]
pub async fn passwords_update(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let raw_tok = token(cx).to_owned();

    let Ok((user_id, expected_salt_tail)) = state
        .rails_verifier
        .verify_password_reset_token(&raw_tok, Timestamp::now())
    else {
        set_flash_alert(cx, resolve_plain(&t!(flash_passwords_invalid_token), cx));
        return Ok(found_redirect("/passwords/new"));
    };

    if verify_active_reset_token(state, &raw_tok).await.is_none() {
        set_flash_alert(cx, resolve_plain(&t!(flash_passwords_invalid_token), cx));
        return Ok(found_redirect("/passwords/new"));
    }

    let password = form.get_str("password");
    let password_confirmation = form.get_str("password_confirmation");

    if validate_password(password, Some(password_confirmation)).is_err() {
        set_flash_alert(cx, resolve_plain(&t!(flash_passwords_update_alert), cx));
        return Ok(found_redirect(format!("/passwords/{raw_tok}/edit")));
    }

    let new_digest =
        hash_password(password).map_err(|e| std::io::Error::other(format!("bcrypt error: {e}")))?;

    let applied = users::reset_password_with_salt_and_revoke_sessions(
        &state.db,
        user_id,
        &expected_salt_tail,
        &new_digest,
        SqliteTimestamp::now(),
    )
    .await
    .map_err(|e| std::io::Error::other(format!("password reset error: {e}")))?;

    if !applied {
        set_flash_alert(cx, resolve_plain(&t!(flash_passwords_invalid_token), cx));
        return Ok(found_redirect("/passwords/new"));
    }

    set_flash_notice(cx, resolve_plain(&t!(flash_passwords_update_notice), cx));
    Ok(found_redirect("/session/new"))
}

async fn verify_active_reset_token(state: &AppState, raw_tok: &str) -> Option<users::UserRow> {
    let (user_id, expected_salt_tail) = state
        .rails_verifier
        .verify_password_reset_token(raw_tok, Timestamp::now())
        .ok()?;
    let user = users::find_by_id(state.db.pool(), user_id).await.ok()??;
    let actual_salt_tail = password_salt_tail_10(&user.password_digest).ok()?;
    if !constant_time_eq(actual_salt_tail.as_bytes(), expected_salt_tail.as_bytes()) {
        return None;
    }
    Some(user)
}

#[component]
async fn forgot_password_card(cx: &Cx) -> TopcoatResult<impl View> {
    let heading = resolve_plain(&t!(passwords_new_heading), cx);
    let subtitle = resolve_plain(&t!(passwords_new_subtitle), cx);

    Ok(view! {
        centered_card(
            heading: heading,
            subtitle: Some(subtitle),
            flash_banners(show_notice: false)

            <form method="post" action="/passwords" class="space-y-6">
                csrf_input()

                <div>
                    <label for="email_address" class=(LABEL_CLASS)>
                        "Email address"
                    </label>
                    <input
                        type="email"
                        name="email_address"
                        id="email_address"
                        required=""
                        autofocus=""
                        autocomplete="email"
                        class=(INPUT_CLASS)
                    >
                </div>

                <button type="submit" class=(PRIMARY_BTN_FULL_CLASS)>
                    (t!(passwords_new_submit))
                </button>
            </form>

            <p class="mt-6 text-center text-sm text-gray-600 dark:text-gray-400">
                <a href="/session/new" class="text-primary hover:underline">
                    (t!(passwords_new_back_to_sign_in))
                </a>
            </p>
        )
    })
}

#[component]
async fn reset_password_card(cx: &Cx, token: String) -> TopcoatResult<impl View> {
    let heading = resolve_plain(&t!(passwords_edit_heading), cx);
    let subtitle = resolve_plain(&t!(passwords_edit_subtitle), cx);
    let action_url = format!("/passwords/{token}");

    Ok(view! {
        centered_card(
            heading: heading,
            subtitle: Some(subtitle),
            flash_banners(show_notice: false)

            <form method="post" action=(action_url) class="space-y-6">
                method_override_input(method: "put")
                csrf_input()

                <div>
                    <label for="password" class=(LABEL_CLASS)>
                        (t!(passwords_edit_new_password))
                    </label>
                    <input
                        type="password"
                        name="password"
                        id="password"
                        required=""
                        autocomplete="new-password"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div>
                    <label for="password_confirmation" class=(LABEL_CLASS)>
                        "Password confirmation"
                    </label>
                    <input
                        type="password"
                        name="password_confirmation"
                        id="password_confirmation"
                        required=""
                        autocomplete="new-password"
                        class=(INPUT_CLASS)
                    >
                </div>

                <button type="submit" class=(PRIMARY_BTN_FULL_CLASS)>
                    (t!(passwords_edit_submit))
                </button>
            </form>
        )
    })
}
