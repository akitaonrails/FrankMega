use jiff::Timestamp;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::passwords::{dummy_verify_password, password_salt},
    db::users,
    i18n::{resolve_plain, t},
    middleware::{
        UrlForm, after_authentication_url, found_redirect, request_meta, require_user,
        reset_ephemeral_session, see_other_redirect, set_flash_alert, start_new_session_for,
        terminate_session, with_ephemeral_session,
    },
    ui::{INPUT_CLASS, LABEL_CLASS, app_shell, centered_card, flash_banners, render_html_response},
};

#[route(GET "/session/new")]
pub async fn session_new(cx: &Cx) -> TopcoatResult<Response> {
    render_html_response(cx, StatusCode::OK, view! { app_shell(login_card()) }).await
}

#[route(POST "/session")]
pub async fn session_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let ip = &request_meta(cx).client_ip;

    if !state.rate_limiter.check_sessions_create_limit(ip) {
        set_flash_alert(cx, resolve_plain(&t!(flash_sessions_create_rate_limit), cx));
        return Ok(found_redirect("/session/new"));
    }

    let email = form.get_str("email_address");
    let password = form.get_str("password");

    let user_opt = users::find_by_email(state.db.pool(), email)
        .await
        .map_err(|e| std::io::Error::other(format!("login lookup error: {e}")))?;

    let Some(user) = user_opt else {
        dummy_verify_password(password);
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_sessions_create_invalid_credentials), cx),
        );
        return Ok(found_redirect("/session/new"));
    };

    if !user.authenticate(password) {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_sessions_create_invalid_credentials), cx),
        );
        return Ok(found_redirect("/session/new"));
    }

    if user.is_banned() {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_sessions_create_account_suspended), cx),
        );
        return Ok(found_redirect("/session/new"));
    }

    if user.otp_required {
        let salt = password_salt(&user.password_digest)
            .map_err(|e| std::io::Error::other(format!("invalid user password_digest: {e}")))?
            .to_owned();

        // Reset ephemeral session to prevent session fixation before storing pending 2FA challenge
        reset_ephemeral_session(cx);
        let now_secs = Timestamp::now().as_second();
        with_ephemeral_session(cx, |sess| {
            sess.pending_user_id = Some(user.id);
            sess.pending_challenge_at = Some(now_secs);
            sess.pending_password_salt = Some(salt);
        });

        return Ok(found_redirect("/two_factor_session/new"));
    }

    start_new_session_for(cx, &user).await?;
    let target = after_authentication_url(cx);
    Ok(found_redirect(target))
}

#[route(DELETE "/session")]
pub async fn session_destroy(cx: &Cx) -> TopcoatResult<Response> {
    destroy_session_handler(cx).await
}

#[route(POST "/session/delete")]
pub async fn session_destroy_post(cx: &Cx) -> TopcoatResult<Response> {
    destroy_session_handler(cx).await
}

async fn destroy_session_handler(cx: &Cx) -> TopcoatResult<Response> {
    let _auth = require_user(cx).await?;
    terminate_session(cx).await?;
    Ok(see_other_redirect("/session/new"))
}

#[component]
async fn login_card(cx: &Cx) -> TopcoatResult<impl View> {
    let app_name = resolve_plain(&t!(app_name), cx);
    let subtitle = resolve_plain(&t!(sessions_new_heading), cx);

    Ok(view! {
        centered_card(
            heading: app_name,
            subtitle: Some(subtitle),
            flash_banners()

            <form
                method="post"
                action="/session"
                class="space-y-6"
                data-controller="webauthn"
                data-webauthn-challenge-url-value="/webauthn/session/new"
            >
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
                        autocomplete="username"
                        data-webauthn-target="email"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div>
                    <label for="password" class=(LABEL_CLASS)>"Password"</label>
                    <input
                        type="password"
                        name="password"
                        id="password"
                        required=""
                        autocomplete="current-password"
                        maxlength="72"
                        class=(INPUT_CLASS)
                    >
                </div>

                <div class="flex items-center justify-between">
                    <button
                        type="submit"
                        class="py-3 px-6 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer"
                    >
                        (t!(sessions_new_submit))
                    </button>
                    <a
                        href="/passwords/new"
                        class="text-sm text-primary hover:underline"
                    >
                        (t!(sessions_new_forgot_password))
                    </a>
                </div>
            </form>

            <div class="mt-6 pt-6 border-t border-gray-200 dark:border-gray-700">
                <button
                    type="button"
                    data-controller="webauthn"
                    data-action="click->webauthn#authenticate"
                    data-webauthn-prompt-value=(t!(js_passkey_name_prompt))
                    data-webauthn-default-name-value=(t!(js_passkey_default_name))
                    data-webauthn-register-failed-value=(t!(js_passkey_register_failed))
                    data-webauthn-auth-failed-value=(t!(js_passkey_auth_failed))
                    data-webauthn-unknown-error-value=(t!(js_unknown_error))
                    class="w-full py-3 px-4 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 font-semibold rounded-lg hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors flex items-center justify-center gap-2"
                >
                    <svg
                        xmlns="http://www.w3.org/2000/svg"
                        class="h-5 w-5"
                        viewBox="0 0 20 20"
                        fill="currentColor"
                    >
                        <path
                            fill-rule="evenodd"
                            d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z"
                            clip-rule="evenodd"
                        ></path>
                    </svg>
                    (t!(sessions_new_passkey_button))
                </button>
            </div>
        )
    })
}
