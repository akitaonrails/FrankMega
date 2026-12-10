use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, path_param, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    db::{invitations, timestamp::SqliteTimestamp, users},
    error::AppError,
    i18n::{resolve_plain, t},
    middleware::{
        UrlForm, found_redirect, set_flash_alert, set_flash_notice, start_new_session_for,
    },
    routes::collect_email_and_password_errors,
    ui::{
        INPUT_CLASS, LABEL_CLASS, PRIMARY_BTN_FULL_CLASS, app_shell, centered_card, csrf_input,
        form_errors, render_html_response,
    },
};

path_param!(code);

#[route(GET "/register/{code}")]
pub async fn registrations_new(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let inv_code = code(cx);

    let Some(_inv) = load_pending_invitation(state, inv_code).await? else {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_registrations_create_invalid_invitation), cx),
        );
        return Ok(found_redirect("/session/new"));
    };

    let code_owned = inv_code.to_owned();
    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(
                registration_card(
                    code: code_owned,
                    errors: Vec::new(),
                    email_value: String::new(),
                    terms_checked: false
                )
            )
        },
    )
    .await
}

#[route(POST "/register/{code}")]
pub async fn registrations_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let inv_code = code(cx).to_owned();

    if load_pending_invitation(state, &inv_code).await?.is_none() {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_registrations_create_invalid_invitation), cx),
        );
        return Ok(found_redirect("/session/new"));
    }

    let raw_email = form.get_str("user[email_address]").to_owned();
    let password = form.get_str("user[password]");
    let password_confirmation = form.get_str("user[password_confirmation]");
    let terms_accepted = form.get_bool("user[terms_accepted]");

    let mut errors =
        collect_email_and_password_errors(cx, &raw_email, password, password_confirmation);
    if !terms_accepted {
        errors.push(resolve_plain(&t!(validation_terms_accepted), cx));
    }

    if !errors.is_empty() {
        return render_html_response(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            view! {
                app_shell(
                    registration_card(
                        code: inv_code,
                        errors: errors,
                        email_value: raw_email,
                        terms_checked: terms_accepted
                    )
                )
            },
        )
        .await;
    }

    match users::register_with_invitation(&state.db, &inv_code, &raw_email, password, true).await {
        Ok(user) => {
            start_new_session_for(cx, &user).await?;
            set_flash_notice(
                cx,
                resolve_plain(&t!(flash_registrations_create_notice), cx),
            );
            Ok(found_redirect("/"))
        }
        Err(AppError::Validation(msg)) if msg.contains("Invalid or expired invitation") => {
            set_flash_alert(
                cx,
                resolve_plain(&t!(flash_registrations_create_invalid_invitation), cx),
            );
            Ok(found_redirect("/session/new"))
        }
        Err(AppError::Validation(msg)) => {
            let localized = if msg.contains("already been taken") {
                resolve_plain(&t!(validation_email_taken), cx)
            } else {
                msg
            };
            render_html_response(
                cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                view! {
                    app_shell(
                        registration_card(
                            code: inv_code,
                            errors: vec![localized],
                            email_value: raw_email,
                            terms_checked: terms_accepted
                        )
                    )
                },
            )
            .await
        }
        Err(e) => Err(std::io::Error::other(format!("registration failed: {e}")).into()),
    }
}

async fn load_pending_invitation(
    state: &AppState,
    inv_code: &str,
) -> TopcoatResult<Option<invitations::InvitationRow>> {
    let inv = invitations::find_by_code(state.db.pool(), inv_code)
        .await
        .map_err(|e| std::io::Error::other(format!("invitation lookup error: {e}")))?;
    let now = SqliteTimestamp::now();
    Ok(inv.filter(|i| i.is_pending(now)))
}

#[component]
async fn registration_card(
    cx: &Cx,
    code: String,
    errors: Vec<String>,
    email_value: String,
    terms_checked: bool,
) -> TopcoatResult<impl View> {
    let app_name = resolve_plain(&t!(app_name), cx);
    let subtitle = resolve_plain(&t!(registrations_new_heading), cx);
    let action_url = format!("/register/{code}");

    Ok(view! {
        centered_card(
            heading: app_name,
            subtitle: Some(subtitle),
            form_errors(errors: errors)

            <form method="post" action=(action_url) class="space-y-6">
                csrf_input()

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

                <div class="flex items-start gap-2">
                    <input type="hidden" name="user[terms_accepted]" value="0">
                    <input
                        type="checkbox"
                        name="user[terms_accepted]"
                        id="user_terms_accepted"
                        value="1"
                        checked=(terms_checked)
                        class="mt-1 h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary cursor-pointer"
                    >
                    <label
                        for="user_terms_accepted"
                        class="text-sm text-gray-600 dark:text-gray-400 cursor-pointer"
                    >
                        (t!(registrations_new_agree_to))
                        " "
                        <a
                            href="/terms"
                            target="_blank"
                            rel="noopener"
                            class="text-primary hover:underline"
                        >
                            (t!(registrations_new_terms_of_service))
                        </a>
                    </label>
                </div>

                <button type="submit" class=(PRIMARY_BTN_FULL_CLASS)>
                    (t!(registrations_new_submit))
                </button>
            </form>

            <p class="mt-6 text-center text-sm text-gray-600 dark:text-gray-400">
                (t!(registrations_new_already_have_account))
                " "
                <a href="/session/new" class="text-primary hover:underline">
                    (t!(registrations_new_sign_in))
                </a>
            </p>
        )
    })
}
