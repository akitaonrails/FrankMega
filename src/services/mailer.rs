use std::{sync::Arc, time::Duration};

use jiff::Timestamp;
use topcoat::{
    context::Cx,
    l10n::Locale,
    mail::{Mail, Mailbox, MemoryTransport, SmtpTransport, Transport},
    view::view,
};

use crate::{
    config::{AppConfig, AppEnv},
    crypto::reset_tokens::PASSWORD_RESET_TTL_SECS,
    error::{AppError, AppResult},
    i18n::{resolve_plain_in, t, time_ago_in_words},
};

pub const DEFAULT_FROM_ADDRESS: &str = "from@example.com";
const LINK_SENTINEL: &str = "__FRANKMEGA_RESET_LINK_SENTINEL__";

/// Password-reset mailer service (`SmtpTransport` in production, `MemoryTransport` in test/dev).
#[derive(Clone)]
pub struct MailerService {
    transport: Arc<dyn Transport>,
    memory_transport: Option<MemoryTransport>,
}

impl std::fmt::Debug for MailerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailerService")
            .field("is_memory", &self.memory_transport.is_some())
            .finish_non_exhaustive()
    }
}

impl MailerService {
    pub fn from_config(config: &AppConfig) -> AppResult<Self> {
        let addr = config.smtp_address.trim();
        let use_memory = config.env == AppEnv::Test
            || addr.is_empty()
            || addr.eq_ignore_ascii_case("memory")
            || (!config.env.is_production()
                && config.smtp_username.is_none()
                && (addr.eq_ignore_ascii_case("localhost") || addr == "127.0.0.1"));

        if use_memory {
            let mem = MemoryTransport::new();
            return Ok(Self {
                transport: Arc::new(mem.clone()),
                memory_transport: Some(mem),
            });
        }

        if !crate::middleware::host_and_ssl::is_syntactically_safe_host(addr)
            || crate::middleware::host_and_ssl::split_host_and_port(addr)
                .is_none_or(|(_, port)| port.is_some())
        {
            return Err(AppError::Config(format!(
                "invalid SMTP_ADDRESS '{addr}' (expected bare hostname or IP)"
            )));
        }

        let mut builder = if config.smtp_port == 465 {
            SmtpTransport::relay(addr)
                .map_err(|e| AppError::Config(format!("invalid SMTP relay address '{addr}': {e}")))?
                .port(465)
        } else if config.smtp_username.is_none()
            && (addr.eq_ignore_ascii_case("localhost") || addr == "127.0.0.1")
        {
            SmtpTransport::unencrypted(addr).port(config.smtp_port)
        } else {
            SmtpTransport::starttls(addr)
                .map_err(|e| {
                    AppError::Config(format!("invalid SMTP STARTTLS address '{addr}': {e}"))
                })?
                .port(config.smtp_port)
        };

        if let Some(ref username) = config.smtp_username
            && !username.is_empty()
        {
            let password = config.smtp_password.clone().unwrap_or_default();
            builder = builder.credentials(username.clone(), password);
        }

        Ok(Self {
            transport: Arc::new(builder.timeout(Duration::from_secs(15)).build()),
            memory_transport: None,
        })
    }

    pub fn sent_mails(&self) -> Vec<Mail> {
        self.memory_transport
            .as_ref()
            .map_or_else(Default::default, MemoryTransport::sent)
    }

    /// Delivers a password-reset email inline when backed by `MemoryTransport` (deterministic tests)
    /// or on a background Tokio task when backed by live `SmtpTransport` (no SMTP latency oracle).
    pub async fn deliver_password_reset_later(
        &self,
        locale: Locale,
        to_email: String,
        reset_url: String,
    ) {
        if self.memory_transport.is_some() {
            let _ = self.deliver_one(&locale, &to_email, &reset_url).await;
        } else {
            let mailer = self.clone();
            tokio::spawn(async move {
                let _ = mailer.deliver_one(&locale, &to_email, &reset_url).await;
            });
        }
    }

    async fn deliver_one(&self, loc: &Locale, to_email: &str, reset_url: &str) -> AppResult<()> {
        let mail = build_password_reset_mail(loc, to_email, reset_url).await?;
        let cx = Cx::new().with(loc.clone());
        if let Err(err) = self.transport.send(&cx, mail).await {
            tracing::warn!("password reset email delivery failed: {err}");
        }
        Ok(())
    }
}

pub async fn build_password_reset_mail(
    loc: &Locale,
    to_email: &str,
    reset_url: &str,
) -> AppResult<Mail> {
    let from = Mailbox::new(DEFAULT_FROM_ADDRESS)
        .map_err(|e| AppError::Validation(format!("invalid From mailbox: {e}")))?;
    let to = Mailbox::new(to_email)
        .map_err(|e| AppError::Validation(format!("invalid recipient mailbox: {e}")))?;

    let locale_code = loc.id().to_string();
    let expiry = time_ago_in_words(
        Timestamp::from_second(PASSWORD_RESET_TTL_SECS).expect("valid 900s timestamp"),
        Timestamp::from_second(0).expect("valid epoch timestamp"),
        &locale_code,
    );

    let subject = resolve_plain_in(&t!(passwords_mailer_reset_subject), loc);
    let text_body = resolve_plain_in(
        &t!(passwords_mailer_reset_body_text, url: reset_url, expiry: expiry.as_str()),
        loc,
    );

    let link_text = resolve_plain_in(&t!(passwords_mailer_reset_link_text), loc);
    let html_template = resolve_plain_in(
        &t!(
            passwords_mailer_reset_body_html,
            link: LINK_SENTINEL,
            expiry: expiry.as_str(),
        ),
        loc,
    );
    let (before_link, after_link) = html_template
        .split_once(LINK_SENTINEL)
        .unwrap_or((&html_template, ""));

    let cx_owned = Cx::new().with(loc.clone());
    let cx = &cx_owned;
    let mail = Mail::builder()
        .from(from)
        .to([to])
        .subject(subject)
        .html(
            cx,
            view! {
                <p>
                    (before_link)
                    <a href=(reset_url)>(link_text)</a>
                    (after_link)
                </p>
            },
        )
        .await
        .map_err(|e| {
            AppError::Io(std::io::Error::other(format!(
                "mail HTML render error: {e}"
            )))
        })?
        .text(text_body)
        .build()
        .map_err(|e| AppError::Validation(format!("mail build error: {e}")))?;

    Ok(mail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{EN_LOCALE, PT_BR_LOCALE};

    #[tokio::test]
    async fn password_reset_email_renders_en_and_pt_br_html_and_escapes_url_attributes() {
        let reset_url = "https://mega.akitando.io/passwords/tok123/edit?a=1&b=<x>\"'";
        let mail_en = build_password_reset_mail(&EN_LOCALE, "alice@example.com", reset_url)
            .await
            .unwrap();
        assert_eq!(mail_en.subject(), "Reset your password");
        let html_en = mail_en.html().unwrap();
        assert!(html_en.contains(
            "<a href=\"https://mega.akitando.io/passwords/tok123/edit?a=1&amp;b=<x>&quot;'\">this password reset page</a>"
        ));
        assert!(html_en.contains("15 minutes"));
        assert!(mail_en.text().unwrap().contains(reset_url));

        let mail_pt = build_password_reset_mail(&PT_BR_LOCALE, "bob@example.com", reset_url)
            .await
            .unwrap();
        assert_eq!(mail_pt.subject(), "Redefinir sua senha");
        assert!(mail_pt.html().unwrap().contains("15 minutos"));
    }

    #[tokio::test]
    async fn from_config_selects_memory_or_smtp_transport() {
        let dev = MailerService::from_config(&AppConfig::from_pairs(&[], false).unwrap()).unwrap();
        assert!(dev.memory_transport.is_some());

        let prod_smtp = MailerService::from_config(
            &AppConfig::from_pairs(
                &[
                    ("APP_ENV", "production"),
                    ("SECRET_KEY_BASE_DUMMY", "1"),
                    ("SMTP_ADDRESS", "smtp.example.com"),
                    ("SMTP_USERNAME", "user"),
                    ("SMTP_PASSWORD", "pw"),
                ],
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(prod_smtp.memory_transport.is_none());

        // Adversarial regression guard: invalid STARTTLS host must fail closed with Config error,
        // never silently downgrade to unencrypted cleartext SMTP when credentials are present.
        let bad_host = AppConfig::from_pairs(
            &[
                ("APP_ENV", "production"),
                ("SECRET_KEY_BASE_DUMMY", "1"),
                ("SMTP_ADDRESS", "not a valid host!"),
                ("SMTP_USERNAME", "user"),
                ("SMTP_PASSWORD", "pw"),
            ],
            false,
        )
        .unwrap();
        let err = MailerService::from_config(&bad_host).unwrap_err();
        assert!(
            matches!(err, AppError::Config(ref m) if m.contains("invalid SMTP_ADDRESS")),
            "expected fail-closed Config error, got: {err:?}"
        );
    }
}
