use std::{sync::Arc, time::Duration};

use jiff::Timestamp;
use topcoat::{
    context::{Cx, try_context},
    l10n::{Locale, try_locale},
    mail::{
        Mail, Mailbox, Mailer, MemoryTransport, SmtpTransport, Transport, TransportFuture, send,
    },
    view::{Unescaped, view},
};

use crate::{
    config::{AppConfig, AppEnv},
    crypto::rails_verifier::PASSWORD_RESET_TTL_SECS,
    error::{AppError, AppResult},
    i18n::{resolve_plain_in, t, time_ago_in_words},
};

pub const DEFAULT_FROM_ADDRESS: &str = "from@example.com";
const LINK_SENTINEL: &str = "__FRANKMEGA_RESET_LINK_SENTINEL__";

#[derive(Clone)]
struct SharedTransport(Arc<dyn Transport>);

impl Transport for SharedTransport {
    fn send<'a>(&'a self, cx: &'a Cx, mail: Mail) -> TransportFuture<'a> {
        self.0.send(cx, mail)
    }
}

/// Password-reset mailer service wrapping Topcoat's `Mailer` (`SmtpTransport` in production,
/// `MemoryTransport` in test / memory mode).
#[derive(Clone)]
pub struct MailerService {
    transport: Arc<dyn Transport>,
    memory_transport: Option<MemoryTransport>,
    default_locale: Locale,
    raise_delivery_errors: bool,
}

impl std::fmt::Debug for MailerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailerService")
            .field("is_memory", &self.memory_transport.is_some())
            .field("default_locale", &self.default_locale)
            .field("raise_delivery_errors", &self.raise_delivery_errors)
            .finish()
    }
}

impl MailerService {
    pub fn from_config(config: &AppConfig) -> AppResult<Self> {
        let default_locale = config.locale();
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
                default_locale,
                raise_delivery_errors: config.env == AppEnv::Test,
            });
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
            match SmtpTransport::starttls(addr) {
                Ok(b) => b.port(config.smtp_port),
                Err(_) => SmtpTransport::unencrypted(addr).port(config.smtp_port),
            }
        };

        if let Some(ref username) = config.smtp_username
            && !username.is_empty()
        {
            let password = config.smtp_password.as_deref().unwrap_or("");
            builder = builder.credentials(username.clone(), password.to_owned());
        }

        let smtp = builder.timeout(Duration::from_secs(15)).build();
        Ok(Self {
            transport: Arc::new(smtp),
            memory_transport: None,
            default_locale,
            // Match Rails production (`config.action_mailer.raise_delivery_errors = false` by default
            // so `POST /passwords` never 500s or leaks account existence on transient SMTP failures).
            raise_delivery_errors: false,
        })
    }

    pub fn new_memory(default_locale: Locale) -> Self {
        let mem = MemoryTransport::new();
        Self {
            transport: Arc::new(mem.clone()),
            memory_transport: Some(mem),
            default_locale,
            raise_delivery_errors: true,
        }
    }

    pub fn to_topcoat_mailer(&self) -> Mailer {
        Mailer::new(SharedTransport(Arc::clone(&self.transport)))
    }

    pub fn memory_transport(&self) -> Option<&MemoryTransport> {
        self.memory_transport.as_ref()
    }

    pub fn sent_mails(&self) -> Vec<Mail> {
        self.memory_transport
            .as_ref()
            .map(MemoryTransport::sent)
            .unwrap_or_default()
    }

    pub fn clear_sent_mails(&self) {
        if let Some(ref mem) = self.memory_transport {
            mem.clear();
        }
    }

    /// Delivers a password-reset email inline when backed by `MemoryTransport` (so tests can assert
    /// `sent_mails()` deterministically without race conditions) or asynchronously on a background
    /// Tokio task when backed by live `SmtpTransport` (eliminating TCP/SMTP latency timing oracles).
    pub async fn deliver_password_reset_later(
        &self,
        locale: Locale,
        to_email: String,
        reset_url: String,
    ) {
        if self.memory_transport.is_some() {
            let cx = Cx::new().with(locale.clone());
            let _ = self
                .send_password_reset_in_locale(&cx, &locale, &to_email, &reset_url)
                .await;
        } else {
            let mailer = self.clone();
            tokio::spawn(async move {
                let cx = Cx::new().with(locale.clone());
                let _ = mailer
                    .send_password_reset_in_locale(&cx, &locale, &to_email, &reset_url)
                    .await;
            });
        }
    }

    /// Builds and delivers the localized multipart (`text/html` + `text/plain`) password reset email
    /// matching `app/views/passwords_mailer/reset.{html,text}.erb` using Topcoat's `Mailer` in `cx`
    /// (or falling back to `self.transport` if called outside a router context).
    pub async fn send_password_reset(
        &self,
        cx: &Cx,
        to_email: &str,
        reset_url: &str,
    ) -> AppResult<()> {
        let loc = try_locale(cx).unwrap_or(&self.default_locale);
        self.send_password_reset_in_locale(cx, loc, to_email, reset_url)
            .await
    }

    pub async fn send_password_reset_in_locale(
        &self,
        cx: &Cx,
        loc: &Locale,
        to_email: &str,
        reset_url: &str,
    ) -> AppResult<()> {
        let mail = build_password_reset_mail(loc, to_email, reset_url).await?;

        let delivery = if try_context::<Mailer>(cx).is_some() {
            send(cx, mail).await
        } else {
            self.transport.send(cx, mail).await
        };

        match delivery {
            Ok(_) => Ok(()),
            Err(err) => {
                tracing::warn!("password reset email delivery failed: {err}");
                if self.raise_delivery_errors {
                    Err(AppError::Io(std::io::Error::other(format!(
                        "mail delivery failed: {err}"
                    ))))
                } else {
                    Ok(())
                }
            }
        }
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

    let anchor_html = format!(
        "<a href=\"{}\">{}</a>",
        escape_html(reset_url),
        escape_html(&link_text)
    );
    let paragraph_inner = escape_html(&html_template).replace(LINK_SENTINEL, &anchor_html);

    let cx_owned = Cx::new().with(loc.clone());
    let cx = &cx_owned;
    let mail = Mail::builder()
        .from(from)
        .to([to])
        .subject(subject)
        .html(
            cx,
            view! { <p>(Unescaped::new_unchecked(paragraph_inner))</p> },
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

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{EN_LOCALE, PT_BR_LOCALE};

    #[tokio::test]
    async fn password_reset_email_renders_en_and_pt_br_html_and_text_bodies() {
        let mailer = MailerService::new_memory(EN_LOCALE);
        let cx_en = Cx::new().with(EN_LOCALE).with(mailer.to_topcoat_mailer());
        let reset_url = "https://mega.akitando.io/passwords/tok123/edit";

        mailer
            .send_password_reset(&cx_en, "alice@example.com", reset_url)
            .await
            .unwrap();

        let sent = mailer.sent_mails();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].subject(), "Reset your password");
        assert_eq!(sent[0].from(), &Mailbox::new("from@example.com").unwrap());
        assert_eq!(sent[0].to(), &[Mailbox::new("alice@example.com").unwrap()]);

        let html_en = sent[0].html().unwrap();
        let text_en = sent[0].text().unwrap();
        assert!(html_en.contains("<a href=\"https://mega.akitando.io/passwords/tok123/edit\">this password reset page</a>"));
        assert!(html_en.contains("15 minutes"));
        assert!(text_en.contains("https://mega.akitando.io/passwords/tok123/edit"));
        assert!(text_en.contains("15 minutes"));

        mailer.clear_sent_mails();

        let cx_pt = Cx::new()
            .with(PT_BR_LOCALE)
            .with(mailer.to_topcoat_mailer());
        mailer
            .send_password_reset(&cx_pt, "bob@example.com", reset_url)
            .await
            .unwrap();

        let sent_pt = mailer.sent_mails();
        assert_eq!(sent_pt.len(), 1);
        assert_eq!(sent_pt[0].subject(), "Redefinir sua senha");
        let html_pt = sent_pt[0].html().unwrap();
        let text_pt = sent_pt[0].text().unwrap();
        assert!(html_pt.contains("15 minutos"));
        assert!(html_pt.contains(reset_url));
        assert!(text_pt.contains("15 minutos"));
        assert!(text_pt.contains(reset_url));
    }
}
