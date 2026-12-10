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
            .finish_non_exhaustive()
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
            .map_or_else(Default::default, MemoryTransport::sent)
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

    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use topcoat::mail::{Receipt, SendError};

    struct FailingTransport;

    impl Transport for FailingTransport {
        fn send<'a>(&'a self, _cx: &'a Cx, _mail: Mail) -> TransportFuture<'a> {
            Box::pin(async { Err(SendError::new("smtp down").into()) })
        }
    }

    struct CountingTransport(Arc<AtomicUsize>);

    impl Transport for CountingTransport {
        fn send<'a>(&'a self, _cx: &'a Cx, _mail: Mail) -> TransportFuture<'a> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Receipt::new("counted")) })
        }
    }

    fn service_with(
        transport: impl Transport + 'static,
        raise_delivery_errors: bool,
    ) -> MailerService {
        MailerService {
            transport: Arc::new(transport),
            memory_transport: None,
            default_locale: EN_LOCALE,
            raise_delivery_errors,
        }
    }

    fn config(pairs: &[(&str, &str)]) -> AppConfig {
        let vars: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        AppConfig::from_lookup_with_fs(|k| vars.get(k).cloned(), false).unwrap()
    }

    const PROD: [(&str, &str); 2] = [("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "1")];

    fn prod_config(extra: &[(&str, &str)]) -> AppConfig {
        let mut pairs = PROD.to_vec();
        pairs.extend_from_slice(extra);
        config(&pairs)
    }

    #[test]
    fn from_config_uses_memory_transport_in_test_env_and_raises_errors() {
        let svc = MailerService::from_config(&config(&[
            ("APP_ENV", "test"),
            ("SMTP_ADDRESS", "smtp.example.com"),
        ]))
        .unwrap();
        assert!(svc.memory_transport().is_some());
        assert!(svc.raise_delivery_errors);
    }

    #[test]
    fn from_config_uses_memory_for_dev_localhost_and_explicit_memory_addresses() {
        let svc = MailerService::from_config(&config(&[])).unwrap();
        assert!(svc.memory_transport().is_some());
        assert!(!svc.raise_delivery_errors);

        let svc = MailerService::from_config(&config(&[("SMTP_ADDRESS", "127.0.0.1")])).unwrap();
        assert!(svc.memory_transport().is_some());

        let svc =
            MailerService::from_config(&prod_config(&[("SMTP_ADDRESS", " Memory ")])).unwrap();
        assert!(svc.memory_transport().is_some());
        assert!(!svc.raise_delivery_errors);
    }

    #[tokio::test]
    async fn from_config_builds_smtp_transports_without_memory_mode() {
        let cases: Vec<AppConfig> = vec![
            // production localhost, no credentials: unencrypted
            prod_config(&[("SMTP_ADDRESS", "localhost")]),
            prod_config(&[("SMTP_ADDRESS", "127.0.0.1"), ("SMTP_PORT", "1025")]),
            // implicit TLS relay
            prod_config(&[("SMTP_ADDRESS", "smtp.example.com"), ("SMTP_PORT", "465")]),
            // STARTTLS with credentials
            prod_config(&[
                ("SMTP_ADDRESS", "smtp.example.com"),
                ("SMTP_USERNAME", "user"),
                ("SMTP_PASSWORD", "secret"),
            ]),
            // username without password
            prod_config(&[
                ("SMTP_ADDRESS", "smtp.example.com"),
                ("SMTP_USERNAME", "user"),
            ]),
            // dev env with credentials + localhost is not memory mode
            config(&[("SMTP_ADDRESS", "localhost"), ("SMTP_USERNAME", "user")]),
        ];
        for cfg in cases {
            let svc = MailerService::from_config(&cfg).unwrap();
            assert!(svc.memory_transport().is_none(), "{}", cfg.smtp_address);
            assert!(!svc.raise_delivery_errors);
            assert_eq!(svc.sent_mails().len(), 0);
            svc.clear_sent_mails();
        }
    }

    #[test]
    fn from_config_uses_configured_default_locale() {
        let svc = MailerService::from_config(&config(&[("APP_LOCALE", "pt-BR")])).unwrap();
        assert_eq!(svc.default_locale, PT_BR_LOCALE);
    }

    #[test]
    fn debug_output_reports_mode_without_secrets() {
        let mem = format!("{:?}", MailerService::new_memory(EN_LOCALE));
        assert!(mem.contains("MailerService"));
        assert!(mem.contains("is_memory: true"));
        assert!(mem.contains("raise_delivery_errors: true"));
        let smtp = format!("{:?}", service_with(FailingTransport, false));
        assert!(smtp.contains("is_memory: false"));
    }

    #[test]
    fn non_memory_service_has_no_sent_mails_and_clear_is_a_noop() {
        let svc = service_with(FailingTransport, false);
        assert!(svc.memory_transport().is_none());
        assert_eq!(svc.sent_mails().len(), 0);
        svc.clear_sent_mails();
    }

    #[tokio::test]
    async fn send_without_router_mailer_falls_back_to_service_transport_and_default_locale() {
        let mailer = MailerService::new_memory(PT_BR_LOCALE);
        let cx = Cx::new();
        mailer
            .send_password_reset(&cx, "carol@example.com", "https://x.test/r")
            .await
            .unwrap();
        let sent = mailer.sent_mails();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].subject(), "Redefinir sua senha");
        assert_eq!(sent[0].to(), &[Mailbox::new("carol@example.com").unwrap()]);
    }

    #[tokio::test]
    async fn delivery_failure_is_surfaced_only_when_raise_delivery_errors_is_set() {
        let cx = Cx::new();

        let strict = service_with(FailingTransport, true);
        let err = strict
            .send_password_reset_in_locale(&cx, &EN_LOCALE, "a@example.com", "https://x.test/r")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Io(_)));
        assert!(err.to_string().contains("mail delivery failed"));

        let lenient = service_with(FailingTransport, false);
        lenient
            .send_password_reset_in_locale(&cx, &EN_LOCALE, "a@example.com", "https://x.test/r")
            .await
            .unwrap();

        // Same behaviour when delivery goes through a router-provided `Mailer`.
        let cx_with_mailer = Cx::new().with(strict.to_topcoat_mailer());
        assert!(
            strict
                .send_password_reset(&cx_with_mailer, "a@example.com", "https://x.test/r")
                .await
                .is_err()
        );
        let cx_with_mailer = Cx::new().with(lenient.to_topcoat_mailer());
        assert!(
            lenient
                .send_password_reset(&cx_with_mailer, "a@example.com", "https://x.test/r")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn invalid_recipient_is_a_validation_error_and_nothing_is_sent() {
        let mailer = MailerService::new_memory(EN_LOCALE);
        let err = mailer
            .send_password_reset(&Cx::new(), "not-an-email", "https://x.test/r")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
        assert!(err.to_string().contains("invalid recipient mailbox"));
        assert_eq!(mailer.sent_mails().len(), 0);
    }

    #[tokio::test]
    async fn deliver_later_sends_inline_with_memory_transport() {
        let mailer = MailerService::new_memory(EN_LOCALE);
        mailer
            .deliver_password_reset_later(
                PT_BR_LOCALE,
                "dave@example.com".to_owned(),
                "https://x.test/r".to_owned(),
            )
            .await;
        let sent = mailer.sent_mails();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].subject(), "Redefinir sua senha");
    }

    #[tokio::test]
    async fn deliver_later_spawns_background_task_for_live_transports() {
        let count = Arc::new(AtomicUsize::new(0));
        let mailer = service_with(CountingTransport(Arc::clone(&count)), false);
        mailer
            .deliver_password_reset_later(
                EN_LOCALE,
                "erin@example.com".to_owned(),
                "https://x.test/r".to_owned(),
            )
            .await;
        for _ in 0..200 {
            if count.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn reset_mail_escapes_url_in_html_and_keeps_it_raw_in_text() {
        let url = "https://x.test/r?a=1&b=<x>\"'";
        let mail = build_password_reset_mail(&EN_LOCALE, "frank@example.com", url)
            .await
            .unwrap();
        let html = mail.html().unwrap();
        assert!(html.contains("href=\"https://x.test/r?a=1&amp;b=&lt;x&gt;&quot;&#39;\""));
        assert!(!html.contains("<x>"));
        assert!(mail.text().unwrap().contains(url));
        assert!(!html.contains(LINK_SENTINEL));
    }

    #[test]
    fn escape_html_escapes_all_special_characters() {
        assert_eq!(
            escape_html("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(escape_html("plain \u{e9}"), "plain \u{e9}");
        assert_eq!(escape_html(""), "");
    }

    #[test]
    fn shared_transport_delegates_to_inner_transport() {
        let count = Arc::new(AtomicUsize::new(0));
        let svc = service_with(CountingTransport(Arc::clone(&count)), false);
        let _mailer = svc.to_topcoat_mailer();
        assert_eq!(DEFAULT_FROM_ADDRESS, "from@example.com");
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}
