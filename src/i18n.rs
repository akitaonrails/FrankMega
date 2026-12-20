use std::time::Duration;

use humansize::{FormatSizeOptions, WINDOWS, format_size};
use jiff::Timestamp;
use timeago::{English, Formatter, Language, TimeUnit, languages::portuguese::Portuguese};
use topcoat::{
    context::Cx,
    l10n::{Locale, Translation, locale},
};

topcoat::l10n::fluent::messages!(pub "l10n/{locale}.ftl");

pub const EN_LOCALE: Locale = locale!("en");
pub const PT_BR_LOCALE: Locale = locale!("pt-BR");

pub fn parse_supported_locale(code: &str) -> Locale {
    if code.eq_ignore_ascii_case("pt-br") {
        PT_BR_LOCALE
    } else {
        EN_LOCALE
    }
}

/// Strips Unicode bidirectional isolate markers (`\u{2068}` FSI / `\u{2069}` PDI)
/// inserted by Fluent around interpolated variables when plain text is needed
/// for JSON payloads, flash strings, or test assertions.
pub fn strip_bidi_isolates(input: &str) -> String {
    input
        .chars()
        .filter(|&c| c != '\u{2068}' && c != '\u{2069}')
        .collect()
}

pub fn resolve_plain(translation: &Translation<'_>, cx: &Cx) -> String {
    strip_bidi_isolates(&translation.resolve(cx))
}

pub fn resolve_plain_in(translation: &Translation<'_>, loc: &Locale) -> String {
    strip_bidi_isolates(&translation.resolve_in(loc))
}

/// Formats byte counts in human-readable binary units (`Bytes`, `KB`, `MB`, `GB`, `TB`) via `humansize`.
pub fn format_human_size(bytes: u64) -> String {
    if bytes < 1024 {
        return if bytes == 1 {
            "1 Byte".to_owned()
        } else {
            format!("{bytes} Bytes")
        };
    }
    let opts = FormatSizeOptions::from(WINDOWS)
        .decimal_places(1)
        .decimal_zeroes(0);
    format_size(bytes, opts)
}

/// Formats a relative time distance (`en` or `pt-BR`) without an `"ago"` / `"atrás"` suffix
/// via `timeago` so it plugs into `Added { $time } ago` / `Adicionada há { $time }` and expiry strings.
pub fn time_ago_in_words(target: Timestamp, now: Timestamp, locale: &str) -> String {
    let pt = locale.eq_ignore_ascii_case("pt-br") || locale.eq_ignore_ascii_case("pt");
    let distance = Duration::from_secs(target.as_second().abs_diff(now.as_second()));
    if pt {
        format_relative_duration(Portuguese, distance)
    } else {
        format_relative_duration(English, distance)
    }
}

fn format_relative_duration<L: Language>(lang: L, distance: Duration) -> String {
    let mut fmt = Formatter::with_language(lang);
    fmt.ago("").min_unit(TimeUnit::Minutes);
    fmt.convert(distance).trim().to_owned()
}

/// Replicates Rails `ActionView::Helpers::TextHelper#truncate(str, length: N)`
/// where `max_chars` includes the `"..."` omission suffix.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    let char_count = input.chars().count();
    if char_count <= max_chars {
        return input.to_owned();
    }
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let prefix: String = input.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn extract_ftl_keys(source: &str) -> BTreeSet<String> {
        source
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim_end();
                if trimmed.is_empty()
                    || trimmed.starts_with('#')
                    || trimmed.starts_with(' ')
                    || trimmed.starts_with('\t')
                {
                    return None;
                }
                trimmed.split_once('=').map(|(k, _)| k.trim().to_owned())
            })
            .collect()
    }

    #[test]
    fn en_and_pt_br_ftl_have_identical_key_sets_covering_all_yaml_keys() {
        let en_src = include_str!("../l10n/en.ftl");
        let pt_src = include_str!("../l10n/pt-BR.ftl");

        let en_keys = extract_ftl_keys(en_src);
        let pt_keys = extract_ftl_keys(pt_src);

        assert_eq!(
            en_keys, pt_keys,
            "en.ftl and pt-BR.ftl key sets must match 1:1"
        );
        // 262 YAML leaf keys + 19 built-in validation keys = 281 keys
        assert!(
            en_keys.len() >= 262,
            "expected at least 262 keys, got {}",
            en_keys.len()
        );
    }

    #[test]
    fn fluent_messages_resolve_pluralization_whitespace_and_interpolations() {
        assert_eq!(t!(app_name).resolve_in(&EN_LOCALE), "FrankMega");
        assert_eq!(t!(app_name).resolve_in(&PT_BR_LOCALE), "FrankMega");

        assert_eq!(
            resolve_plain_in(&t!(shared_form_errors_heading, count: 1), &EN_LOCALE),
            "1 error prohibited this from being saved:"
        );
        assert_eq!(
            resolve_plain_in(&t!(shared_form_errors_heading, count: 3), &EN_LOCALE),
            "3 errors prohibited this from being saved:"
        );
        assert_eq!(
            resolve_plain_in(&t!(shared_form_errors_heading, count: 1), &PT_BR_LOCALE),
            "1 erro impediu o salvamento:"
        );
        assert_eq!(
            resolve_plain_in(&t!(shared_form_errors_heading, count: 2), &PT_BR_LOCALE),
            "2 erros impediram o salvamento:"
        );

        assert_eq!(
            resolve_plain_in(
                &t!(shared_storage_used, used: "16.8 KB", total: "5 GB"),
                &EN_LOCALE
            ),
            "16.8 KB / 5 GB used"
        );
        assert_eq!(
            resolve_plain_in(
                &t!(shared_storage_used, used: "16.8 KB", total: "5 GB"),
                &PT_BR_LOCALE
            ),
            "16.8 KB / 5 GB utilizado"
        );

        // Trailing space preserved for JS concatenation
        assert_eq!(
            t!(js_passkey_register_failed).resolve_in(&EN_LOCALE),
            "Failed to register passkey: "
        );
        assert_eq!(
            t!(js_passkey_auth_failed).resolve_in(&PT_BR_LOCALE),
            "Falha na autenticação: "
        );

        // Multiline text mailer body
        assert_eq!(
            resolve_plain_in(
                &t!(
                    passwords_mailer_reset_body_text,
                    url: "https://mega.akitando.io/passwords/tok/edit",
                    expiry: "15 minutes"
                ),
                &EN_LOCALE
            ),
            "You can reset your password on https://mega.akitando.io/passwords/tok/edit\n\nThis link will expire in 15 minutes."
        );
    }

    #[test]
    fn format_human_size_formats_binary_units() {
        assert_eq!(format_human_size(0), "0 Bytes");
        assert_eq!(format_human_size(1), "1 Byte");
        assert_eq!(format_human_size(512), "512 Bytes");
        assert_eq!(format_human_size(1023), "1023 Bytes");
        assert_eq!(format_human_size(1024), "1 kB");
        assert_eq!(format_human_size(1536), "1.5 kB");
        assert_eq!(format_human_size(17_173), "16.8 kB");
        assert_eq!(format_human_size(1_048_576), "1 MB");
        assert_eq!(format_human_size(94_371_840), "90 MB");
        assert_eq!(format_human_size(1_073_741_824), "1 GB");
        assert_eq!(format_human_size(5_368_709_120), "5 GB");
        assert_eq!(format_human_size(1_099_511_627_776), "1 TB");
    }

    #[test]
    fn time_ago_in_words_supports_en_and_pt_br_past_and_future() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        assert_ne!(
            time_ago_in_words(Timestamp::from_second(1_700_000_010).unwrap(), now, "en"),
            ""
        );
        assert_ne!(
            time_ago_in_words(Timestamp::from_second(1_700_000_010).unwrap(), now, "pt-BR"),
            ""
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_000_060).unwrap(), now, "en"),
            "1 minute"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_000_900).unwrap(), now, "en"),
            "15 minutes"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_000_900).unwrap(), now, "pt-BR"),
            "15 minutos"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_996_400).unwrap(), now, "en"),
            "1 hour"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_913_600).unwrap(), now, "en"),
            "1 day"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_568_000).unwrap(), now, "en"),
            "5 days"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_136_000).unwrap(), now, "en"),
            "1 week"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_668_377_600).unwrap(), now, "pt-BR"),
            "1 ano"
        );
    }

    #[test]
    fn truncate_chars_matches_rails_truncate() {
        assert_eq!(truncate_chars("short.txt", 40), "short.txt");
        assert_eq!(
            truncate_chars("abcdefghijklmnopqrst", 16),
            "abcdefghijklm..."
        );
    }
}
