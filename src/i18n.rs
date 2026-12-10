use jiff::Timestamp;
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

/// Replicates Rails `ActionView::Helpers::NumberHelper#number_to_human_size(bytes)`
/// (binary base 1024, 3 significant digits, trailing insignificant zeros stripped).
// f64 math mirrors Rails number_to_human_size; values are non-negative and far below 2^52 in practice.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn format_human_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;
    const PB: u64 = TB * 1024;
    const EB: u64 = PB * 1024;

    if bytes < KB {
        return if bytes == 1 {
            "1 Byte".to_owned()
        } else {
            format!("{bytes} Bytes")
        };
    }

    let (divisor, unit) = if bytes < MB {
        (KB as f64, "KB")
    } else if bytes < GB {
        (MB as f64, "MB")
    } else if bytes < TB {
        (GB as f64, "GB")
    } else if bytes < PB {
        (TB as f64, "TB")
    } else if bytes < EB {
        (PB as f64, "PB")
    } else {
        (EB as f64, "EB")
    };

    let value = (bytes as f64) / divisor;
    let formatted = format_three_sig_figs(value);
    format!("{formatted} {unit}")
}

// Rounded non-negative f64 -> u64 mirrors Ruby's Float#round.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn format_three_sig_figs(value: f64) -> String {
    if value >= 1000.0 {
        let rounded = (value / 10.0).round() as u64 * 10;
        return rounded.to_string();
    }

    let decimals = if value >= 100.0 {
        0
    } else if value >= 10.0 {
        1
    } else {
        2
    };

    let raw = format!("{value:.decimals$}");
    if let Some((int_part, frac_part)) = raw.split_once('.') {
        // Handle rounding overflow across magnitude boundary (e.g. 9.996 -> "10.00" or 99.96 -> "100.0")
        if int_part.len() + frac_part.len() > 3 {
            let new_decimals = 3_usize.saturating_sub(int_part.len());
            let adjusted = format!("{value:.new_decimals$}");
            return strip_trailing_decimal_zeros(&adjusted);
        }
    }
    strip_trailing_decimal_zeros(&raw)
}

fn strip_trailing_decimal_zeros(raw: &str) -> String {
    if !raw.contains('.') {
        return raw.to_owned();
    }
    let trimmed = raw.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_owned()
}

/// Replicates Rails `time_ago_in_words` / `distance_of_time_in_words` (`include_seconds: false`),
/// returning the localized duration phrase without `"ago"` / `"há"` so it plugs directly into
/// `Added { $time } ago` / `Adicionada há { $time }`, `expires_at`, and mailer expiry strings.
// Minute/hour/day counts are small, non-negative, and rounded like Rails.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn time_ago_in_words(target: Timestamp, now: Timestamp, locale: &str) -> String {
    let pt = locale.eq_ignore_ascii_case("pt-br") || locale.eq_ignore_ascii_case("pt");
    let distance_secs = target.as_second().abs_diff(now.as_second());
    let distance_mins = ((distance_secs as f64) / 60.0).round() as u64;

    match distance_mins {
        0 => {
            if pt {
                "menos de um minuto".to_owned()
            } else {
                "less than a minute".to_owned()
            }
        }
        1 => {
            if pt {
                "1 minuto".to_owned()
            } else {
                "1 minute".to_owned()
            }
        }
        2..=44 => {
            if pt {
                format!("{distance_mins} minutos")
            } else {
                format!("{distance_mins} minutes")
            }
        }
        45..=89 => {
            if pt {
                "cerca de 1 hora".to_owned()
            } else {
                "about 1 hour".to_owned()
            }
        }
        90..=1439 => {
            let hours = ((distance_mins as f64) / 60.0).round() as u64;
            if pt {
                format!("cerca de {hours} horas")
            } else {
                format!("about {hours} hours")
            }
        }
        1440..=2519 => {
            if pt {
                "1 dia".to_owned()
            } else {
                "1 day".to_owned()
            }
        }
        2520..=43_199 => {
            let days = ((distance_mins as f64) / 1440.0).round() as u64;
            if pt {
                format!("{days} dias")
            } else {
                format!("{days} days")
            }
        }
        43_200..=86_399 => {
            let months = (((distance_mins as f64) / 43_200.0).round() as u64).max(1);
            if months == 1 {
                if pt {
                    "cerca de 1 mês".to_owned()
                } else {
                    "about 1 month".to_owned()
                }
            } else if pt {
                format!("cerca de {months} meses")
            } else {
                format!("about {months} months")
            }
        }
        86_400..=525_599 => {
            let months = ((distance_mins as f64) / 43_200.0).round() as u64;
            if pt {
                format!("{months} meses")
            } else {
                format!("{months} months")
            }
        }
        _ => {
            let years = distance_mins / 525_600;
            let remainder = distance_mins % 525_600;
            if remainder < 131_400 {
                if years == 1 {
                    if pt {
                        "cerca de 1 ano".to_owned()
                    } else {
                        "about 1 year".to_owned()
                    }
                } else if pt {
                    format!("cerca de {years} anos")
                } else {
                    format!("about {years} years")
                }
            } else if remainder < 394_200 {
                if years == 1 {
                    if pt {
                        "mais de 1 ano".to_owned()
                    } else {
                        "over 1 year".to_owned()
                    }
                } else if pt {
                    format!("mais de {years} anos")
                } else {
                    format!("over {years} years")
                }
            } else {
                let next_years = years + 1;
                if pt {
                    format!("quase {next_years} anos")
                } else {
                    format!("almost {next_years} years")
                }
            }
        }
    }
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
    fn format_human_size_matches_rails_number_to_human_size() {
        assert_eq!(format_human_size(0), "0 Bytes");
        assert_eq!(format_human_size(1), "1 Byte");
        assert_eq!(format_human_size(512), "512 Bytes");
        assert_eq!(format_human_size(1023), "1023 Bytes");
        assert_eq!(format_human_size(1024), "1 KB");
        assert_eq!(format_human_size(1536), "1.5 KB");
        assert_eq!(format_human_size(17_173), "16.8 KB");
        assert_eq!(format_human_size(1_048_576), "1 MB");
        assert_eq!(format_human_size(94_371_840), "90 MB");
        assert_eq!(format_human_size(1_073_741_824), "1 GB");
        assert_eq!(format_human_size(5_368_709_120), "5 GB");
        assert_eq!(format_human_size(1_099_511_627_776), "1 TB");
    }

    #[test]
    fn time_ago_in_words_supports_en_and_pt_br_past_and_future() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_000_010).unwrap(), now, "en"),
            "less than a minute"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_000_010).unwrap(), now, "pt-BR"),
            "menos de um minuto"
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
            "about 1 hour"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_700_086_340).unwrap(), now, "pt-BR"),
            "cerca de 24 horas"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_913_600).unwrap(), now, "en"),
            "1 day"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_699_136_000).unwrap(), now, "en"),
            "10 days"
        );
        assert_eq!(
            time_ago_in_words(Timestamp::from_second(1_668_464_000).unwrap(), now, "pt-BR"),
            "cerca de 1 ano"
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
