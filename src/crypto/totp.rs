use qrcode::{QrCode, render::svg};
use rand::Rng;
use std::fmt::Write as _;
use totp_rs::{Algorithm, Builder, Totp};

use crate::{
    crypto::tokens::constant_time_eq,
    error::{AppError, AppResult},
};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u8 = 6;

/// Generates a 20-byte (160-bit) CSPRNG secret encoded as 32 uppercase RFC 4648 Base32 chars
/// without padding, matching `ROTP::Base32.random`.
pub fn generate_totp_secret() -> String {
    let mut raw = [0_u8; 20];
    rand::rng().fill_bytes(&mut raw);
    base32_encode(&raw)
}

/// Builds the standard `otpauth://totp/<issuer>:<email>?secret=<secret>&issuer=<issuer>` URI
/// matching `ROTP::TOTP#provisioning_uri`.
pub fn provisioning_uri(secret_base32: &str, email_address: &str, issuer: &str) -> String {
    let encoded_issuer = percent_encode_component(issuer);
    let encoded_email = percent_encode_component(email_address);
    let clean_secret = normalize_base32(secret_base32);
    format!(
        "otpauth://totp/{encoded_issuer}:{encoded_email}?secret={clean_secret}&issuer={encoded_issuer}"
    )
}

/// Renders a standalone SVG QR code with module size 4 (`rqrcode` `as_svg(module_size: 4, standalone: true)` parity).
// QR dimensions are tiny (<= ~200 modules), so the u32 cast cannot truncate.
#[allow(clippy::cast_possible_truncation)]
pub fn render_qr_svg(content: &str) -> AppResult<String> {
    let code = QrCode::new(content.as_bytes())
        .map_err(|e| AppError::Crypto(format!("QR code generation failed: {e}")))?;
    let width_modules = code.width() + 8; // 4-module quiet zone on each side
    let pixel_dim = (width_modules * 4) as u32;

    let svg_str = code
        .render::<svg::Color<'_>>()
        .min_dimensions(pixel_dim, pixel_dim)
        .max_dimensions(pixel_dim, pixel_dim)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();

    Ok(svg_str)
}

/// Generates the 6-digit TOTP code at `unix_secs` (primarily for verification and tests).
pub fn generate_totp_code_at(secret_base32: &str, unix_secs: u64) -> AppResult<String> {
    let totp = build_totp(secret_base32)?;
    Ok(totp.generate(unix_secs).to_string())
}

/// Verifies a 6-digit TOTP code allowing `+-1` 30-second step (`drift_behind: 30, drift_ahead: 30`)
/// and enforcing replay protection (`matched_step_ts > last_otp_at_secs`).
///
/// Returns `Some(matched_step_start_unix_secs)` on success so the caller persists
/// `users.last_otp_at = Timestamp::from_second(matched_step_ts)`, or `None` if invalid/replayed.
pub fn verify_totp_with_drift(
    secret_base32: &str,
    submitted_code: &str,
    now_secs: i64,
    last_otp_at_secs: Option<i64>,
) -> Option<i64> {
    if now_secs < 0 {
        return None;
    }
    let trimmed = submitted_code.trim();
    if trimmed.len() != usize::from(TOTP_DIGITS) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let totp = build_totp(secret_base32).ok()?;
    // now_secs >= 0 is checked above.
    #[allow(clippy::cast_sign_loss)]
    let now_unsigned = now_secs as u64;
    let current_step = now_unsigned / TOTP_PERIOD_SECS;

    // Check current step first, then -1 step (drift_behind: 30s), then +1 step (drift_ahead: 30s)
    let mut candidate_steps = Vec::with_capacity(3);
    candidate_steps.push(current_step);
    if let Some(prev) = current_step.checked_sub(1) {
        candidate_steps.push(prev);
    }
    if let Some(next) = current_step.checked_add(1) {
        candidate_steps.push(next);
    }

    let mut matched_step: Option<u64> = None;
    for step in candidate_steps {
        let step_ts = step * TOTP_PERIOD_SECS;
        let expected = totp.generate(step_ts).to_string();
        if constant_time_eq(trimmed.as_bytes(), expected.as_bytes()) && matched_step.is_none() {
            matched_step = Some(step);
        }
    }

    let step = matched_step?;
    let matched_step_ts = i64::try_from(step * TOTP_PERIOD_SECS).ok()?;

    if let Some(last_used) = last_otp_at_secs
        && matched_step_ts <= last_used
    {
        return None;
    }

    Some(matched_step_ts)
}

fn build_totp(secret_base32: &str) -> AppResult<Totp> {
    let secret_bytes = base32_decode(secret_base32)?;
    if secret_bytes.is_empty() {
        return Err(AppError::Crypto("empty TOTP secret".to_owned()));
    }
    // `build_noncompliant` skips the RFC secret-length check so existing short Base32 secrets
    // (e.g. 80-bit / 16-char ROTP test secrets) as well as 160-bit / 32-char production secrets
    // verify identically to Ruby's `rotp`. Drift is handled by `verify_totp_with_drift`.
    Ok(Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_step_duration(TOTP_PERIOD_SECS)
        .with_secret(secret_bytes)
        .build_noncompliant())
}

fn normalize_base32(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> AppResult<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);

    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '=' || ch == '-' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(AppError::Crypto(format!(
                    "invalid Base32 character in TOTP secret: {ch}"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_32_char_base32_secret_and_provisioning_uri_and_svg() {
        let secret = generate_totp_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);

        let uri = provisioning_uri(&secret, "admin@example.com", "FrankMega");
        assert_eq!(
            uri,
            format!(
                "otpauth://totp/FrankMega:admin%40example.com?secret={secret}&issuer=FrankMega"
            )
        );

        let svg = render_qr_svg(&uri).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
        assert!(svg.contains("<path"));
    }

    #[test]
    fn matches_rfc6238_sha1_vectors() {
        // RFC 6238 Appendix B secret "12345678901234567890" (ASCII), truncated to 6 digits.
        let secret = base32_encode(b"12345678901234567890");
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(
                generate_totp_code_at(&secret, time).unwrap(),
                code,
                "t={time}"
            );
        }
    }

    #[test]
    #[allow(clippy::cast_sign_loss)] // fixed positive literals
    fn verifies_totp_within_plus_minus_one_step_and_blocks_replay() {
        // Matches golden vector secret from ar_encryption ("JBSWY3DPEHPK3PXP")
        let secret = "JBSWY3DPEHPK3PXP";
        let now = 1_700_000_110_i64; // step = 56_666_670 -> step_start = 1_700_000_100
        let step_start = 1_700_000_100_i64;
        let prev_step_start = step_start - 30;
        let next_step_start = step_start + 30;
        let two_steps_ago = step_start - 60;

        let code_now = generate_totp_code_at(secret, step_start as u64).unwrap();
        let code_prev = generate_totp_code_at(secret, prev_step_start as u64).unwrap();
        let code_next = generate_totp_code_at(secret, next_step_start as u64).unwrap();
        let code_too_old = generate_totp_code_at(secret, two_steps_ago as u64).unwrap();

        // Current step succeeds
        assert_eq!(
            verify_totp_with_drift(secret, &code_now, now, None),
            Some(step_start)
        );
        // -1 step (30s behind) succeeds when no last_otp_at
        assert_eq!(
            verify_totp_with_drift(secret, &code_prev, now, None),
            Some(prev_step_start)
        );
        // +1 step (30s ahead) succeeds
        assert_eq!(
            verify_totp_with_drift(secret, &code_next, now, None),
            Some(next_step_start)
        );
        // -2 steps (60s behind) rejected
        assert_eq!(
            verify_totp_with_drift(secret, &code_too_old, now, None),
            None
        );

        // Replay protection: once `step_start` was used, neither `code_now` nor `code_prev` is accepted!
        assert_eq!(
            verify_totp_with_drift(secret, &code_now, now, Some(step_start)),
            None
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_prev, now, Some(step_start)),
            None
        );
        // Next step (`step_start + 30 > step_start`) IS accepted
        assert_eq!(
            verify_totp_with_drift(secret, &code_next, now, Some(step_start)),
            Some(next_step_start)
        );
    }
}
