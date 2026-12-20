//! TOTP 2FA generation, verification (with +-1 step drift and replay protection),
//! `otpauth://` provisioning URIs, and standalone SVG QR codes backed by `totp-rs` and `qrcode`.

use qrcode::{QrCode, render::svg};
use totp_rs::{Algorithm, Builder, Secret, Totp};

use crate::{
    crypto::tokens::constant_time_eq,
    error::{AppError, AppResult},
};

pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u8 = 6;

/// Generates a 20-byte (160-bit) CSPRNG secret encoded as 32 uppercase RFC 4648 Base32 chars.
pub fn generate_totp_secret() -> String {
    Secret::generate().to_base32()
}

/// Builds the standard `otpauth://totp/...` provisioning URI using `totp-rs`.
pub fn provisioning_uri(secret_base32: &str, email_address: &str, issuer: &str) -> String {
    if let Ok(secret) = parse_secret(secret_base32) {
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(TOTP_DIGITS)
            .with_step_duration(TOTP_PERIOD_SECS)
            .with_secret(secret)
            .with_issuer(Some(issuer))
            .with_account_name(email_address)
            .build_noncompliant();
        if let Ok(url) = totp.to_url() {
            return url;
        }
    }
    let clean = normalize_base32(secret_base32);
    format!("otpauth://totp/{issuer}:{email_address}?secret={clean}&issuer={issuer}")
}

/// Renders a standalone SVG QR code with module size 4 (`qrcode` crate).
#[allow(clippy::cast_possible_truncation)]
pub fn render_qr_svg(content: &str) -> AppResult<String> {
    let code = QrCode::new(content.as_bytes())
        .map_err(|e| AppError::Crypto(format!("QR code generation failed: {e}")))?;
    let width_modules = code.width() + 8;
    let pixel_dim = (width_modules * 4) as u32;

    Ok(code
        .render::<svg::Color<'_>>()
        .min_dimensions(pixel_dim, pixel_dim)
        .max_dimensions(pixel_dim, pixel_dim)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build())
}

/// Generates the 6-digit TOTP code at `unix_secs`.
pub fn generate_totp_code_at(secret_base32: &str, unix_secs: u64) -> AppResult<String> {
    let totp = build_totp(secret_base32)?;
    Ok(totp.generate(unix_secs).to_string())
}

/// Verifies a 6-digit TOTP code allowing `+-1` 30-second step and enforcing replay protection
/// (`matched_step_ts > last_otp_at_secs`).
pub fn verify_totp_with_drift(
    secret_base32: &str,
    submitted_code: &str,
    now_secs: i64,
    last_otp_at_secs: Option<i64>,
) -> Option<i64> {
    let now_unsigned = u64::try_from(now_secs).ok()?;
    let trimmed = submitted_code.trim();
    if trimmed.len() != usize::from(TOTP_DIGITS) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let totp = build_totp(secret_base32).ok()?;
    let current_step = now_unsigned / TOTP_PERIOD_SECS;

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
        let expected = totp.generate(step * TOTP_PERIOD_SECS).to_string();
        if constant_time_eq(trimmed.as_bytes(), expected.as_bytes()) && matched_step.is_none() {
            matched_step = Some(step);
        }
    }

    let matched_step_ts = i64::try_from(matched_step? * TOTP_PERIOD_SECS).ok()?;
    if let Some(last_used) = last_otp_at_secs
        && matched_step_ts <= last_used
    {
        return None;
    }
    Some(matched_step_ts)
}

fn build_totp(secret_base32: &str) -> AppResult<Totp> {
    let secret = parse_secret(secret_base32)?;
    Ok(Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_step_duration(TOTP_PERIOD_SECS)
        .with_secret(secret)
        .build_noncompliant())
}

fn parse_secret(secret_base32: &str) -> AppResult<Secret> {
    let clean = normalize_base32(secret_base32);
    if clean.is_empty() {
        return Err(AppError::Crypto("empty TOTP secret".to_owned()));
    }
    Secret::try_from_base32(&clean)
        .map_err(|_| AppError::Crypto("invalid Base32 TOTP secret".to_owned()))
}

fn normalize_base32(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_32_char_base32_secret_provisioning_uri_and_svg() {
        let secret = generate_totp_secret();
        assert_eq!(secret.len(), 32);

        let uri = provisioning_uri(&secret, "admin@example.com", "FrankMega");
        assert!(uri.starts_with("otpauth://totp/FrankMega:"));
        assert!(uri.contains(&format!("secret={secret}")));
        assert!(uri.contains("issuer=FrankMega"));

        let svg = render_qr_svg(&uri).unwrap();
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
    }

    #[test]
    #[allow(clippy::cast_sign_loss)]
    fn verifies_totp_within_plus_minus_one_step_and_blocks_replay() {
        let secret = "JBSWY3DPEHPK3PXP";
        let now = 1_700_000_110_i64;
        let step_start = 1_700_000_100_i64;
        let prev_step_start = step_start - 30;
        let next_step_start = step_start + 30;
        let two_steps_ago = step_start - 60;

        let code_now = generate_totp_code_at(secret, step_start as u64).unwrap();
        let code_prev = generate_totp_code_at(secret, prev_step_start as u64).unwrap();
        let code_next = generate_totp_code_at(secret, next_step_start as u64).unwrap();
        let code_too_old = generate_totp_code_at(secret, two_steps_ago as u64).unwrap();

        assert_eq!(
            verify_totp_with_drift(secret, &code_now, now, None),
            Some(step_start)
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_prev, now, None),
            Some(prev_step_start)
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_next, now, None),
            Some(next_step_start)
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_too_old, now, None),
            None
        );

        assert_eq!(
            verify_totp_with_drift(secret, &code_now, now, Some(step_start)),
            None
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_prev, now, Some(step_start)),
            None
        );
        assert_eq!(
            verify_totp_with_drift(secret, &code_next, now, Some(step_start)),
            Some(next_step_start)
        );
    }
}
