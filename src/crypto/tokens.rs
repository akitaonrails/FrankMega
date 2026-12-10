use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rand::RngCore;
use subtle::ConstantTimeEq;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Matches Ruby `SecureRandom.urlsafe_base64(n)` (unpadded `Base64URL`).
/// - `n = 16` -> 22 chars (`invitations.code`)
/// - `n = 24` -> 32 chars (`shared_files.download_hash`, `chunked_uploads` ID)
pub fn urlsafe_base64(n_bytes: usize) -> String {
    let mut buf = vec![0_u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

pub fn urlsafe_base64_16() -> String {
    urlsafe_base64(16)
}

pub fn urlsafe_base64_24() -> String {
    urlsafe_base64(24)
}

/// Matches Ruby `SecureRandom.base36(len)` (default 28 lowercase `[0-9a-z]` chars for Active Storage blob keys).
/// Uses rejection sampling (`< 252`, since `252 = 36 * 7`) to eliminate modulo bias.
pub fn base36_key(len: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(len);
    let mut scratch = [0_u8; 64];

    while out.len() < len {
        rng.fill_bytes(&mut scratch);
        for &byte in &scratch {
            if byte < 252 {
                out.push(BASE36_ALPHABET[(byte % 36) as usize] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

pub fn base36_key_28() -> String {
    base36_key(28)
}

/// Matches Ruby `SecureRandom.hex(n_bytes)` (`2 * n_bytes` lowercase hex characters).
/// `n_bytes = 8` -> 16 lowercase hex chars (used for admin temporary password resets).
pub fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0_u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex_encode(&buf)
}

pub fn random_hex_8() -> String {
    random_hex(8)
}

/// Generates 16 random bytes encoded as standard Base64 (used for per-request CSP nonces).
pub fn random_base64_16() -> String {
    let mut buf = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    STANDARD.encode(buf)
}

/// Timing-safe byte slice equality check (`subtle::ConstantTimeEq`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(b0)?;
        let lo = hex_nibble(b1)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlsafe_base64_lengths_and_alphabet() {
        let c16 = urlsafe_base64(16);
        assert_eq!(c16.len(), 22);
        assert!(
            c16.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );

        let c24 = urlsafe_base64(24);
        assert_eq!(c24.len(), 32);
        assert!(
            c24.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn base36_key_28_format() {
        let key = base36_key(28);
        assert_eq!(key.len(), 28);
        assert!(
            key.chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        );
    }

    #[test]
    fn random_hex_8_format() {
        let h = random_hex(8);
        assert_eq!(h.len(), 16);
        assert!(
            h.chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
        );
    }

    #[test]
    fn constant_time_eq_checks_equality_and_length() {
        assert!(constant_time_eq(b"setup-secret", b"setup-secret"));
        assert!(!constant_time_eq(b"setup-secret", b"setup-secrex"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));
    }
}
