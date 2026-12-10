use std::sync::LazyLock;

use bcrypt::Version;
use rand::Rng;

use crate::error::{AppError, AppResult};

pub const BCRYPT_COST: u32 = 12;
pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 72;

static DUMMY_BCRYPT_DIGEST: LazyLock<String> = LazyLock::new(|| {
    // Random per process: only its bcrypt cost matters (equalizes timing for unknown emails).
    hash_password_with_cost(&crate::crypto::tokens::random_hex(16), BCRYPT_COST)
        .expect("dummy bcrypt hash generation cannot fail")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordValidationError {
    Blank,
    TooShort { min_chars: usize },
    TooLong { max_bytes: usize },
    ConfirmationMismatch,
}

impl std::fmt::Display for PasswordValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blank => write!(f, "Password can't be blank"),
            Self::TooShort { min_chars } => {
                write!(
                    f,
                    "Password is too short (minimum is {min_chars} characters)"
                )
            }
            Self::TooLong { max_bytes } => {
                write!(f, "Password is too long (maximum is {max_bytes} bytes)")
            }
            Self::ConfirmationMismatch => {
                write!(f, "Password confirmation doesn't match Password")
            }
        }
    }
}

pub fn validate_password(
    password: &str,
    confirmation: Option<&str>,
) -> Result<(), PasswordValidationError> {
    if password.is_empty() {
        return Err(PasswordValidationError::Blank);
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordValidationError::TooShort {
            min_chars: MIN_PASSWORD_CHARS,
        });
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordValidationError::TooLong {
            max_bytes: MAX_PASSWORD_BYTES,
        });
    }
    if let Some(conf) = confirmation
        && conf != password
    {
        return Err(PasswordValidationError::ConfirmationMismatch);
    }
    Ok(())
}

/// Validates and hashes a password with `BCrypt` cost 12 formatted as `$2a$12$...`
/// for 100% two-way compatibility with Ruby's `bcrypt` gem (`has_secure_password`).
pub fn hash_password(password: &str) -> AppResult<String> {
    validate_password(password, None).map_err(|e| AppError::Validation(e.to_string()))?;
    hash_password_with_cost(password, BCRYPT_COST)
}

pub fn hash_password_with_cost(password: &str, cost: u32) -> AppResult<String> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::Validation(format!(
            "Password is too long (maximum is {MAX_PASSWORD_BYTES} bytes)"
        )));
    }
    let mut salt = [0_u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let parts = bcrypt::hash_with_salt(password, cost, salt)
        .map_err(|e| AppError::Crypto(format!("bcrypt hashing failed: {e}")))?;
    Ok(parts.format_for_version(Version::TwoA))
}

/// Verifies `candidate` against an existing `BCrypt` `password_digest` (`$2a$`, `$2b$`, `$2y$`).
/// Rejects empty or `>72`-byte passwords after running `dummy_verify_password` so invalid-length
/// submissions take constant cost-12 `BCrypt` time regardless of whether the account exists.
pub fn verify_password(candidate: &str, password_digest: &str) -> bool {
    if candidate.is_empty() || candidate.len() > MAX_PASSWORD_BYTES {
        dummy_verify_password(candidate);
        return false;
    }
    bcrypt::verify(candidate.as_bytes(), password_digest).unwrap_or(false)
}

/// Performs a full cost-12 `BCrypt` verification against a dummy hash when no user
/// exists for the submitted email address, matching `User.authenticate_by` timing protection.
/// Slices raw UTF-8 bytes (`&[u8]`) rather than `&str` so multi-byte characters straddling
/// byte index 72 never panic.
pub fn dummy_verify_password(candidate: &str) {
    let bytes = candidate.as_bytes();
    let clamped = &bytes[..bytes.len().min(MAX_PASSWORD_BYTES)];
    let _ = bcrypt::verify(clamped, &DUMMY_BCRYPT_DIGEST);
}

/// Extracts the 29-character `BCrypt` salt prefix (`$2a$12$......................`),
/// matching `BCrypt::Password.new(password_digest).salt` (`user.password_salt`).
pub fn password_salt(password_digest: &str) -> AppResult<&str> {
    if password_digest.len() < 29
        || !password_digest.is_char_boundary(29)
        || !password_digest.starts_with("$2")
    {
        return Err(AppError::Crypto(
            "invalid BCrypt password_digest format".to_owned(),
        ));
    }
    Ok(&password_digest[..29])
}

/// Extracts `user.password_salt.last(10)` (`&password_digest[19..29]`), used inside
/// Rails `generates_token_for :password_reset` tokens so changing a password
/// immediately invalidates outstanding reset links.
pub fn password_salt_tail_10(password_digest: &str) -> AppResult<&str> {
    let salt = password_salt(password_digest)?;
    if !salt.is_char_boundary(19) {
        return Err(AppError::Crypto(
            "invalid BCrypt salt character boundary".to_owned(),
        ));
    }
    Ok(&salt[19..29])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_validation_enforces_12_chars_72_bytes_and_confirmation() {
        assert_eq!(
            validate_password("", None),
            Err(PasswordValidationError::Blank)
        );
        assert_eq!(
            validate_password("short123456", None),
            Err(PasswordValidationError::TooShort { min_chars: 12 })
        );
        assert!(validate_password("exactly12chr", Some("exactly12chr")).is_ok());

        // 12 multi-byte characters (e.g. 12 emojis = 48 bytes <= 72 bytes) is valid!
        let twelve_emojis = "🔒".repeat(12);
        assert_eq!(twelve_emojis.chars().count(), 12);
        assert_eq!(twelve_emojis.len(), 48);
        assert!(validate_password(&twelve_emojis, None).is_ok());

        // 73 ASCII bytes (> 72 bytes) is rejected!
        let too_long = "a".repeat(73);
        assert_eq!(
            validate_password(&too_long, None),
            Err(PasswordValidationError::TooLong { max_bytes: 72 })
        );

        assert_eq!(
            validate_password("valid-password-123", Some("mismatch-password-123")),
            Err(PasswordValidationError::ConfirmationMismatch)
        );
    }

    #[test]
    fn bcrypt_two_a_format_salt_extraction_and_verification() {
        // Use cost 12 on real function to verify $2a$12$ prefix and salt extraction
        let digest = hash_password("correct-horse-battery-stable").unwrap();
        assert!(digest.starts_with("$2a$12$"), "got digest: {digest}");
        assert_eq!(digest.len(), 60);

        let salt = password_salt(&digest).unwrap();
        assert_eq!(salt.len(), 29);
        assert!(digest.starts_with(salt));

        let tail = password_salt_tail_10(&digest).unwrap();
        assert_eq!(tail.len(), 10);
        assert_eq!(tail, &salt[19..29]);

        assert!(verify_password("correct-horse-battery-stable", &digest));
        assert!(!verify_password("wrong-horse-battery-stable!!", &digest));
        assert!(!verify_password(&"a".repeat(73), &digest));

        // Verify a genuine Ruby bcrypt `$2a$12$...` digest
        let ruby_digest = "$2a$12$KIX9H6x.1z2Q5w8e3R4tCJOTyBNyZO00000000000000000000000";
        assert_eq!(
            password_salt(ruby_digest).unwrap(),
            "$2a$12$KIX9H6x.1z2Q5w8e3R4tCJ"
        );
        assert_eq!(password_salt_tail_10(ruby_digest).unwrap(), "5w8e3R4tCJ");

        // Dummy verify runs without panicking on empty or oversized inputs
        dummy_verify_password("");
        dummy_verify_password(&"x".repeat(100));
    }

    #[test]
    fn multibyte_utf8_straddling_byte_72_never_panics_in_dummy_or_real_verify() {
        let digest = hash_password_with_cost("valid-password-123", 4).unwrap();

        // 71 ASCII bytes + 2-byte 'é' (0xC3, 0xA9) = 73 bytes; byte index 72 lands mid-codepoint!
        let straddling_2byte = format!("{}{}", "a".repeat(71), "é");
        assert_eq!(straddling_2byte.len(), 73);
        assert!(!straddling_2byte.is_char_boundary(MAX_PASSWORD_BYTES));

        // 20 4-byte emojis = 80 bytes; also test 70 ASCII + 4-byte emoji = 74 bytes (72 mid-emoji)
        let all_emojis = "🔒".repeat(20);
        let straddling_4byte = format!("{}{}", "a".repeat(70), "🔒");
        assert!(!straddling_4byte.is_char_boundary(MAX_PASSWORD_BYTES));

        for candidate in ["", &straddling_2byte, &all_emojis, &straddling_4byte] {
            dummy_verify_password(candidate);
            assert!(!verify_password(candidate, &digest));
        }
    }

    #[test]
    fn validation_errors_display_rails_style_messages() {
        assert_eq!(
            PasswordValidationError::Blank.to_string(),
            "Password can't be blank"
        );
        assert_eq!(
            PasswordValidationError::TooShort { min_chars: 12 }.to_string(),
            "Password is too short (minimum is 12 characters)"
        );
        assert_eq!(
            PasswordValidationError::TooLong { max_bytes: 72 }.to_string(),
            "Password is too long (maximum is 72 bytes)"
        );
        assert_eq!(
            PasswordValidationError::ConfirmationMismatch.to_string(),
            "Password confirmation doesn't match Password"
        );
    }

    #[test]
    fn hash_password_rejects_invalid_and_oversized_input() {
        assert!(matches!(
            hash_password("short"),
            Err(AppError::Validation(m)) if m.contains("too short")
        ));
        assert!(matches!(
            hash_password_with_cost(&"a".repeat(73), 4),
            Err(AppError::Validation(m)) if m.contains("too long")
        ));
        // bcrypt rejects costs outside 4..=31
        assert!(matches!(
            hash_password_with_cost("valid-password-123", 3),
            Err(AppError::Crypto(m)) if m.contains("bcrypt hashing failed")
        ));
    }

    #[test]
    fn verify_password_rejects_malformed_digest() {
        assert!(!verify_password(
            "valid-password-123",
            "not-a-bcrypt-digest"
        ));
        assert!(!verify_password("valid-password-123", ""));
    }

    #[test]
    fn salt_extraction_rejects_malformed_digests() {
        assert!(matches!(
            password_salt("$2a$12$short"),
            Err(AppError::Crypto(_))
        ));
        assert!(matches!(
            password_salt("xx$12$KIX9H6x.1z2Q5w8e3R4tCJOTyBNyZO"),
            Err(AppError::Crypto(_))
        ));
        // 29th byte index falls inside a multi-byte character
        let mid_char = format!("$2a$12$KIX9H6x.1z2Q5w8e3R4tC{}", "é".repeat(5));
        assert!(!mid_char.is_char_boundary(29));
        assert!(matches!(password_salt(&mid_char), Err(AppError::Crypto(_))));
        // boundary at 29 but not at 19
        let mid_tail = format!("$2a$12$KIX9H6x.1zQ{}{}", "é", "a".repeat(20));
        assert!(mid_tail.is_char_boundary(29));
        assert!(!mid_tail.is_char_boundary(19));
        assert!(matches!(
            password_salt_tail_10(&mid_tail),
            Err(AppError::Crypto(m)) if m.contains("character boundary")
        ));
        assert!(password_salt_tail_10("").is_err());
    }
}
