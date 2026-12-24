//! One-time codes: generation and HMAC. Pure functions, no database.
//!
//! A 6-digit code has only a million possibilities, so a plain hash would be
//! brute-forced in milliseconds if the table leaked. The code is stored as an
//! HMAC under a server-side secret, with the user id and purpose bound into
//! the input so a code cannot be replayed for another user or purpose. The
//! real protection is the attempt limit, enforced in the service.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;

pub const CODE_DIGITS: usize = 6;
pub const CODE_TTL_MINUTES: i64 = 15;
pub const MAX_ATTEMPTS: i16 = 5;
pub const RESEND_COOLDOWN_SECONDS: i64 = 60;
pub const HMAC_LEN: usize = 32;
pub const CODE_KEY_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// What a code is for. The strings must match the CHECK constraint
/// `one_time_codes_purpose_check`; a database test ties them together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodePurpose {
    EmailVerification,
    PasswordReset,
}

impl CodePurpose {
    pub const ALL: [CodePurpose; 2] = [CodePurpose::EmailVerification, CodePurpose::PasswordReset];

    pub fn as_str(&self) -> &'static str {
        match self {
            CodePurpose::EmailVerification => "email_verification",
            CodePurpose::PasswordReset => "password_reset",
        }
    }
}

#[derive(Debug)]
pub struct InvalidCodeKey;

/// Server-side secret for code HMACs. `Debug` is redacted.
#[derive(Clone)]
pub struct CodeKey([u8; CODE_KEY_LEN]);

impl CodeKey {
    pub fn new(bytes: &[u8]) -> Result<Self, InvalidCodeKey> {
        if bytes.len() != CODE_KEY_LEN {
            return Err(InvalidCodeKey);
        }
        let mut buf = [0u8; CODE_KEY_LEN];
        buf.copy_from_slice(bytes);
        Ok(Self(buf))
    }
}

impl std::fmt::Debug for CodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeKey")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// A uniformly random 6-digit code, leading zeros kept.
///
/// `random_range` samples without modulo bias. The thread-local generator is
/// a CSPRNG seeded from the OS.
pub fn generate_code() -> String {
    format_code(rand::random_range(0..1_000_000u32))
}

fn format_code(n: u32) -> String {
    format!("{:0width$}", n, width = CODE_DIGITS)
}

/// True for exactly six ASCII digits. Check this before touching the
/// database, so junk input never costs an attempt or a query.
pub fn is_well_formed(code: &str) -> bool {
    code.len() == CODE_DIGITS && code.bytes().all(|b| b.is_ascii_digit())
}

/// HMAC over `purpose || 0x00 || user_id || code`. The purpose never contains
/// a zero byte and the user id is a fixed 16 bytes, so the encoding is
/// unambiguous.
fn mac_for(key: &CodeKey, user_id: Uuid, purpose: CodePurpose, code: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(&key.0).expect("HMAC accepts any key length");
    mac.update(purpose.as_str().as_bytes());
    mac.update(&[0u8]);
    mac.update(user_id.as_bytes());
    mac.update(code.as_bytes());
    mac
}

pub fn compute_hmac(
    key: &CodeKey,
    user_id: Uuid,
    purpose: CodePurpose,
    code: &str,
) -> [u8; HMAC_LEN] {
    mac_for(key, user_id, purpose, code)
        .finalize()
        .into_bytes()
        .into()
}

/// Constant-time check of a submitted code against a stored HMAC.
/// A stored value of the wrong length is simply a mismatch.
pub fn verify_hmac(
    key: &CodeKey,
    user_id: Uuid,
    purpose: CodePurpose,
    code: &str,
    expected: &[u8],
) -> bool {
    mac_for(key, user_id, purpose, code)
        .verify_slice(expected)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> CodeKey {
        CodeKey::new(&[0x11; CODE_KEY_LEN]).unwrap()
    }

    fn other_key() -> CodeKey {
        CodeKey::new(&[0x22; CODE_KEY_LEN]).unwrap()
    }

    #[test]
    fn generated_codes_are_six_digits() {
        for _ in 0..2_000 {
            let code = generate_code();
            assert!(is_well_formed(&code), "bad code: {code}");
        }
    }

    #[test]
    fn leading_zeros_are_kept() {
        assert_eq!(format_code(0), "000000");
        assert_eq!(format_code(7), "000007");
        assert_eq!(format_code(999_999), "999999");
    }

    #[test]
    fn codes_are_not_all_the_same() {
        let first = generate_code();
        assert!((0..50).any(|_| generate_code() != first));
    }

    #[test]
    fn well_formed_accepts_only_six_ascii_digits() {
        assert!(is_well_formed("000000"));
        assert!(is_well_formed("123456"));
        assert!(!is_well_formed("12345"));
        assert!(!is_well_formed("1234567"));
        assert!(!is_well_formed("12345a"));
        assert!(!is_well_formed(" 23456"));
        assert!(!is_well_formed("１２３４５６")); // full-width digits
        assert!(!is_well_formed(""));
    }

    #[test]
    fn hmac_is_deterministic_and_32_bytes() {
        let user = Uuid::now_v7();
        let a = compute_hmac(&key(), user, CodePurpose::EmailVerification, "123456");
        let b = compute_hmac(&key(), user, CodePurpose::EmailVerification, "123456");
        assert_eq!(a, b);
        assert_eq!(a.len(), HMAC_LEN);
    }

    #[test]
    fn hmac_depends_on_every_input() {
        let user = Uuid::now_v7();
        let base = compute_hmac(&key(), user, CodePurpose::EmailVerification, "123456");

        assert_ne!(
            base,
            compute_hmac(
                &key(),
                Uuid::now_v7(),
                CodePurpose::EmailVerification,
                "123456"
            ),
            "user id must be bound in"
        );
        assert_ne!(
            base,
            compute_hmac(&key(), user, CodePurpose::PasswordReset, "123456"),
            "purpose must be bound in"
        );
        assert_ne!(
            base,
            compute_hmac(&key(), user, CodePurpose::EmailVerification, "123457"),
            "code must be bound in"
        );
        assert_ne!(
            base,
            compute_hmac(&other_key(), user, CodePurpose::EmailVerification, "123456"),
            "key must be bound in"
        );
    }

    #[test]
    fn verify_accepts_the_right_code_only() {
        let user = Uuid::now_v7();
        let stored = compute_hmac(&key(), user, CodePurpose::PasswordReset, "482910");

        assert!(verify_hmac(
            &key(),
            user,
            CodePurpose::PasswordReset,
            "482910",
            &stored
        ));
        assert!(!verify_hmac(
            &key(),
            user,
            CodePurpose::PasswordReset,
            "482911",
            &stored
        ));
        assert!(!verify_hmac(
            &key(),
            user,
            CodePurpose::EmailVerification,
            "482910",
            &stored
        ));
        assert!(!verify_hmac(
            &key(),
            Uuid::now_v7(),
            CodePurpose::PasswordReset,
            "482910",
            &stored
        ));
        assert!(!verify_hmac(
            &other_key(),
            user,
            CodePurpose::PasswordReset,
            "482910",
            &stored
        ));
    }

    #[test]
    fn verify_rejects_a_stored_value_of_the_wrong_length() {
        let user = Uuid::now_v7();
        let stored = compute_hmac(&key(), user, CodePurpose::EmailVerification, "123456");

        assert!(!verify_hmac(
            &key(),
            user,
            CodePurpose::EmailVerification,
            "123456",
            &stored[..31]
        ));
        assert!(!verify_hmac(
            &key(),
            user,
            CodePurpose::EmailVerification,
            "123456",
            &[]
        ));
    }

    #[test]
    fn key_must_be_exactly_32_bytes() {
        assert!(CodeKey::new(&[0u8; 31]).is_err());
        assert!(CodeKey::new(&[0u8; 33]).is_err());
        assert!(CodeKey::new(&[0u8; 32]).is_ok());
    }

    #[test]
    fn debug_redacts_the_key() {
        assert_eq!(format!("{:?}", key()), r#"CodeKey { bytes: "<redacted>" }"#);
    }

    #[test]
    fn purpose_strings_match_the_migration() {
        assert_eq!(
            CodePurpose::EmailVerification.as_str(),
            "email_verification"
        );
        assert_eq!(CodePurpose::PasswordReset.as_str(), "password_reset");
        assert_eq!(CodePurpose::ALL.len(), 2);
    }
}
