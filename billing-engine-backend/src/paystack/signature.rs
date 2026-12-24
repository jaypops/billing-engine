//! Checks the `Paystack-Signature` header on incoming webhooks.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

/// How far the signed time may be from ours, in either direction.
const TOLERANCE_SECONDS: u64 = 300;

/// True if any `v1` signature in the header matches this body.
/// `body` must be the raw bytes, before any JSON parsing.
pub fn verify(secret: &str, header: &str, body: &[u8], now: i64) -> bool {
    let mut timestamp = None;
    let mut signatures = Vec::new();

    for field in header.split(',') {
        match field.trim().split_once('=') {
            Some(("t", value)) => timestamp = Some(value),
            // value is "<key id>:<signature>"
            Some(("v1", value)) => {
                if let Some((_key_id, signature)) = value.split_once(':') {
                    signatures.push(signature);
                }
            }
            _ => {}
        }
    }

    let Some(timestamp) = timestamp else {
        return false;
    };
    let Ok(signed_at) = timestamp.parse::<i64>() else {
        return false;
    };
    if now.abs_diff(signed_at) > TOLERANCE_SECONDS {
        return false;
    }

    let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);

    // Two signatures arrive while a secret is being rotated.
    signatures.iter().any(|signature| {
        hex::decode(signature).is_ok_and(|bytes| mac.clone().verify_slice(&bytes).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_test";
    const BODY: &[u8] = br#"{"event":"charge.success"}"#;
    const NOW: i64 = 1_700_000_000;
    const SIG: &str = "26c3ad48faaf5c51beb4136652a8e7d81e04ae307a6fc27cae9c71d42251481dc3d31c6d601d01909d57fa9d337a1b0aecb111e1f1ff2e8c43a8cf704ac0b271";

    fn header(signature: &str) -> String {
        format!("t={NOW},v1=whk_1:{signature}")
    }

    #[test]
    fn a_genuine_webhook_passes() {
        assert!(verify(SECRET, &header(SIG), BODY, NOW));
    }

    #[test]
    fn a_changed_body_or_wrong_secret_fails() {
        assert!(!verify(SECRET, &header(SIG), b"{}", NOW));
        assert!(!verify("whsec_other", &header(SIG), BODY, NOW));
    }

    #[test]
    fn old_and_future_timestamps_fail() {
        assert!(verify(SECRET, &header(SIG), BODY, NOW + 300));
        assert!(!verify(SECRET, &header(SIG), BODY, NOW + 301));
        assert!(!verify(SECRET, &header(SIG), BODY, NOW - 301));
    }

    #[test]
    fn any_one_signature_may_match() {
        let two = format!("t={NOW},v1=whk_old:00ff,v1=whk_new:{SIG}");
        assert!(verify(SECRET, &two, BODY, NOW));
    }

    #[test]
    fn junk_headers_fail() {
        for bad in [
            "",
            "t=abc",
            "v1=whk_1:00",
            "t=1700000000",
            "t=1700000000,v1=zz",
        ] {
            assert!(!verify(SECRET, bad, BODY, NOW), "{bad:?}");
        }
    }
}
