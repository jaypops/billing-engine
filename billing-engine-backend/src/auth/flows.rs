//! Email-verification and password-reset flows. Each function owns its
//! transactions and returns what to email, so the handler can send it after
//! the commit and after the response is decided.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use super::code_service::{IssueOutcome, VerifyCodeOutcome, issue_code, verify_code};
use super::codes::{CodeKey, CodePurpose};
use super::session::delete_all_sessions;
use crate::error::AppError;
use crate::mailer::Mailer;

const MAX_EMAIL_LEN: usize = 254;
const INVALID_CODE: &str = "invalid or expired code";

/// An email to send once the response is decided.
#[derive(Clone, PartialEq, Eq)]
pub enum OutboundEmail {
    Code {
        to: String,
        purpose: CodePurpose,
        code: String,
    },
    AccountExists {
        to: String,
    },
}

// Hand-written so a live code can never reach a log line through `{:?}`.
impl std::fmt::Debug for OutboundEmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundEmail::Code { to, purpose, .. } => f
                .debug_struct("Code")
                .field("to", to)
                .field("purpose", purpose)
                .field("code", &"<redacted>")
                .finish(),
            OutboundEmail::AccountExists { to } => {
                f.debug_struct("AccountExists").field("to", to).finish()
            }
        }
    }
}

/// Send in the background so the response time does not depend on whether an
/// email was sent. A failed send is logged and the user can use resend.
pub fn deliver_in_background(mailer: Mailer, email: OutboundEmail) {
    tokio::spawn(async move {
        let result = match &email {
            OutboundEmail::Code { to, purpose, code } => mailer.send_code(to, *purpose, code).await,
            OutboundEmail::AccountExists { to } => mailer.send_account_exists(to).await,
        };
        if let Err(err) = result {
            tracing::warn!(error = %err, "failed to send auth email");
        }
    });
}

/// Trim, lowercase and sanity-check an email. Verification is the real check;
/// this only keeps junk and huge inputs out.
pub fn normalize_email(raw: &str) -> Result<String, AppError> {
    let email = raw.trim().to_lowercase();
    let well_formed = email.len() <= MAX_EMAIL_LEN
        && !email.chars().any(char::is_whitespace)
        && matches!(
            email.split_once('@'),
            Some((local, domain))
                if !local.is_empty()
                    && !domain.contains('@')
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
        );
    if well_formed {
        Ok(email)
    } else {
        Err(AppError::Validation("invalid email".into()))
    }
}

/// Create an unverified account and its verification code, or, if the email is
/// taken, create nothing and say so by email instead. The caller returns the
/// same HTTP response either way.
pub async fn register(
    pool: &PgPool,
    key: &CodeKey,
    email: &str,
    password_hash: &str,
    now: DateTime<Utc>,
) -> Result<OutboundEmail, AppError> {
    let mut tx = pool.begin().await?;

    // DO NOTHING instead of catching a unique violation: a violation would
    // abort the transaction, and concurrent signups for one email are normal.
    let inserted = sqlx::query_scalar!(
        r#"
        INSERT INTO users (id, email, password_hash, is_admin)
        VALUES ($1, $2, $3, FALSE)
        ON CONFLICT (email) DO NOTHING
        RETURNING id
        "#,
        Uuid::now_v7(),
        email,
        password_hash,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let Some(user_id) = inserted else {
        return Ok(OutboundEmail::AccountExists {
            to: email.to_string(),
        });
    };

    let outcome = issue_code(&mut *tx, key, user_id, CodePurpose::EmailVerification, now).await?;
    let IssueOutcome::Issued { code } = outcome else {
        return Err(AppError::Internal(
            "a brand-new user hit the resend cooldown".into(),
        ));
    };
    tx.commit().await?;

    Ok(OutboundEmail::Code {
        to: email.to_string(),
        purpose: CodePurpose::EmailVerification,
        code,
    })
}

/// Check the emailed code and mark the email verified.
///
/// Every failure returns the same message, whether the email is unknown, the
/// code is wrong, expired, used up, or locked out. The transaction is
/// committed for every outcome: a wrong guess is a write (the attempt count)
/// and must survive the error response.
pub async fn verify_email(
    pool: &PgPool,
    key: &CodeKey,
    email: &str,
    submitted: &str,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    let user_id = sqlx::query_scalar!(r#"SELECT id FROM users WHERE email = $1"#, email)
        .fetch_optional(pool)
        .await?;
    let Some(user_id) = user_id else {
        return Err(AppError::Validation(INVALID_CODE.into()));
    };

    let mut tx = pool.begin().await?;
    let outcome = verify_code(
        &mut *tx,
        key,
        user_id,
        CodePurpose::EmailVerification,
        submitted,
        now,
    )
    .await?;

    if outcome == VerifyCodeOutcome::Verified {
        sqlx::query!(
            r#"
            UPDATE users
               SET email_verified_at = $2
             WHERE id = $1 AND email_verified_at IS NULL
            "#,
            user_id,
            now,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    match outcome {
        VerifyCodeOutcome::Verified => Ok(()),
        _ => Err(AppError::Validation(INVALID_CODE.into())),
    }
}

/// Issue a fresh verification code if the account exists and is unverified.
/// `None` covers unknown email, already verified and resend cooldown alike,
/// so the endpoint answers the same way for all of them.
pub async fn resend_verification(
    pool: &PgPool,
    key: &CodeKey,
    email: &str,
    now: DateTime<Utc>,
) -> Result<Option<OutboundEmail>, AppError> {
    let user = sqlx::query!(
        r#"SELECT id, email_verified_at FROM users WHERE email = $1"#,
        email,
    )
    .fetch_optional(pool)
    .await?;

    let Some(user) = user else { return Ok(None) };
    if user.email_verified_at.is_some() {
        return Ok(None);
    }

    let mut tx = pool.begin().await?;
    let outcome = issue_code(&mut *tx, key, user.id, CodePurpose::EmailVerification, now).await?;
    tx.commit().await?;

    Ok(match outcome {
        IssueOutcome::Issued { code } => Some(OutboundEmail::Code {
            to: email.to_string(),
            purpose: CodePurpose::EmailVerification,
            code,
        }),
        IssueOutcome::CooldownActive { .. } => None,
    })
}

/// Issue a password-reset code if the account exists. Unverified accounts are
/// included on purpose: the reset proves inbox ownership, so it is also how
/// the real owner recovers an address someone else pre-registered.
/// `None` covers unknown email and resend cooldown alike, so the endpoint
/// answers the same way for both.
pub async fn forgot_password(
    pool: &PgPool,
    key: &CodeKey,
    email: &str,
    now: DateTime<Utc>,
) -> Result<Option<OutboundEmail>, AppError> {
    let user_id = sqlx::query_scalar!(r#"SELECT id FROM users WHERE email = $1"#, email)
        .fetch_optional(pool)
        .await?;
    let Some(user_id) = user_id else {
        return Ok(None);
    };

    let mut tx = pool.begin().await?;
    let outcome = issue_code(&mut *tx, key, user_id, CodePurpose::PasswordReset, now).await?;
    tx.commit().await?;

    Ok(match outcome {
        IssueOutcome::Issued { code } => Some(OutboundEmail::Code {
            to: email.to_string(),
            purpose: CodePurpose::PasswordReset,
            code,
        }),
        IssueOutcome::CooldownActive { .. } => None,
    })
}

/// Check the emailed code, set the new password, mark the email verified and
/// revoke every session, all in one transaction.
///
/// `new_password_hash` is already hashed (the handler does that first, for
/// every request, so the cost does not depend on whether the code is right).
/// Like `verify_email`, the transaction is committed for every outcome so a
/// wrong guess still counts, and every failure returns the same message.
pub async fn reset_password(
    pool: &PgPool,
    key: &CodeKey,
    email: &str,
    submitted: &str,
    new_password_hash: &str,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    let user_id = sqlx::query_scalar!(r#"SELECT id FROM users WHERE email = $1"#, email)
        .fetch_optional(pool)
        .await?;
    let Some(user_id) = user_id else {
        return Err(AppError::Validation(INVALID_CODE.into()));
    };

    let mut tx = pool.begin().await?;
    let outcome = verify_code(
        &mut *tx,
        key,
        user_id,
        CodePurpose::PasswordReset,
        submitted,
        now,
    )
    .await?;

    if outcome == VerifyCodeOutcome::Verified {
        sqlx::query!(
            r#"
            UPDATE users
               SET password_hash = $2,
                   email_verified_at = COALESCE(email_verified_at, $3)
             WHERE id = $1
            "#,
            user_id,
            new_password_hash,
            now,
        )
        .execute(&mut *tx)
        .await?;
        delete_all_sessions(&mut *tx, user_id).await?;
    }
    tx.commit().await?;

    match outcome {
        VerifyCodeOutcome::Verified => Ok(()),
        _ => Err(AppError::Validation(INVALID_CODE.into())),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::auth::codes::{CODE_KEY_LEN, RESEND_COOLDOWN_SECONDS};
    use crate::auth::session::{create_session, find_user_by_session};

    fn key() -> CodeKey {
        CodeKey::new(&[0x44; CODE_KEY_LEN]).unwrap()
    }

    fn code_of(email: OutboundEmail) -> String {
        match email {
            OutboundEmail::Code { code, .. } => code,
            other => panic!("expected a code email, got {other:?}"),
        }
    }

    fn wrong_code(real: &str) -> &'static str {
        if real == "000000" { "111111" } else { "000000" }
    }

    async fn user_id(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar!(r#"SELECT id FROM users WHERE email = $1"#, email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn is_verified(pool: &PgPool, email: &str) -> bool {
        sqlx::query_scalar!(
            r#"SELECT email_verified_at IS NOT NULL AS "verified!" FROM users WHERE email = $1"#,
            email,
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn password_hash_of(pool: &PgPool, email: &str) -> String {
        sqlx::query_scalar!(
            r#"SELECT password_hash AS "password_hash!" FROM users WHERE email = $1"#,
            email
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    // --- normalize_email --------------------------------------------------

    #[test]
    fn normalize_trims_and_lowercases() {
        assert_eq!(
            normalize_email("  Bob@Example.COM ").unwrap(),
            "bob@example.com"
        );
    }

    #[test]
    fn normalize_rejects_junk() {
        for bad in [
            "",
            "bob",
            "@example.com",
            "bob@",
            "bob@example",
            "bob@@example.com",
            "bob smith@example.com",
            "bob@.com",
            "bob@example.",
            "a@b@c.com",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
        let huge = format!("{}@example.com", "a".repeat(300));
        assert!(normalize_email(&huge).is_err());
    }

    // --- register -----------------------------------------------------------

    #[sqlx::test]
    async fn register_creates_an_unverified_user_and_a_code(pool: PgPool) {
        let out = register(&pool, &key(), "new@example.com", "hash", Utc::now())
            .await
            .unwrap();

        assert!(matches!(&out, OutboundEmail::Code { to, .. } if to == "new@example.com"));
        assert!(!is_verified(&pool, "new@example.com").await);

        let codes = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM one_time_codes"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(codes, 1);
    }

    #[sqlx::test]
    async fn register_existing_email_creates_nothing_and_sends_a_notice(pool: PgPool) {
        register(&pool, &key(), "dup@example.com", "hash-one", Utc::now())
            .await
            .unwrap();

        let out = register(&pool, &key(), "dup@example.com", "hash-two", Utc::now())
            .await
            .unwrap();

        assert_eq!(
            out,
            OutboundEmail::AccountExists {
                to: "dup@example.com".into()
            }
        );
        let users = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM users"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        let codes = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM one_time_codes"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        let hash = sqlx::query_scalar!(
            r#"SELECT password_hash AS "password_hash!" FROM users WHERE email = 'dup@example.com'"#
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((users, codes), (1, 1), "no second user, no second code");
        assert_eq!(hash, "hash-one", "the existing password must not change");
    }

    // --- verify_email ---------------------------------------------------------

    #[sqlx::test]
    async fn the_right_code_verifies_the_email(pool: PgPool) {
        let now = Utc::now();
        let code = code_of(
            register(&pool, &key(), "ok@example.com", "hash", now)
                .await
                .unwrap(),
        );

        verify_email(&pool, &key(), "ok@example.com", &code, now)
            .await
            .unwrap();

        assert!(is_verified(&pool, "ok@example.com").await);
    }

    #[sqlx::test]
    async fn a_code_works_only_once(pool: PgPool) {
        let now = Utc::now();
        let code = code_of(
            register(&pool, &key(), "once@example.com", "hash", now)
                .await
                .unwrap(),
        );

        verify_email(&pool, &key(), "once@example.com", &code, now)
            .await
            .unwrap();
        let again = verify_email(&pool, &key(), "once@example.com", &code, now).await;

        assert!(matches!(again, Err(AppError::Validation(_))));
    }

    #[sqlx::test]
    async fn a_wrong_guess_is_an_error_but_still_counts_an_attempt(pool: PgPool) {
        let now = Utc::now();
        let code = code_of(
            register(&pool, &key(), "guess@example.com", "hash", now)
                .await
                .unwrap(),
        );

        let result = verify_email(&pool, &key(), "guess@example.com", wrong_code(&code), now).await;
        assert!(matches!(result, Err(AppError::Validation(_))));

        let uid = user_id(&pool, "guess@example.com").await;
        let attempts = sqlx::query_scalar!(
            r#"SELECT attempts FROM one_time_codes WHERE user_id = $1"#,
            uid,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1, "the attempt must survive the error response");
        assert!(!is_verified(&pool, "guess@example.com").await);
    }

    #[sqlx::test]
    async fn an_unknown_email_gets_the_same_error(pool: PgPool) {
        let result = verify_email(&pool, &key(), "nobody@example.com", "123456", Utc::now()).await;
        match result {
            Err(AppError::Validation(msg)) => assert_eq!(msg, INVALID_CODE),
            other => panic!("expected the generic error, got {other:?}"),
        }
    }

    // --- resend_verification ----------------------------------------------------

    #[sqlx::test]
    async fn resend_inside_the_cooldown_sends_nothing(pool: PgPool) {
        let t0 = Utc::now();
        register(&pool, &key(), "cool@example.com", "hash", t0)
            .await
            .unwrap();

        let out = resend_verification(
            &pool,
            &key(),
            "cool@example.com",
            t0 + Duration::seconds(10),
        )
        .await
        .unwrap();
        assert_eq!(out, None);
    }

    #[sqlx::test]
    async fn resend_after_the_cooldown_replaces_the_old_code(pool: PgPool) {
        let t0 = Utc::now();
        let old = code_of(
            register(&pool, &key(), "again@example.com", "hash", t0)
                .await
                .unwrap(),
        );
        let later = t0 + Duration::seconds(RESEND_COOLDOWN_SECONDS + 1);

        let fresh = code_of(
            resend_verification(&pool, &key(), "again@example.com", later)
                .await
                .unwrap()
                .expect("a new code after the cooldown"),
        );

        if old != fresh {
            let stale = verify_email(&pool, &key(), "again@example.com", &old, later).await;
            assert!(
                matches!(stale, Err(AppError::Validation(_))),
                "the old code is dead"
            );
        }
        verify_email(&pool, &key(), "again@example.com", &fresh, later)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn resend_for_unknown_or_verified_accounts_sends_nothing(pool: PgPool) {
        let t0 = Utc::now();
        assert_eq!(
            resend_verification(&pool, &key(), "ghost@example.com", t0)
                .await
                .unwrap(),
            None
        );

        let code = code_of(
            register(&pool, &key(), "done@example.com", "hash", t0)
                .await
                .unwrap(),
        );
        verify_email(&pool, &key(), "done@example.com", &code, t0)
            .await
            .unwrap();

        let later = t0 + Duration::seconds(RESEND_COOLDOWN_SECONDS + 1);
        assert_eq!(
            resend_verification(&pool, &key(), "done@example.com", later)
                .await
                .unwrap(),
            None
        );
    }

    // --- forgot_password ----------------------------------------------------

    #[sqlx::test]
    async fn forgot_for_an_unknown_email_sends_nothing(pool: PgPool) {
        let out = forgot_password(&pool, &key(), "ghost@example.com", Utc::now())
            .await
            .unwrap();
        assert_eq!(out, None);
    }

    #[sqlx::test]
    async fn forgot_works_for_an_unverified_account(pool: PgPool) {
        let t0 = Utc::now();
        register(&pool, &key(), "fresh@example.com", "hash", t0)
            .await
            .unwrap();

        let out = forgot_password(&pool, &key(), "fresh@example.com", t0)
            .await
            .unwrap();

        assert!(matches!(
            out,
            Some(OutboundEmail::Code {
                purpose: CodePurpose::PasswordReset,
                ..
            })
        ));
    }

    #[sqlx::test]
    async fn forgot_twice_inside_the_cooldown_sends_once(pool: PgPool) {
        let t0 = Utc::now();
        register(&pool, &key(), "twice@example.com", "hash", t0)
            .await
            .unwrap();

        let first = forgot_password(&pool, &key(), "twice@example.com", t0)
            .await
            .unwrap();
        let second = forgot_password(
            &pool,
            &key(),
            "twice@example.com",
            t0 + Duration::seconds(5),
        )
        .await
        .unwrap();

        assert!(first.is_some());
        assert_eq!(second, None);
    }

    // --- reset_password -----------------------------------------------------

    #[sqlx::test]
    async fn the_right_code_resets_the_password_verifies_the_email_and_revokes_sessions(
        pool: PgPool,
    ) {
        let t0 = Utc::now();
        register(&pool, &key(), "reset@example.com", "old-hash", t0)
            .await
            .unwrap();
        let uid = user_id(&pool, "reset@example.com").await;
        let token = create_session(&pool, uid).await.unwrap();
        assert!(find_user_by_session(&pool, &token).await.unwrap().is_some());

        let code = code_of(
            forgot_password(&pool, &key(), "reset@example.com", t0)
                .await
                .unwrap()
                .unwrap(),
        );
        reset_password(&pool, &key(), "reset@example.com", &code, "new-hash", t0)
            .await
            .unwrap();

        assert_eq!(
            password_hash_of(&pool, "reset@example.com").await,
            "new-hash"
        );
        assert!(
            is_verified(&pool, "reset@example.com").await,
            "a reset proves inbox ownership"
        );
        assert!(
            find_user_by_session(&pool, &token).await.unwrap().is_none(),
            "every old session must be revoked"
        );
    }

    #[sqlx::test]
    async fn a_wrong_code_changes_nothing_but_counts_an_attempt(pool: PgPool) {
        let t0 = Utc::now();
        register(&pool, &key(), "nope@example.com", "old-hash", t0)
            .await
            .unwrap();
        let uid = user_id(&pool, "nope@example.com").await;
        let token = create_session(&pool, uid).await.unwrap();
        let code = code_of(
            forgot_password(&pool, &key(), "nope@example.com", t0)
                .await
                .unwrap()
                .unwrap(),
        );

        let result = reset_password(
            &pool,
            &key(),
            "nope@example.com",
            wrong_code(&code),
            "new-hash",
            t0,
        )
        .await;

        assert!(matches!(result, Err(AppError::Validation(_))));
        assert_eq!(
            password_hash_of(&pool, "nope@example.com").await,
            "old-hash"
        );
        assert!(find_user_by_session(&pool, &token).await.unwrap().is_some());
        let attempts = sqlx::query_scalar!(
            r#"SELECT attempts FROM one_time_codes
                WHERE user_id = $1 AND purpose = 'password_reset'"#,
            uid,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1);
    }

    #[sqlx::test]
    async fn an_email_verification_code_cannot_reset_a_password(pool: PgPool) {
        let t0 = Utc::now();
        let verification = code_of(
            register(&pool, &key(), "mix@example.com", "old-hash", t0)
                .await
                .unwrap(),
        );

        let result = reset_password(
            &pool,
            &key(),
            "mix@example.com",
            &verification,
            "new-hash",
            t0,
        )
        .await;

        assert!(matches!(result, Err(AppError::Validation(_))));
        assert_eq!(password_hash_of(&pool, "mix@example.com").await, "old-hash");
    }

    #[sqlx::test]
    async fn a_reset_code_works_only_once(pool: PgPool) {
        let t0 = Utc::now();
        register(&pool, &key(), "single@example.com", "old-hash", t0)
            .await
            .unwrap();
        let code = code_of(
            forgot_password(&pool, &key(), "single@example.com", t0)
                .await
                .unwrap()
                .unwrap(),
        );

        reset_password(&pool, &key(), "single@example.com", &code, "hash-a", t0)
            .await
            .unwrap();
        let again = reset_password(&pool, &key(), "single@example.com", &code, "hash-b", t0).await;

        assert!(matches!(again, Err(AppError::Validation(_))));
        assert_eq!(
            password_hash_of(&pool, "single@example.com").await,
            "hash-a"
        );
    }

    #[sqlx::test]
    async fn reset_for_an_unknown_email_gets_the_generic_error(pool: PgPool) {
        let result = reset_password(
            &pool,
            &key(),
            "ghost@example.com",
            "123456",
            "hash",
            Utc::now(),
        )
        .await;
        match result {
            Err(AppError::Validation(msg)) => assert_eq!(msg, INVALID_CODE),
            other => panic!("expected the generic error, got {other:?}"),
        }
    }
}
