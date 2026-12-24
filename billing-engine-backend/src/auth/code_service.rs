//! Issuing and verifying one-time codes.
//!
//! Both functions take a connection so the caller owns the transaction, like
//! `settle`. Neither checks who is calling: the handler decides which user
//! the code is for.
//!
//! **Commit rule for `verify_code`:** a wrong guess increments `attempts`
//! inside the caller's transaction. If the handler turns `Wrong` into an HTTP
//! error and lets the transaction roll back, the increment is lost and an
//! attacker gets unlimited guesses. Always commit before returning an error
//! for any outcome other than `Verified`.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use super::codes::{
    CODE_TTL_MINUTES, CodeKey, CodePurpose, MAX_ATTEMPTS, RESEND_COOLDOWN_SECONDS, compute_hmac,
    generate_code, is_well_formed, verify_hmac,
};
use crate::error::AppError;

#[derive(Clone, PartialEq, Eq)]
pub enum IssueOutcome {
    /// A fresh code. Send it after the transaction commits.
    Issued { code: String },
    /// Too soon after the previous code for this user and purpose.
    CooldownActive { retry_after_seconds: i64 },
}

// Hand-written so the code can never reach a log line through `{:?}`.
impl std::fmt::Debug for IssueOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueOutcome::Issued { .. } => f.write_str("Issued { code: <redacted> }"),
            IssueOutcome::CooldownActive {
                retry_after_seconds,
            } => f
                .debug_struct("CooldownActive")
                .field("retry_after_seconds", retry_after_seconds)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyCodeOutcome {
    /// Correct. The code is now consumed.
    Verified,
    /// Incorrect. The attempt was counted.
    Wrong { attempts_left: i16 },
    /// Past its expiry. Nothing was counted.
    Expired,
    /// Too many wrong attempts. Issue a new code to continue.
    LockedOut,
    /// No live code for this user and purpose (never issued, used, or replaced).
    NoActiveCode,
    /// Not six digits. Rejected without touching the database.
    Malformed,
}

/// Issue a new code, replacing any live one.
///
/// Steps, all inside the caller's transaction:
/// 1. Take a transaction-scoped advisory lock for this user and purpose, so
///    two concurrent requests are processed one after the other. The second
///    then sees the first's code and gets `CooldownActive`, not an error.
/// 2. Enforce the resend cooldown against the latest code, consumed or not.
/// 3. Consume the live code, if any.
/// 4. Insert the new code's HMAC. The plaintext is returned, never stored.
pub async fn issue_code(
    conn: &mut PgConnection,
    key: &CodeKey,
    user_id: Uuid,
    purpose: CodePurpose,
    now: DateTime<Utc>,
) -> Result<IssueOutcome, AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("one_time_codes:{user_id}:{}", purpose.as_str()))
        .execute(&mut *conn)
        .await?;

    let latest = sqlx::query_scalar!(
        r#"
        SELECT created_at
          FROM one_time_codes
         WHERE user_id = $1 AND purpose = $2
         ORDER BY created_at DESC
         LIMIT 1
        "#,
        user_id,
        purpose.as_str(),
    )
    .fetch_optional(&mut *conn)
    .await?;

    if let Some(created_at) = latest {
        let cooldown = Duration::seconds(RESEND_COOLDOWN_SECONDS);
        let elapsed = now - created_at;
        if elapsed < cooldown {
            let remaining = (cooldown - elapsed)
                .num_seconds()
                .clamp(1, RESEND_COOLDOWN_SECONDS);
            return Ok(IssueOutcome::CooldownActive {
                retry_after_seconds: remaining,
            });
        }
    }

    sqlx::query!(
        r#"
        UPDATE one_time_codes
           SET consumed_at = $3
         WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
        "#,
        user_id,
        purpose.as_str(),
        now,
    )
    .execute(&mut *conn)
    .await?;

    let code = generate_code();
    let hmac = compute_hmac(key, user_id, purpose, &code);

    sqlx::query!(
        r#"
        INSERT INTO one_time_codes
            (id, user_id, purpose, code_hmac, expires_at, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        Uuid::now_v7(),
        user_id,
        purpose.as_str(),
        &hmac[..],
        now + Duration::minutes(CODE_TTL_MINUTES),
        now,
    )
    .execute(&mut *conn)
    .await?;

    Ok(IssueOutcome::Issued { code })
}

/// Check a submitted code.
///
/// The live row is read `FOR UPDATE`, so concurrent guesses for the same code
/// are processed one at a time and cannot race past the attempt limit.
pub async fn verify_code(
    conn: &mut PgConnection,
    key: &CodeKey,
    user_id: Uuid,
    purpose: CodePurpose,
    submitted: &str,
    now: DateTime<Utc>,
) -> Result<VerifyCodeOutcome, AppError> {
    // Junk input never costs a query or an attempt.
    if !is_well_formed(submitted) {
        return Ok(VerifyCodeOutcome::Malformed);
    }

    let row = sqlx::query!(
        r#"
        SELECT id, code_hmac, attempts, expires_at
          FROM one_time_codes
         WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
           FOR UPDATE
        "#,
        user_id,
        purpose.as_str(),
    )
    .fetch_optional(&mut *conn)
    .await?;

    let Some(row) = row else {
        return Ok(VerifyCodeOutcome::NoActiveCode);
    };

    if row.expires_at <= now {
        return Ok(VerifyCodeOutcome::Expired);
    }
    if row.attempts >= MAX_ATTEMPTS {
        return Ok(VerifyCodeOutcome::LockedOut);
    }

    if verify_hmac(key, user_id, purpose, submitted, &row.code_hmac) {
        let consumed = sqlx::query!(
            r#"
            UPDATE one_time_codes
               SET consumed_at = $2
             WHERE id = $1 AND consumed_at IS NULL
            "#,
            row.id,
            now,
        )
        .execute(&mut *conn)
        .await?
        .rows_affected();

        // The row lock makes this unreachable; treat it as a bug if it happens.
        if consumed != 1 {
            return Err(AppError::Internal(format!(
                "one-time code {} matched but could not be consumed",
                row.id
            )));
        }
        return Ok(VerifyCodeOutcome::Verified);
    }

    let attempts = sqlx::query_scalar!(
        r#"
        UPDATE one_time_codes
           SET attempts = attempts + 1
         WHERE id = $1
        RETURNING attempts
        "#,
        row.id,
    )
    .fetch_one(&mut *conn)
    .await?;

    Ok(VerifyCodeOutcome::Wrong {
        attempts_left: (MAX_ATTEMPTS - attempts).max(0),
    })
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::auth::codes::CODE_KEY_LEN;

    fn key() -> CodeKey {
        CodeKey::new(&[0x33; CODE_KEY_LEN]).unwrap()
    }

    async fn seed_user(pool: &PgPool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query!(
            r#"INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)"#,
            id,
            format!("user-{id}@example.com"),
            "placeholder-hash",
        )
        .execute(pool)
        .await
        .expect("insert user");
        id
    }

    /// Issue in its own transaction and return the plaintext code.
    async fn issue(pool: &PgPool, user: Uuid, purpose: CodePurpose, now: DateTime<Utc>) -> String {
        let mut tx = pool.begin().await.unwrap();
        let outcome = issue_code(&mut *tx, &key(), user, purpose, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        match outcome {
            IssueOutcome::Issued { code } => code,
            other => panic!("expected Issued, got {other:?}"),
        }
    }

    /// Verify in its own transaction and always commit, as a correct handler does.
    async fn verify(
        pool: &PgPool,
        user: Uuid,
        purpose: CodePurpose,
        submitted: &str,
        now: DateTime<Utc>,
    ) -> VerifyCodeOutcome {
        let mut tx = pool.begin().await.unwrap();
        let outcome = verify_code(&mut *tx, &key(), user, purpose, submitted, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        outcome
    }

    /// A well-formed code that is guaranteed not to equal `real`.
    fn wrong_code(real: &str) -> &'static str {
        if real == "000000" { "111111" } else { "000000" }
    }

    async fn live_count(pool: &PgPool, user: Uuid, purpose: CodePurpose) -> i64 {
        sqlx::query!(
            r#"SELECT COUNT(*) AS "count!" FROM one_time_codes
                WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL"#,
            user,
            purpose.as_str(),
        )
        .fetch_one(pool)
        .await
        .unwrap()
        .count
    }

    async fn attempts(pool: &PgPool, user: Uuid, purpose: CodePurpose) -> i16 {
        sqlx::query_scalar!(
            r#"SELECT attempts FROM one_time_codes
                WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL"#,
            user,
            purpose.as_str(),
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    // --- issue ------------------------------------------------------------

    #[sqlx::test]
    async fn issue_stores_the_hmac_not_the_code(pool: PgPool) {
        let user = seed_user(&pool).await;
        let code = issue(&pool, user, CodePurpose::EmailVerification, Utc::now()).await;

        assert!(is_well_formed(&code));

        let stored = sqlx::query_scalar!(
            r#"SELECT code_hmac FROM one_time_codes WHERE user_id = $1"#,
            user,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            stored,
            compute_hmac(&key(), user, CodePurpose::EmailVerification, &code).to_vec()
        );
        assert_ne!(stored, code.as_bytes().to_vec());
    }

    #[sqlx::test]
    async fn issue_within_the_cooldown_is_refused_and_keeps_the_first_code(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let first = issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        let mut tx = pool.begin().await.unwrap();
        let outcome = issue_code(
            &mut *tx,
            &key(),
            user,
            CodePurpose::EmailVerification,
            t0 + Duration::seconds(10),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        match outcome {
            IssueOutcome::CooldownActive {
                retry_after_seconds,
            } => {
                assert!((1..=RESEND_COOLDOWN_SECONDS).contains(&retry_after_seconds));
            }
            other => panic!("expected CooldownActive, got {other:?}"),
        }

        assert_eq!(
            live_count(&pool, user, CodePurpose::EmailVerification).await,
            1
        );
        assert_eq!(
            verify(
                &pool,
                user,
                CodePurpose::EmailVerification,
                &first,
                t0 + Duration::seconds(11)
            )
            .await,
            VerifyCodeOutcome::Verified,
            "the first code must still work"
        );
    }

    #[sqlx::test]
    async fn issue_after_the_cooldown_replaces_the_old_code(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        issue(&pool, user, CodePurpose::EmailVerification, t0).await;
        let later = t0 + Duration::seconds(RESEND_COOLDOWN_SECONDS + 1);
        let second = issue(&pool, user, CodePurpose::EmailVerification, later).await;

        assert_eq!(
            live_count(&pool, user, CodePurpose::EmailVerification).await,
            1
        );

        let total = sqlx::query!(
            r#"SELECT COUNT(*) AS "count!" FROM one_time_codes WHERE user_id = $1"#,
            user,
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .count;
        assert_eq!(total, 2, "the old row is kept, consumed");

        assert_eq!(
            verify(&pool, user, CodePurpose::EmailVerification, &second, later).await,
            VerifyCodeOutcome::Verified
        );
    }

    #[sqlx::test]
    async fn concurrent_issues_give_one_code_and_one_cooldown(pool: PgPool) {
        let user = seed_user(&pool).await;
        let now = Utc::now();

        let one = async {
            let mut tx = pool.begin().await.unwrap();
            let out = issue_code(&mut *tx, &key(), user, CodePurpose::PasswordReset, now)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            out
        };
        let two = async {
            let mut tx = pool.begin().await.unwrap();
            let out = issue_code(&mut *tx, &key(), user, CodePurpose::PasswordReset, now)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            out
        };
        let (a, b) = tokio::join!(one, two);

        let issued = [&a, &b]
            .iter()
            .filter(|o| matches!(o, IssueOutcome::Issued { .. }))
            .count();
        let cooled = [&a, &b]
            .iter()
            .filter(|o| matches!(o, IssueOutcome::CooldownActive { .. }))
            .count();
        assert_eq!((issued, cooled), (1, 1), "got {a:?} and {b:?}");
        assert_eq!(live_count(&pool, user, CodePurpose::PasswordReset).await, 1);
    }

    // --- verify -----------------------------------------------------------

    #[sqlx::test]
    async fn correct_code_verifies_once(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        assert_eq!(
            verify(&pool, user, CodePurpose::EmailVerification, &code, t0).await,
            VerifyCodeOutcome::Verified
        );
        assert_eq!(
            verify(&pool, user, CodePurpose::EmailVerification, &code, t0).await,
            VerifyCodeOutcome::NoActiveCode,
            "a code is single use"
        );
    }

    #[sqlx::test]
    async fn wrong_code_counts_an_attempt(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        assert_eq!(
            verify(
                &pool,
                user,
                CodePurpose::EmailVerification,
                wrong_code(&code),
                t0
            )
            .await,
            VerifyCodeOutcome::Wrong {
                attempts_left: MAX_ATTEMPTS - 1
            }
        );
        assert_eq!(
            attempts(&pool, user, CodePurpose::EmailVerification).await,
            1
        );

        assert_eq!(
            verify(&pool, user, CodePurpose::EmailVerification, &code, t0).await,
            VerifyCodeOutcome::Verified,
            "the right code still works after a wrong guess"
        );
    }

    #[sqlx::test]
    async fn too_many_wrong_attempts_lock_the_code_even_for_the_right_one(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, user, CodePurpose::PasswordReset, t0).await;

        for i in 1..=MAX_ATTEMPTS {
            assert_eq!(
                verify(
                    &pool,
                    user,
                    CodePurpose::PasswordReset,
                    wrong_code(&code),
                    t0
                )
                .await,
                VerifyCodeOutcome::Wrong {
                    attempts_left: MAX_ATTEMPTS - i
                }
            );
        }

        assert_eq!(
            verify(&pool, user, CodePurpose::PasswordReset, &code, t0).await,
            VerifyCodeOutcome::LockedOut
        );

        // A fresh code after the cooldown unlocks the flow.
        let later = t0 + Duration::seconds(RESEND_COOLDOWN_SECONDS + 1);
        let fresh = issue(&pool, user, CodePurpose::PasswordReset, later).await;
        assert_eq!(
            verify(&pool, user, CodePurpose::PasswordReset, &fresh, later).await,
            VerifyCodeOutcome::Verified
        );
    }

    #[sqlx::test]
    async fn expired_code_is_rejected_without_counting_an_attempt(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        let late = t0 + Duration::minutes(CODE_TTL_MINUTES + 1);
        assert_eq!(
            verify(&pool, user, CodePurpose::EmailVerification, &code, late).await,
            VerifyCodeOutcome::Expired
        );
        assert_eq!(
            attempts(&pool, user, CodePurpose::EmailVerification).await,
            0
        );
    }

    #[sqlx::test]
    async fn malformed_input_changes_nothing(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        for junk in ["", "12345", "1234567", "12ab56", " 12345"] {
            assert_eq!(
                verify(&pool, user, CodePurpose::EmailVerification, junk, t0).await,
                VerifyCodeOutcome::Malformed,
                "{junk:?}"
            );
        }
        assert_eq!(
            attempts(&pool, user, CodePurpose::EmailVerification).await,
            0
        );
    }

    #[sqlx::test]
    async fn no_code_issued_means_no_active_code(pool: PgPool) {
        let user = seed_user(&pool).await;
        assert_eq!(
            verify(
                &pool,
                user,
                CodePurpose::EmailVerification,
                "123456",
                Utc::now()
            )
            .await,
            VerifyCodeOutcome::NoActiveCode
        );
    }

    #[sqlx::test]
    async fn a_code_only_works_for_its_own_purpose(pool: PgPool) {
        let user = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, user, CodePurpose::EmailVerification, t0).await;

        assert_eq!(
            verify(&pool, user, CodePurpose::PasswordReset, &code, t0).await,
            VerifyCodeOutcome::NoActiveCode
        );
    }

    #[sqlx::test]
    async fn a_code_only_works_for_its_own_user(pool: PgPool) {
        let alice = seed_user(&pool).await;
        let bob = seed_user(&pool).await;
        let t0 = Utc::now();
        let code = issue(&pool, alice, CodePurpose::EmailVerification, t0).await;

        assert_eq!(
            verify(&pool, bob, CodePurpose::EmailVerification, &code, t0).await,
            VerifyCodeOutcome::NoActiveCode
        );
        assert_eq!(
            verify(&pool, alice, CodePurpose::EmailVerification, &code, t0).await,
            VerifyCodeOutcome::Verified
        );
    }

    // --- schema ties ------------------------------------------------------

    #[sqlx::test]
    async fn every_purpose_is_accepted_by_the_check_constraint(pool: PgPool) {
        let user = seed_user(&pool).await;
        for purpose in CodePurpose::ALL {
            issue(&pool, user, purpose, Utc::now()).await;
        }

        let bogus = sqlx::query(
            r#"INSERT INTO one_time_codes (id, user_id, purpose, code_hmac, expires_at)
               VALUES ($1, $2, 'bogus', $3, now() + interval '10 minutes')"#,
        )
        .bind(Uuid::now_v7())
        .bind(user)
        .bind(vec![0u8; 32])
        .execute(&pool)
        .await;
        assert!(bogus.is_err(), "the CHECK must reject unknown purposes");
    }
}
