//! Sign in with Google: find or create the account and link the identity.
//!
//! One transaction. The rules, in order:
//! 1. A Google email that is not verified is refused outright.
//! 2. A known Google subject signs in as the linked user. Matching is by
//!    subject, never by email, because emails change and can be reused.
//! 3. Unknown subject, unknown email: create a verified account with no password.
//! 4. Unknown subject, email of a VERIFIED account: link it. Both sides have
//!    proved they control the inbox.
//! 5. Unknown subject, email of an UNVERIFIED account: take it over. Nobody
//!    ever proved that address, and Google just did. The password (possibly an
//!    attacker's pre-registration), sessions and pending codes are wiped.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::CurrentUser;
use super::flows::normalize_email;
use super::google::GoogleIdentity;
use super::session::delete_all_sessions;
use crate::error::AppError;

const PROVIDER: &str = "google";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOutcome {
    /// The Google identity was already linked.
    SignedIn,
    /// A new account was created.
    Created,
    /// Linked to an existing verified account.
    Linked,
    /// Linked to an existing unverified account, which was taken over.
    TookOver,
}

pub struct GoogleLogin {
    pub user: CurrentUser,
    pub outcome: LinkOutcome,
}

pub async fn login_with_google(
    pool: &PgPool,
    identity: &GoogleIdentity,
    now: DateTime<Utc>,
) -> Result<GoogleLogin, AppError> {
    if !identity.email_verified {
        return Err(AppError::Unauthorized(
            "your Google email address is not verified".into(),
        ));
    }
    let email = normalize_email(&identity.email)
        .map_err(|_| AppError::Unauthorized("Google returned an unusable email address".into()))?;

    let mut tx = pool.begin().await?;

    // 2. A known Google identity.
    let known = sqlx::query!(
        r#"
        SELECT u.id, u.email, u.is_admin
          FROM oauth_identities o
          JOIN users u ON u.id = o.user_id
         WHERE o.provider = $1 AND o.provider_subject = $2
        "#,
        PROVIDER,
        identity.subject,
    )
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(u) = known {
        return Ok(GoogleLogin {
            user: CurrentUser {
                id: u.id,
                email: u.email,
                is_admin: u.is_admin,
            },
            outcome: LinkOutcome::SignedIn,
        });
    }

    // An existing account with this email, locked so nothing changes under us.
    let existing = sqlx::query!(
        r#"
        SELECT id, email, is_admin, email_verified_at
          FROM users
         WHERE email = $1
           FOR UPDATE
        "#,
        email,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let (user, outcome) = match existing {
        // 3. Brand new.
        None => {
            let id = Uuid::now_v7();
            let inserted = sqlx::query_scalar!(
                r#"
                INSERT INTO users (id, email, password_hash, is_admin, email_verified_at)
                VALUES ($1, $2, NULL, FALSE, $3)
                ON CONFLICT (email) DO NOTHING
                RETURNING id
                "#,
                id,
                email,
                now,
            )
            .fetch_optional(&mut *tx)
            .await?;
            if inserted.is_none() {
                // Someone created this email a moment ago. A retry will find it.
                return Err(AppError::Conflict("please try again".into()));
            }
            (
                CurrentUser {
                    id,
                    email: email.clone(),
                    is_admin: false,
                },
                LinkOutcome::Created,
            )
        }
        // 4. Verified account: link.
        Some(u) if u.email_verified_at.is_some() => {
            ensure_no_other_google_identity(&mut tx, u.id).await?;
            (
                CurrentUser {
                    id: u.id,
                    email: u.email,
                    is_admin: u.is_admin,
                },
                LinkOutcome::Linked,
            )
        }
        // 5. Unverified account: take over.
        Some(u) => {
            take_over(&mut tx, u.id, now).await?;
            (
                CurrentUser {
                    id: u.id,
                    email: u.email,
                    is_admin: u.is_admin,
                },
                LinkOutcome::TookOver,
            )
        }
    };

    insert_identity(&mut tx, user.id, &identity.subject, &email).await?;
    tx.commit().await?;

    Ok(GoogleLogin { user, outcome })
}

/// A user has at most one Google identity. If this email's account already
/// has one with a different subject, do not silently add a second.
async fn ensure_no_other_google_identity(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), AppError> {
    let linked = sqlx::query_scalar!(
        r#"SELECT 1 AS "one!" FROM oauth_identities WHERE user_id = $1 AND provider = $2"#,
        user_id,
        PROVIDER,
    )
    .fetch_optional(&mut *conn)
    .await?;

    match linked {
        Some(_) => Err(AppError::Conflict(
            "this account is already linked to a different Google account".into(),
        )),
        None => Ok(()),
    }
}

async fn take_over(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    sqlx::query!(
        r#"UPDATE users SET password_hash = NULL, email_verified_at = $2 WHERE id = $1"#,
        user_id,
        now,
    )
    .execute(&mut *conn)
    .await?;

    delete_all_sessions(&mut *conn, user_id).await?;

    sqlx::query!(
        r#"UPDATE one_time_codes SET consumed_at = $2 WHERE user_id = $1 AND consumed_at IS NULL"#,
        user_id,
        now,
    )
    .execute(&mut *conn)
    .await?;

    tracing::warn!(%user_id, "took over an unverified account for a verified Google sign-in");
    Ok(())
}

async fn insert_identity(
    conn: &mut PgConnection,
    user_id: Uuid,
    subject: &str,
    email: &str,
) -> Result<(), AppError> {
    let rows = sqlx::query!(
        r#"
        INSERT INTO oauth_identities (id, user_id, provider, provider_subject, email)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT DO NOTHING
        "#,
        Uuid::now_v7(),
        user_id,
        PROVIDER,
        subject,
        email,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if rows != 1 {
        return Err(AppError::Conflict("please try again".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::code_service::issue_code;
    use crate::auth::codes::{CODE_KEY_LEN, CodeKey, CodePurpose};
    use crate::auth::session::{create_session, find_user_by_session};

    fn identity(sub: &str, email: &str, verified: bool) -> GoogleIdentity {
        GoogleIdentity {
            subject: sub.into(),
            email: email.into(),
            email_verified: verified,
        }
    }

    async fn seed_user(pool: &PgPool, email: &str, verified: bool) -> Uuid {
        let id = Uuid::now_v7();
        let verified_at: Option<DateTime<Utc>> = verified.then(Utc::now);
        sqlx::query!(
            r#"INSERT INTO users (id, email, password_hash, email_verified_at)
               VALUES ($1, $2, 'old-hash', $3)"#,
            id,
            email,
            verified_at,
        )
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn count_users(pool: &PgPool) -> i64 {
        sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM users"#)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn count_identities(pool: &PgPool) -> i64 {
        sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM oauth_identities"#)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn password_hash(pool: &PgPool, id: Uuid) -> Option<String> {
        sqlx::query_scalar!(r#"SELECT password_hash FROM users WHERE id = $1"#, id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn is_verified(pool: &PgPool, id: Uuid) -> bool {
        sqlx::query_scalar!(
            r#"SELECT email_verified_at IS NOT NULL AS "v!" FROM users WHERE id = $1"#,
            id,
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn a_new_google_user_is_created_verified_and_without_a_password(pool: PgPool) {
        let out = login_with_google(
            &pool,
            &identity("sub-1", "New@Example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(out.outcome, LinkOutcome::Created);
        assert_eq!(out.user.email, "new@example.com");
        assert!(!out.user.is_admin);
        assert_eq!(password_hash(&pool, out.user.id).await, None);
        assert!(is_verified(&pool, out.user.id).await);
        assert_eq!(count_identities(&pool).await, 1);
    }

    #[sqlx::test]
    async fn the_same_google_account_signs_in_again_as_the_same_user(pool: PgPool) {
        let first = login_with_google(&pool, &identity("sub-1", "a@example.com", true), Utc::now())
            .await
            .unwrap();
        let second =
            login_with_google(&pool, &identity("sub-1", "a@example.com", true), Utc::now())
                .await
                .unwrap();

        assert_eq!(second.outcome, LinkOutcome::SignedIn);
        assert_eq!(first.user.id, second.user.id);
        assert_eq!(count_users(&pool).await, 1);
        assert_eq!(count_identities(&pool).await, 1);
    }

    #[sqlx::test]
    async fn matching_is_by_subject_even_when_the_google_email_changes(pool: PgPool) {
        let first = login_with_google(
            &pool,
            &identity("sub-1", "old@example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();
        let second = login_with_google(
            &pool,
            &identity("sub-1", "new@example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(second.outcome, LinkOutcome::SignedIn);
        assert_eq!(first.user.id, second.user.id);
        assert_eq!(
            second.user.email, "old@example.com",
            "the account email is not rewritten"
        );
        assert_eq!(count_users(&pool).await, 1);
    }

    #[sqlx::test]
    async fn a_verified_password_account_is_linked_and_left_alone(pool: PgPool) {
        let uid = seed_user(&pool, "bob@example.com", true).await;
        let token = create_session(&pool, uid).await.unwrap();

        let out = login_with_google(
            &pool,
            &identity("sub-1", "Bob@Example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(out.outcome, LinkOutcome::Linked);
        assert_eq!(out.user.id, uid);
        assert_eq!(password_hash(&pool, uid).await.as_deref(), Some("old-hash"));
        assert!(find_user_by_session(&pool, &token).await.unwrap().is_some());
        assert_eq!(count_identities(&pool).await, 1);
    }

    #[sqlx::test]
    async fn an_unverified_account_is_taken_over(pool: PgPool) {
        let uid = seed_user(&pool, "victim@example.com", false).await;
        let token = create_session(&pool, uid).await.unwrap();

        let key = CodeKey::new(&[1; CODE_KEY_LEN]).unwrap();
        let mut tx = pool.begin().await.unwrap();
        issue_code(
            &mut *tx,
            &key,
            uid,
            CodePurpose::EmailVerification,
            Utc::now(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let out = login_with_google(
            &pool,
            &identity("sub-1", "victim@example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(out.outcome, LinkOutcome::TookOver);
        assert_eq!(out.user.id, uid, "the same account is reused");
        assert_eq!(
            password_hash(&pool, uid).await,
            None,
            "the pre-registered password is gone"
        );
        assert!(is_verified(&pool, uid).await);
        assert!(find_user_by_session(&pool, &token).await.unwrap().is_none());
        let live_codes = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "n!" FROM one_time_codes WHERE user_id = $1 AND consumed_at IS NULL"#,
            uid,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live_codes, 0, "pending codes are consumed");
    }

    #[sqlx::test]
    async fn an_unverified_google_email_is_refused_and_creates_nothing(pool: PgPool) {
        let result = login_with_google(
            &pool,
            &identity("sub-1", "x@example.com", false),
            Utc::now(),
        )
        .await;

        assert!(matches!(result, Err(AppError::Unauthorized(_))));
        assert_eq!(count_users(&pool).await, 0);
        assert_eq!(count_identities(&pool).await, 0);
    }

    #[sqlx::test]
    async fn an_unusable_google_email_is_refused(pool: PgPool) {
        let result =
            login_with_google(&pool, &identity("sub-1", "not-an-email", true), Utc::now()).await;
        assert!(matches!(result, Err(AppError::Unauthorized(_))));
    }

    #[sqlx::test]
    async fn a_second_google_account_cannot_attach_to_the_same_user(pool: PgPool) {
        seed_user(&pool, "bob@example.com", true).await;
        login_with_google(
            &pool,
            &identity("sub-A", "bob@example.com", true),
            Utc::now(),
        )
        .await
        .unwrap();

        let result = login_with_google(
            &pool,
            &identity("sub-B", "bob@example.com", true),
            Utc::now(),
        )
        .await;

        assert!(matches!(result, Err(AppError::Conflict(_))));
        assert_eq!(count_identities(&pool).await, 1);
    }
}
