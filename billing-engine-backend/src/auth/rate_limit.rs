//! Rate limiting for the auth endpoints: fixed windows counted in Postgres.
//!
//! Two counters per request: one per client IP, one per email. The email
//! counter is the important one. It stops password guessing and inbox flooding
//! aimed at one person, and it answers the same whether or not the account
//! exists, so it leaks nothing. Counters live in the database, so they survive
//! restarts and are shared by every server instance.
//!
//! Known tradeoffs: a fixed window allows up to twice the limit across a window
//! boundary, and anyone can burn a victim's per-email login allowance for the
//! rest of the window. Both are acceptable for V1; the windows are short.

use std::net::{IpAddr, Ipv6Addr};

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Login,
    Signup,
    VerifyEmail,
    ResendVerification,
    ForgotPassword,
    ResetPassword,
    GoogleLogin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub max: i32,
    pub window_secs: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub per_ip: Limit,
    pub per_email: Limit,
}

const TEN_MINUTES: i64 = 10 * 60;
const ONE_HOUR: i64 = 60 * 60;

impl Action {
    pub const ALL: [Action; 7] = [
        Action::Login,
        Action::Signup,
        Action::VerifyEmail,
        Action::ResendVerification,
        Action::ForgotPassword,
        Action::ResetPassword,
        Action::GoogleLogin,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Action::Login => "login",
            Action::Signup => "signup",
            Action::VerifyEmail => "verify_email",
            Action::ResendVerification => "resend_verification",
            Action::ForgotPassword => "forgot_password",
            Action::ResetPassword => "reset_password",
            Action::GoogleLogin => "google_login",
        }
    }

    /// No wildcard arm: a new action must get a policy before this compiles.
    pub fn policy(&self) -> Policy {
        let limit = |max, window_secs| Limit { max, window_secs };
        match self {
            Action::Login => Policy {
                per_ip: limit(20, TEN_MINUTES),
                per_email: limit(8, TEN_MINUTES),
            },
            // Signup, resend and forgot each send an email, so the per-email
            // limit is what protects someone's inbox.
            Action::Signup => Policy {
                per_ip: limit(10, ONE_HOUR),
                per_email: limit(3, ONE_HOUR),
            },
            Action::VerifyEmail => Policy {
                per_ip: limit(30, TEN_MINUTES),
                per_email: limit(10, TEN_MINUTES),
            },
            Action::ResendVerification => Policy {
                per_ip: limit(10, ONE_HOUR),
                per_email: limit(5, ONE_HOUR),
            },
            Action::ForgotPassword => Policy {
                per_ip: limit(10, ONE_HOUR),
                per_email: limit(3, ONE_HOUR),
            },
            Action::ResetPassword => Policy {
                per_ip: limit(20, ONE_HOUR),
                per_email: limit(10, ONE_HOUR),
            },
            Action::GoogleLogin => Policy {
                per_ip: limit(30, TEN_MINUTES),
                per_email: limit(10, TEN_MINUTES),
            },
        }
    }
}

/// Count this request against the IP and email limits. Returns
/// `TooManyRequests` if either is exceeded. Both counters are always updated,
/// so one exceeded limit does not hide the other's count.
///
/// Call this BEFORE any expensive work (password hashing, database lookups).
/// A missing identifier (no client IP available) skips that counter.
pub async fn check(
    pool: &PgPool,
    action: Action,
    ip: Option<IpAddr>,
    email: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    let policy = action.policy();
    let mut retry_after: Option<i64> = None;

    match ip {
        Some(ip) => {
            let key = key_hash(action, "ip", &ip_bucket(ip));
            if let Some(secs) = hit(pool, &key, policy.per_ip, now).await? {
                retry_after = retry_after.max(Some(secs));
            }
        }
        None => tracing::debug!(
            action = action.name(),
            "no client IP; skipping the IP limit"
        ),
    }

    if let Some(email) = email {
        let key = key_hash(action, "email", email);
        if let Some(secs) = hit(pool, &key, policy.per_email, now).await? {
            retry_after = retry_after.max(Some(secs));
        }
    }

    match retry_after {
        Some(secs) => Err(AppError::TooManyRequests(format!(
            "too many requests; try again in {secs} seconds"
        ))),
        None => Ok(()),
    }
}

/// Delete windows that can no longer matter (the longest window is an hour).
pub async fn purge_expired(pool: &PgPool, now: DateTime<Utc>) -> Result<u64, AppError> {
    let result = sqlx::query!(
        r#"DELETE FROM rate_limits WHERE window_start < $1"#,
        now - Duration::days(1),
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// One atomic increment. `Some(seconds)` means over the limit, with the time
/// until the window ends.
async fn hit(
    pool: &PgPool,
    key: &str,
    limit: Limit,
    now: DateTime<Utc>,
) -> Result<Option<i64>, AppError> {
    let start = window_start(now, limit.window_secs);

    let count = sqlx::query_scalar!(
        r#"
        INSERT INTO rate_limits (key, window_start, count)
        VALUES ($1, $2, 1)
        ON CONFLICT (key, window_start)
        DO UPDATE SET count = rate_limits.count + 1
        RETURNING count AS "count!"
        "#,
        key,
        start,
    )
    .fetch_one(pool)
    .await?;

    if count > limit.max {
        let end = start + Duration::seconds(limit.window_secs);
        Ok(Some((end - now).num_seconds().max(1)))
    } else {
        Ok(None)
    }
}

/// Start of the fixed window containing `now`.
fn window_start(now: DateTime<Utc>, window_secs: i64) -> DateTime<Utc> {
    let ts = now.timestamp();
    DateTime::from_timestamp(ts - ts.rem_euclid(window_secs), 0)
        .expect("a timestamp rounded down stays in range")
}

/// IPv4 addresses are used as they are. IPv6 addresses are grouped by /64,
/// because one subscriber usually controls a whole /64 and could otherwise
/// rotate through billions of addresses.
fn ip_bucket(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// Hashed so no address is stored and keys have a fixed length.
fn key_hash(action: Action, kind: &str, identifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(action.name().as_bytes());
    hasher.update([0u8]);
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    hasher.update(identifier.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    async fn rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar!(r#"SELECT COUNT(*) AS "n!" FROM rate_limits"#)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    // --- pure -----------------------------------------------------------------

    #[test]
    fn every_policy_is_sane() {
        for action in Action::ALL {
            let p = action.policy();
            for l in [p.per_ip, p.per_email] {
                assert!(l.max > 0 && l.window_secs > 0, "{action:?}");
            }
            assert!(
                p.per_email.max <= p.per_ip.max,
                "{action:?}: one email should never get more than a whole IP"
            );
        }
    }

    #[test]
    fn windows_align_to_their_length() {
        let now = DateTime::from_timestamp(1_000_000_123, 0).unwrap();
        let start = window_start(now, 600);
        assert_eq!(start.timestamp() % 600, 0);
        assert!(start <= now && now - start < Duration::seconds(600));
        assert_eq!(window_start(start, 600), start);
    }

    #[test]
    fn ipv6_is_grouped_by_slash_64() {
        assert_eq!(
            ip_bucket(ip("2001:db8:1:2:aaaa::1")),
            ip_bucket(ip("2001:db8:1:2:bbbb::9"))
        );
        assert_ne!(
            ip_bucket(ip("2001:db8:1:2::1")),
            ip_bucket(ip("2001:db8:1:3::1"))
        );
    }

    #[test]
    fn ipv4_and_mapped_ipv4_share_a_bucket() {
        assert_eq!(ip_bucket(ip("203.0.113.7")), "203.0.113.7");
        assert_eq!(ip_bucket(ip("::ffff:203.0.113.7")), "203.0.113.7");
    }

    #[test]
    fn keys_depend_on_every_part_and_hide_the_input() {
        let a = key_hash(Action::Login, "email", "bob@example.com");
        assert_eq!(a.len(), 64);
        assert!(!a.contains("bob"));
        assert_ne!(a, key_hash(Action::Signup, "email", "bob@example.com"));
        assert_ne!(a, key_hash(Action::Login, "ip", "bob@example.com"));
        assert_ne!(a, key_hash(Action::Login, "email", "bob2@example.com"));
    }

    // --- database ---------------------------------------------------------------

    #[sqlx::test]
    async fn requests_pass_up_to_the_limit_then_are_refused(pool: PgPool) {
        let now = Utc::now();
        let max = Action::ForgotPassword.policy().per_email.max;

        for i in 0..max {
            check(
                &pool,
                Action::ForgotPassword,
                None,
                Some("a@example.com"),
                now,
            )
            .await
            .unwrap_or_else(|e| panic!("request {i} should pass: {e:?}"));
        }

        let err = check(
            &pool,
            Action::ForgotPassword,
            None,
            Some("a@example.com"),
            now,
        )
        .await
        .unwrap_err();
        match err {
            AppError::TooManyRequests(msg) => assert!(msg.contains("try again in"), "{msg}"),
            other => panic!("expected TooManyRequests, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn different_emails_have_separate_allowances(pool: PgPool) {
        let now = Utc::now();
        let max = Action::ForgotPassword.policy().per_email.max;
        for _ in 0..=max {
            let _ = check(
                &pool,
                Action::ForgotPassword,
                None,
                Some("a@example.com"),
                now,
            )
            .await;
        }

        check(
            &pool,
            Action::ForgotPassword,
            None,
            Some("b@example.com"),
            now,
        )
        .await
        .expect("another email is unaffected");
    }

    #[sqlx::test]
    async fn actions_are_counted_separately(pool: PgPool) {
        let now = Utc::now();
        let max = Action::ForgotPassword.policy().per_email.max;
        for _ in 0..=max {
            let _ = check(
                &pool,
                Action::ForgotPassword,
                None,
                Some("a@example.com"),
                now,
            )
            .await;
        }

        check(&pool, Action::Login, None, Some("a@example.com"), now)
            .await
            .expect("login has its own counter");
    }

    #[sqlx::test]
    async fn the_ip_limit_applies_across_different_emails(pool: PgPool) {
        let now = Utc::now();
        let addr = ip("203.0.113.7");
        let max = Action::ForgotPassword.policy().per_ip.max;

        for i in 0..max {
            check(
                &pool,
                Action::ForgotPassword,
                Some(addr),
                Some(&format!("u{i}@example.com")),
                now,
            )
            .await
            .unwrap_or_else(|e| panic!("request {i} should pass: {e:?}"));
        }

        let err = check(
            &pool,
            Action::ForgotPassword,
            Some(addr),
            Some("fresh@example.com"),
            now,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::TooManyRequests(_)));
    }

    #[sqlx::test]
    async fn a_new_window_starts_fresh(pool: PgPool) {
        let now = Utc::now();
        let policy = Action::ForgotPassword.policy();
        for _ in 0..=policy.per_email.max {
            let _ = check(
                &pool,
                Action::ForgotPassword,
                None,
                Some("a@example.com"),
                now,
            )
            .await;
        }

        let next_window = now + Duration::seconds(policy.per_email.window_secs);
        check(
            &pool,
            Action::ForgotPassword,
            None,
            Some("a@example.com"),
            next_window,
        )
        .await
        .expect("the allowance resets with the window");
    }

    #[sqlx::test]
    async fn no_identifiers_means_nothing_is_counted(pool: PgPool) {
        check(&pool, Action::Login, None, None, Utc::now())
            .await
            .unwrap();
        assert_eq!(rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn purge_removes_only_old_windows(pool: PgPool) {
        let now = Utc::now();
        check(
            &pool,
            Action::Login,
            None,
            Some("old@example.com"),
            now - Duration::days(2),
        )
        .await
        .unwrap();
        check(&pool, Action::Login, None, Some("new@example.com"), now)
            .await
            .unwrap();
        assert_eq!(rows(&pool).await, 2);

        let removed = purge_expired(&pool, now).await.unwrap();

        assert_eq!(removed, 1);
        assert_eq!(rows(&pool).await, 1);
    }
}
