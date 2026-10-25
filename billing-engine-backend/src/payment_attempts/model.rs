use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Type;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PaymentAttempt {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub reference: String,
    pub amount: i64,
    pub currency: String,
    pub status: PaymentStatus,
    pub authorization_url: Option<String>,
    pub access_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Pending,
    Success,
    Failed,
    Unknown,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    pub fn can_transition_to(&self, next: PaymentStatus) -> bool {
        use PaymentStatus::*;
        matches!(
            (self, next),
            (Pending, Success)
                | (Pending, Failed)
                | (Pending, Unknown)
                | (Unknown, Success)
                | (Unknown, Failed)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::PaymentStatus;

    #[test]
    fn serde_and_as_str_agree_and_match_migration_check() {
        let allowed = ["pending", "success", "failed", "unknown"];
        for status in [
            PaymentStatus::Pending,
            PaymentStatus::Success,
            PaymentStatus::Failed,
            PaymentStatus::Unknown,
        ] {
            let json = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(json, format!("\"{}\"", status.as_str()));
            assert!(allowed.contains(&status.as_str()), "{status:?} not in CHECK");
        }
    }

    #[test]
    fn transitions_are_as_designed() {
        use PaymentStatus::*;

        assert!(Pending.can_transition_to(Success));
        assert!(Pending.can_transition_to(Failed));
        assert!(Pending.can_transition_to(Unknown));

        assert!(Unknown.can_transition_to(Success));
        assert!(Unknown.can_transition_to(Failed));
        assert!(!Unknown.can_transition_to(Unknown));

        for terminal in [Success, Failed] {
            for next in [Pending, Success, Failed, Unknown] {
                assert!(!terminal.can_transition_to(next));
            }
        }

        for from in [Pending, Unknown, Success, Failed] {
            assert!(!from.can_transition_to(Pending));
        }
    }
}