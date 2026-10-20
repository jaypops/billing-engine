use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Pending,
    Trialing,
    Active,
    Canceled,
    PastDue,
}

impl SubscriptionStatus {
    pub fn can_transition_to(self, next: Self) -> bool {
        use SubscriptionStatus::*;
        matches!(
            (self, next),
            (Pending, Active)
                | (Pending, Trialing)
                | (Pending, Canceled)
                | (Trialing, Active)
                | (Trialing, PastDue)
                | (Trialing, Canceled)
                | (Active, PastDue)
                | (Active, Canceled)
                | (PastDue, Active)
                | (PastDue, Canceled)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SubscriptionStatus::*;

    const ALL: [SubscriptionStatus; 5] = [Pending, Trialing, Active, Canceled, PastDue];

    const ALLOWED: [(SubscriptionStatus, SubscriptionStatus); 10] = [
        (Pending, Active),
        (Pending, Trialing),
        (Pending, Canceled),
        (Trialing, Active),
        (Trialing, PastDue),
        (Trialing, Canceled),
        (Active, PastDue),
        (Active, Canceled),
        (PastDue, Active),
        (PastDue, Canceled),
    ];

    #[test]
    fn transition_table_matches_spec() {
        for from in ALL {
            for to in ALL {
                let expected = ALLOWED.contains(&(from, to));
                assert_eq!(from.can_transition_to(to), expected, "{from:?} -> {to:?}");
            }
        }
    }

    #[test]
    fn canceled_is_terminal() {
        for to in ALL {
            assert!(
                !Canceled.can_transition_to(to),
                "Canceled -> {to:?} should not be allowed"
            );
        }
    }

    #[test]
    fn same_state_is_not_a_transition() {
        for state in ALL {
            assert!(
                !state.can_transition_to(state),
                "{state:?} -> itself should not be a transition"
            );
        }
    }

    #[test]
    fn past_due_serialises_as_snake_case() {
        let json = serde_json::to_string(&SubscriptionStatus::PastDue).unwrap();
        assert_eq!(json, "\"past_due\"");
    }
}
