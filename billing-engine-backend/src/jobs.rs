use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{auth::rate_limit, error::AppError, state::AppState, webhooks::process_event};

pub const PURGE_RATE_LIMITS: &str = "purge_rate_limits";
pub const PROCESS_WEBHOOK: &str = "process_webhook";

const MAX_ATTEMPTS: i32 = 10;
const STUCK_AFTER_MINUTES: i64 = 5;
/// Must stay well below STUCK_AFTER_MINUTES.
const JOB_TIMEOUT: Duration = Duration::from_secs(120);

struct Job {
    id: Uuid,
    kind: String,
    payload: String,
    attempts: i32,
}

/// Takes a connection so a job can be saved in the caller's transaction.
pub async fn enqueue(
    conn: &mut PgConnection,
    kind: &str,
    payload: &str,
    run_at: DateTime<Utc>,
) -> Result<(), AppError> {
    sqlx::query!(
        "INSERT INTO jobs (id, kind, payload, run_at) VALUES ($1, $2, $3, $4)",
        Uuid::now_v7(),
        kind,
        payload,
        run_at,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Stage 1. One statement, so no lock is held while the job runs.
async fn claim(pool: &PgPool, now: DateTime<Utc>) -> Result<Option<Job>, AppError> {
    let job = sqlx::query_as!(
        Job,
        r#"
        UPDATE jobs
           SET status = 'running', locked_at = $1, attempts = attempts + 1
         WHERE id = (
               SELECT id FROM jobs
                WHERE status = 'queued' AND run_at <= $1
                ORDER BY run_at
                  FOR UPDATE SKIP LOCKED
                LIMIT 1)
        RETURNING id, kind, payload, attempts
        "#,
        now,
    )
    .fetch_optional(pool)
    .await?;
    Ok(job)
}

/// Stage 2.
async fn execute(state: &AppState, job: &Job) -> Result<(), AppError> {
    match job.kind.as_str() {
        PURGE_RATE_LIMITS => {
            rate_limit::purge_expired(&state.db, Utc::now()).await?;
            Ok(())
        }
        PROCESS_WEBHOOK => {
            let id = job
                .payload
                .parse()
                .map_err(|_| AppError::Internal("bad webhook job payload".into()))?;
            process_event(state, id).await
        }
        other => Err(AppError::Internal(format!(
            "unknown job kind {other} (payload {})",
            job.payload
        ))),
    }
}

/// Stage 3, success. The attempts check stops a slow, replaced worker
/// from acknowledging a newer run.
async fn complete(pool: &PgPool, job: &Job) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE jobs SET status = 'done', locked_at = NULL
          WHERE id = $1 AND status = 'running' AND attempts = $2",
        job.id,
        job.attempts,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// 30s, 1m, 2m, 4m...
fn backoff(attempts: i32) -> TimeDelta {
    TimeDelta::seconds(30 * (1 << (attempts - 1).clamp(0, 10)))
}

/// Stage 3, failure.
async fn fail(pool: &PgPool, job: &Job, error: &str, now: DateTime<Utc>) -> Result<(), AppError> {
    let status = if job.attempts >= MAX_ATTEMPTS {
        "dead"
    } else {
        "queued"
    };
    sqlx::query!(
        "UPDATE jobs SET status = $3, run_at = $4, last_error = $5, locked_at = NULL
          WHERE id = $1 AND status = 'running' AND attempts = $2",
        job.id,
        job.attempts,
        status,
        now + backoff(job.attempts),
        error,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Jobs left `running` by a crashed worker go back in the queue.
async fn requeue_stuck(pool: &PgPool, now: DateTime<Utc>) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE jobs
            SET status = CASE WHEN attempts >= $2 THEN 'dead' ELSE 'queued' END,
                locked_at = NULL
          WHERE status = 'running' AND locked_at < $1",
        now - TimeDelta::minutes(STUCK_AFTER_MINUTES),
        MAX_ATTEMPTS,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Returns false when there was nothing to do.
async fn run_once(state: &AppState) -> Result<bool, AppError> {
    requeue_stuck(&state.db, Utc::now()).await?;

    let Some(job) = claim(&state.db, Utc::now()).await? else {
        return Ok(false);
    };

    let result = match tokio::time::timeout(JOB_TIMEOUT, execute(state, &job)).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err("timed out".to_string()),
    };

    match result {
        Ok(()) => complete(&state.db, &job).await?,
        Err(error) => {
            tracing::warn!(job_id = %job.id, kind = %job.kind, %error, "job failed");
            fail(&state.db, &job, &error, Utc::now()).await?;
        }
    }
    Ok(true)
}

pub async fn worker(state: AppState) {
    loop {
        match run_once(&state).await {
            Ok(true) => {}
            Ok(false) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(err) => {
                tracing::error!(?err, "job worker error");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn add_job(pool: &PgPool, now: DateTime<Utc>) {
        let mut conn = pool.acquire().await.unwrap();
        enqueue(&mut conn, PURGE_RATE_LIMITS, "", now)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn a_claimed_job_cannot_be_claimed_again(pool: PgPool) {
        let now = Utc::now();
        add_job(&pool, now).await;

        assert!(claim(&pool, now).await.unwrap().is_some());
        assert!(claim(&pool, now).await.unwrap().is_none());
    }

    #[sqlx::test]
    async fn a_job_that_keeps_failing_ends_up_dead(pool: PgPool) {
        let mut now = Utc::now();
        add_job(&pool, now).await;

        for _ in 0..MAX_ATTEMPTS {
            let job = claim(&pool, now).await.unwrap().expect("due again");
            fail(&pool, &job, "boom", now).await.unwrap();
            now += TimeDelta::days(1);
        }

        let status = sqlx::query_scalar!("SELECT status FROM jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "dead");
    }
}
