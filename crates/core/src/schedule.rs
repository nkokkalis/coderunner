//! Trigger scheduling math: cron / interval cadences, and misfire
//! (catch-up-after-downtime) policy. Pure functions, no I/O — the only
//! external dependency is `croner` for cron parsing/next-occurrence and
//! `chrono-tz` for timezone-correct DST handling.

use chrono::{DateTime, Utc};
use croner::Cron;
use thiserror::Error;

use crate::domain::MisfirePolicy;

#[derive(Debug, Error)]
pub enum ScheduleError {
    #[error("invalid cron expression {expr:?}: {source}")]
    InvalidCron {
        expr: String,
        #[source]
        source: croner::errors::CronError,
    },
    #[error("unknown timezone {0:?}")]
    UnknownTimezone(String),
    #[error("no next occurrence found for cron {expr:?} after {after}")]
    NoNextOccurrence { expr: String, after: DateTime<Utc> },
    #[error("interval_ms must be positive, got {0}")]
    NonPositiveInterval(i64),
}

/// The cadence a trigger fires on, independent of storage representation.
#[derive(Debug, Clone)]
pub enum Cadence {
    Cron { expr: String, tz: chrono_tz::Tz },
    Interval { ms: i64 },
}

impl Cadence {
    pub fn cron(expr: &str, tz_name: &str) -> Result<Self, ScheduleError> {
        // Validate eagerly so bad expressions are rejected at trigger-creation
        // time (API layer), not silently at the next materializer tick.
        //
        // NB: `Cron::from_str` in croner 2.x never actually parses — it's a
        // trait impl that just calls `Cron::new` and always returns `Ok`.
        // The real validation happens in `.parse()`, which is what we call
        // here and in `next_after` below. Don't "simplify" this back to
        // `from_str` — it silently accepts garbage.
        Cron::new(expr)
            .parse()
            .map_err(|source| ScheduleError::InvalidCron {
                expr: expr.to_string(),
                source,
            })?;
        let tz: chrono_tz::Tz = tz_name
            .parse()
            .map_err(|_| ScheduleError::UnknownTimezone(tz_name.to_string()))?;
        Ok(Cadence::Cron {
            expr: expr.to_string(),
            tz,
        })
    }

    pub fn interval(ms: i64) -> Result<Self, ScheduleError> {
        if ms <= 0 {
            return Err(ScheduleError::NonPositiveInterval(ms));
        }
        Ok(Cadence::Interval { ms })
    }

    /// The first occurrence strictly after `after`.
    pub fn next_after(&self, after: DateTime<Utc>) -> Result<DateTime<Utc>, ScheduleError> {
        match self {
            Cadence::Cron { expr, tz } => {
                let cron =
                    Cron::new(expr)
                        .parse()
                        .map_err(|source| ScheduleError::InvalidCron {
                            expr: expr.clone(),
                            source,
                        })?;
                let local = after.with_timezone(tz);
                let next_local = cron.find_next_occurrence(&local, false).map_err(|_| {
                    ScheduleError::NoNextOccurrence {
                        expr: expr.clone(),
                        after,
                    }
                })?;
                Ok(next_local.with_timezone(&Utc))
            }
            Cadence::Interval { ms } => Ok(after + chrono::Duration::milliseconds(*ms)),
        }
    }
}

/// Result of resolving a due-but-possibly-overdue trigger against its
/// misfire policy: which occurrences to actually run, and where the
/// trigger's `next_run_at` should land afterward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MisfireResolution {
    /// `scheduled_for` timestamps to create runs for, oldest first.
    pub backfill: Vec<DateTime<Utc>>,
    pub next_run_at: DateTime<Utc>,
}

/// Enumerate cadence occurrences in `[from, until]`, inclusive of `from`,
/// capped at `cap` entries. `from` must itself be a valid occurrence (the
/// caller passes a trigger's stored `next_run_at`).
fn due_occurrences(
    cadence: &Cadence,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    cap: usize,
) -> Result<Vec<DateTime<Utc>>, ScheduleError> {
    let mut out = Vec::new();
    let mut cursor = from;
    loop {
        if out.len() >= cap || cursor > until {
            break;
        }
        out.push(cursor);
        cursor = cadence.next_after(cursor)?;
    }
    Ok(out)
}

/// Given a trigger whose `next_run_at` is due (<= `now`), decide which
/// occurrences to actually turn into runs per its misfire policy, and
/// compute the trigger's next `next_run_at`. Always resumes normal cadence
/// from `now` afterward — we never chase a backlog beyond `backfill_cap`.
///
/// Misfire policy only applies to a genuine *backlog* — two or more
/// occurrences piled up (the materializer went down for a while, or a
/// tick took longer than the cadence itself). A single due occurrence is
/// just a trigger firing on its normal schedule (every tick is "due" by
/// the time the materializer gets to it — that's what `next_run_at <=
/// now` means) and must always fire, regardless of policy: a `Skip`
/// trigger under healthy, on-time polling would otherwise never fire at
/// all, since by definition its `next_run_at` is always <= `now` by the
/// time anyone checks. Caught by an integration test where a trigger due
/// a few seconds ago (normal case, not a backlog) produced zero runs
/// under the default `Skip` policy.
pub fn resolve_misfire(
    cadence: &Cadence,
    policy: MisfirePolicy,
    next_run_at: DateTime<Utc>,
    now: DateTime<Utc>,
    backfill_cap: usize,
) -> Result<MisfireResolution, ScheduleError> {
    // +1 so we can tell "exactly one due" apart from "a real backlog"
    // even when backfill_cap is small (e.g. 1).
    let due = due_occurrences(cadence, next_run_at, now, backfill_cap.max(1) + 1)?;
    let backfill = if due.len() <= 1 {
        due
    } else {
        match policy {
            MisfirePolicy::Skip => Vec::new(),
            MisfirePolicy::BackfillOne => due.into_iter().take(1).collect(),
            MisfirePolicy::BackfillAll => due.into_iter().take(backfill_cap).collect(),
        }
    };
    let resumed_next = cadence.next_after(now)?;
    Ok(MisfireResolution {
        backfill,
        next_run_at: resumed_next,
    })
}

/// Idempotency key for a scheduled (cron/interval) run: stable per trigger
/// per tick, so a duplicate materializer pass (e.g. two nodes racing before
/// the row lock lands) is a harmless `ON CONFLICT DO NOTHING`.
pub fn scheduled_idempotency_key(trigger_id: uuid::Uuid, scheduled_for: DateTime<Utc>) -> String {
    format!("trigger:{trigger_id}:{}", scheduled_for.timestamp_micros())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    #[test]
    fn interval_next_after_is_exact() {
        let c = Cadence::interval(1_000).unwrap();
        let start = dt(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            c.next_after(start).unwrap(),
            start + chrono::Duration::milliseconds(1000)
        );
    }

    #[test]
    fn interval_rejects_non_positive() {
        assert!(Cadence::interval(0).is_err());
        assert!(Cadence::interval(-5).is_err());
    }

    #[test]
    fn cron_rejects_six_fields_by_default() {
        // Default parser is 5-field (no seconds); a 6-field expression must
        // be rejected rather than silently misparsed.
        assert!(matches!(
            Cadence::cron("0 * * * * *", "UTC"),
            Err(ScheduleError::InvalidCron { .. })
        ));
    }

    #[test]
    fn cron_every_minute_utc() {
        let c = Cadence::cron("* * * * *", "UTC").unwrap();
        let start = dt(2026, 6, 15, 12, 30, 0);
        let next = c.next_after(start).unwrap();
        assert_eq!(next, dt(2026, 6, 15, 12, 31, 0));
    }

    #[test]
    fn cron_rejects_garbage() {
        assert!(Cadence::cron("not a cron", "UTC").is_err());
    }

    #[test]
    fn cron_rejects_unknown_timezone() {
        assert!(matches!(
            Cadence::cron("* * * * *", "Mars/Olympus_Mons"),
            Err(ScheduleError::UnknownTimezone(_))
        ));
    }

    #[test]
    fn cron_dst_spring_forward_us_eastern_skips_missing_hour() {
        // 2026-03-08 02:00 America/New_York does not exist (springs to 03:00).
        // "0 2 * * *" (daily at 02:00 local) must not get stuck or panic.
        let c = Cadence::cron("0 2 * * *", "America/New_York").unwrap();
        let start = dt(2026, 3, 7, 12, 0, 0);
        let next = c.next_after(start).unwrap();
        // Either it lands on 03-08 02:00 (if the tz lib maps it forward) or
        // skips to 03-09 02:00 — either is a defensible, non-panicking
        // choice. The important property is monotonic forward progress.
        assert!(next > start);
        let next2 = c.next_after(next).unwrap();
        assert!(next2 > next);
    }

    #[test]
    fn cron_dst_fall_back_us_eastern_does_not_duplicate() {
        // 2026-11-01 01:30 America/New_York occurs twice (fall back at 02:00->01:00).
        let c = Cadence::cron("30 1 * * *", "America/New_York").unwrap();
        let start = dt(2026, 10, 31, 12, 0, 0);
        let first = c.next_after(start).unwrap();
        let second = c.next_after(first).unwrap();
        // Must advance by roughly a day, not fire twice for the ambiguous hour.
        assert!(second - first >= chrono::Duration::hours(23));
    }

    #[test]
    fn single_on_time_occurrence_always_fires_even_under_skip() {
        // This is the normal, healthy-polling case: next_run_at <= now by
        // a few seconds because that's what "due" means, not because
        // anything was missed. Regression test for a real bug: the first
        // version of resolve_misfire treated every due trigger as having
        // "missed" its occurrence, so a Skip-policy trigger (the default)
        // would never fire at all under normal operation.
        let c = Cadence::interval(60_000).unwrap();
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = next_run_at + chrono::Duration::seconds(5); // barely due, not a backlog
        for policy in [
            MisfirePolicy::Skip,
            MisfirePolicy::BackfillOne,
            MisfirePolicy::BackfillAll,
        ] {
            let r = resolve_misfire(&c, policy, next_run_at, now, 100).unwrap();
            assert_eq!(
                r.backfill,
                vec![next_run_at],
                "{policy:?} must still fire the single on-time occurrence"
            );
        }
    }

    #[test]
    fn two_due_occurrences_is_already_a_backlog_for_skip() {
        let c = Cadence::interval(60_000).unwrap();
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = dt(2026, 1, 1, 0, 1, 0); // exactly 2 due occurrences: :00 and :01
        let r = resolve_misfire(&c, MisfirePolicy::Skip, next_run_at, now, 100).unwrap();
        assert!(
            r.backfill.is_empty(),
            "2 due occurrences is a real backlog, Skip must drop both"
        );
    }

    #[test]
    fn misfire_skip_drops_backlog_and_resumes_from_now() {
        let c = Cadence::interval(60_000).unwrap(); // 1 min
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = dt(2026, 1, 1, 0, 10, 0); // 10 missed ticks
        let r = resolve_misfire(&c, MisfirePolicy::Skip, next_run_at, now, 100).unwrap();
        assert!(r.backfill.is_empty());
        assert_eq!(r.next_run_at, now + chrono::Duration::milliseconds(60_000));
    }

    #[test]
    fn misfire_backfill_one_runs_earliest_missed_only() {
        let c = Cadence::interval(60_000).unwrap();
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = dt(2026, 1, 1, 0, 10, 0);
        let r = resolve_misfire(&c, MisfirePolicy::BackfillOne, next_run_at, now, 100).unwrap();
        assert_eq!(r.backfill, vec![next_run_at]);
        assert_eq!(r.next_run_at, now + chrono::Duration::milliseconds(60_000));
    }

    #[test]
    fn misfire_backfill_all_caps_at_backfill_cap() {
        let c = Cadence::interval(60_000).unwrap();
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = dt(2026, 1, 1, 0, 10, 0); // 11 due occurrences (:00 through :10)
        let r = resolve_misfire(&c, MisfirePolicy::BackfillAll, next_run_at, now, 3).unwrap();
        assert_eq!(r.backfill.len(), 3);
        assert_eq!(
            r.backfill,
            vec![
                dt(2026, 1, 1, 0, 0, 0),
                dt(2026, 1, 1, 0, 1, 0),
                dt(2026, 1, 1, 0, 2, 0),
            ]
        );
    }

    #[test]
    fn misfire_backfill_all_under_cap_gets_everything() {
        let c = Cadence::interval(60_000).unwrap();
        let next_run_at = dt(2026, 1, 1, 0, 0, 0);
        let now = dt(2026, 1, 1, 0, 2, 0); // 3 due occurrences
        let r = resolve_misfire(&c, MisfirePolicy::BackfillAll, next_run_at, now, 100).unwrap();
        assert_eq!(r.backfill.len(), 3);
    }

    #[test]
    fn idempotency_key_is_stable_and_unique_per_tick() {
        let id = uuid::Uuid::nil();
        let a = scheduled_idempotency_key(id, dt(2026, 1, 1, 0, 0, 0));
        let b = scheduled_idempotency_key(id, dt(2026, 1, 1, 0, 0, 0));
        let c = scheduled_idempotency_key(id, dt(2026, 1, 1, 0, 1, 0));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
