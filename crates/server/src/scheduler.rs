//! Three independent loops, all coordinating purely through Postgres row
//! locks (`FOR UPDATE SKIP LOCKED`, already in `storage.rs`) — no leader
//! election, so this runs identically whether it's one node or twenty.
//!
//! - **materializer**: turns a due cron/interval trigger into one or more
//!   `pending` runs (per its misfire policy) and advances `next_run_at`.
//! - **dispatcher**: leases `pending` runs and hands them to the
//!   `Supervisor`, persisting logs and the final outcome.
//! - **reaper**: requeues runs whose lease expired (their node died
//!   mid-run) back to `pending`, or to `dead` past `max_attempts`.
//!
//! Each is split into a `*_tick` function (one pass, directly testable
//! against a real Postgres) and a `run_*_loop` wrapper (`main.rs`'s
//! concern — sleep, repeat, never unit-tested directly since there's
//! nothing to assert about a sleep).

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use coderunner_core::schedule::{scheduled_idempotency_key, Cadence};
use coderunner_core::{RunStatus, TriggerKind};

use crate::broker::Broker;
use crate::storage::{PgStore, StoreError};
use crate::supervisor::{RunObserver, RunRequest, Supervisor};

#[derive(Clone)]
pub struct SchedulerConfig {
    pub node_id: String,
    pub materializer_batch: i64,
    pub misfire_backfill_cap: usize,
    pub dispatcher_batch: i64,
    pub lease_seconds: i64,
    pub reaper_batch: i64,
}

/// Persists log lines as the run streams them, rather than buffering
/// everything until the run finishes — a long-running script's logs stay
/// visible via `GET /v1/runs/{id}/logs` while it's still in flight.
struct StoringObserver {
    store: PgStore,
    run_id: coderunner_core::RunId,
}
impl RunObserver for StoringObserver {
    fn on_log(&mut self, level: coderunner_proto::LogLevel, message: &str) {
        let store = self.store.clone();
        let run_id = self.run_id;
        let level_str = match level {
            coderunner_proto::LogLevel::Info => "info",
            coderunner_proto::LogLevel::Warn => "warn",
            coderunner_proto::LogLevel::Error => "error",
        };
        let message = message.to_string();
        // Fire-and-forget: a dropped log line must never block or fail a
        // run. Ordering (best-effort via seq = max+1 in storage.rs) can
        // race under concurrent appends for the same run, which doesn't
        // happen today (one worker per run) but is worth remembering if
        // that ever changes.
        tokio::spawn(async move {
            let _ = store.append_run_log(run_id, level_str, &message).await;
        });
    }
}

fn cadence_for(trigger: &coderunner_core::Trigger) -> Option<Cadence> {
    match trigger.kind {
        TriggerKind::Cron => {
            Cadence::cron(trigger.cron.as_deref()?, trigger.timezone.as_deref()?).ok()
        }
        TriggerKind::Interval => Cadence::interval(trigger.interval_ms?).ok(),
        TriggerKind::Event | TriggerKind::Manual => None,
    }
}

/// One materializer pass: claim due cron/interval triggers, turn each
/// into the runs its misfire policy calls for, advance `next_run_at`.
/// Returns the number of runs created (for logging/metrics, not tested
/// precisely since misfire backfill counts vary by test timing).
pub async fn materializer_tick(
    store: &PgStore,
    cfg: &SchedulerConfig,
) -> Result<usize, StoreError> {
    let triggers = store.claim_due_triggers(cfg.materializer_batch).await?;
    let mut created = 0;

    for trigger in triggers {
        let Some(cadence) = cadence_for(&trigger) else {
            tracing::warn!(trigger_id = %trigger.id, "due trigger has no valid cadence, disabling would require an admin action; skipping this tick");
            continue;
        };
        let Some(next_run_at) = trigger.next_run_at else {
            continue;
        };
        let now = Utc::now();

        let resolution = match coderunner_core::schedule::resolve_misfire(
            &cadence,
            trigger.misfire_policy,
            next_run_at,
            now,
            cfg.misfire_backfill_cap,
        ) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(trigger_id = %trigger.id, error = %e, "failed to resolve misfire; leaving next_run_at untouched this tick");
                continue;
            }
        };

        let script = match store.get_script(trigger.script_id).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(trigger_id = %trigger.id, error = %e, "failed to load script for trigger");
                continue;
            }
        };
        let Some(version_id) = script.active_version_id else {
            tracing::warn!(trigger_id = %trigger.id, "script has no active version; skipping");
            continue;
        };

        // OverlapPolicy::Skip: don't pile another run on top of one this
        // trigger already has in flight. next_run_at still advances below
        // either way — Skip means "don't stack up", not "pause forever".
        if trigger.overlap_policy == coderunner_core::OverlapPolicy::Skip {
            match store.trigger_has_active_run(trigger.id).await {
                Ok(true) => {
                    store
                        .set_trigger_next_run(trigger.id, resolution.next_run_at, now)
                        .await?;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(trigger_id = %trigger.id, error = %e, "failed to check for an active run; proceeding as if there wasn't one");
                }
            }
        }

        for occurrence in &resolution.backfill {
            let key = scheduled_idempotency_key(trigger.id, *occurrence);
            let inserted = store
                .insert_pending_run(
                    script.tenant_id,
                    script.id,
                    version_id,
                    Some(trigger.id),
                    Some(*occurrence),
                    serde_json::json!({}),
                    &key,
                )
                .await?;
            if inserted.is_some() {
                created += 1;
            }
        }

        store
            .set_trigger_next_run(trigger.id, resolution.next_run_at, now)
            .await?;
    }

    Ok(created)
}

/// Ticks until `shutdown` is cancelled, then returns. The sleep between
/// ticks races the cancellation so a shutdown request is honored
/// immediately rather than waiting out the rest of the current interval;
/// a tick already in progress always runs to completion first (checked
/// only between ticks) so an in-flight run is never aborted mid-flight
/// just because the process is stopping.
pub async fn run_materializer_loop(
    store: PgStore,
    cfg: SchedulerConfig,
    interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    while !shutdown.is_cancelled() {
        match materializer_tick(&store, &cfg).await {
            Ok(n) if n > 0 => tracing::debug!(runs_created = n, "materializer tick"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "materializer tick failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.cancelled() => break,
        }
    }
}

/// One dispatcher pass: lease due `pending` runs for this node and run
/// each to completion (sequentially within this call — concurrency comes
/// from running this loop, or several of it, across nodes/tasks; see
/// `main.rs` for how many dispatcher tasks a node actually runs).
pub async fn dispatcher_tick(
    store: &PgStore,
    supervisor: &Arc<Supervisor>,
    broker: &Broker,
    cfg: &SchedulerConfig,
) -> Result<usize, StoreError> {
    let runs = store
        .lease_pending_runs(&cfg.node_id, cfg.lease_seconds, cfg.dispatcher_batch)
        .await?;
    let n = runs.len();

    for run in runs {
        let Ok(version) = store.get_script_version(run.script_version_id).await else {
            store
                .finish_run(
                    run.id,
                    RunStatus::Failed,
                    None,
                    None,
                    None,
                    Some("script version not found"),
                )
                .await?;
            continue;
        };
        let Ok(script) = store.get_script(run.script_id).await else {
            store
                .finish_run(
                    run.id,
                    RunStatus::Failed,
                    None,
                    None,
                    None,
                    Some("script not found"),
                )
                .await?;
            continue;
        };

        store.mark_run_started(run.id).await?;

        let limits = coderunner_core::RunLimits {
            timeout_ms: script.timeout_ms as u64,
            memory_bytes: script.memory_bytes as usize,
            ..Default::default()
        };
        let payload = serde_json::to_vec(&run.payload).unwrap_or_default();
        let observer = StoringObserver {
            store: store.clone(),
            run_id: run.id,
        };
        let broker = broker.clone();

        let outcome_result = supervisor
            .run(
                RunRequest {
                    run_id: run.id,
                    script_id: run.script_id,
                    bytecode: version.bytecode,
                    payload,
                    limits,
                },
                observer,
                move |sid, req| {
                    let broker = broker.clone();
                    async move { broker.handle(sid, req).await }
                },
            )
            .await;

        match outcome_result {
            Ok((coderunner_proto::RunOutcome::Succeeded { result }, stats)) => {
                let result_json: serde_json::Value =
                    serde_json::from_slice(&result).unwrap_or(serde_json::Value::Null);
                store
                    .finish_run(
                        run.id,
                        RunStatus::Succeeded,
                        Some(stats.duration_ms as i64),
                        Some(stats.mem_peak_bytes as i64),
                        Some(result_json),
                        None,
                    )
                    .await?;
            }
            Ok((coderunner_proto::RunOutcome::Failed { error }, stats)) => {
                store
                    .finish_run(
                        run.id,
                        RunStatus::Failed,
                        Some(stats.duration_ms as i64),
                        Some(stats.mem_peak_bytes as i64),
                        None,
                        Some(&error),
                    )
                    .await?;
            }
            Err(e) => {
                store
                    .finish_run(
                        run.id,
                        RunStatus::Failed,
                        None,
                        None,
                        None,
                        Some(&e.to_string()),
                    )
                    .await?;
            }
        }
    }

    Ok(n)
}

pub async fn run_dispatcher_loop(
    store: PgStore,
    supervisor: Arc<Supervisor>,
    broker: Broker,
    cfg: SchedulerConfig,
    interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    while !shutdown.is_cancelled() {
        match dispatcher_tick(&store, &supervisor, &broker, &cfg).await {
            Ok(n) if n > 0 => tracing::debug!(runs_dispatched = n, "dispatcher tick"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "dispatcher tick failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.cancelled() => break,
        }
    }
}

pub async fn reaper_tick(store: &PgStore, cfg: &SchedulerConfig) -> Result<i64, StoreError> {
    store.reap_expired_leases(cfg.reaper_batch).await
}

pub async fn run_reaper_loop(
    store: PgStore,
    cfg: SchedulerConfig,
    interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    while !shutdown.is_cancelled() {
        match reaper_tick(&store, &cfg).await {
            Ok(n) if n > 0 => tracing::info!(reaped = n, "reaper tick"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "reaper tick failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.cancelled() => break,
        }
    }
}
