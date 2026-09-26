//! Four independent loops, all coordinating purely through Postgres row
//! locks (`FOR UPDATE SKIP LOCKED`, already in `storage.rs`) — no leader
//! election, so this runs identically whether it's one node or twenty.
//!
//! - **materializer**: turns a due cron/interval trigger into one or more
//!   `pending` runs (per its misfire policy) and advances `next_run_at`.
//! - **dispatcher**: leases `pending` runs and hands them to the
//!   `Supervisor`, persisting logs and the final outcome.
//! - **reaper**: requeues runs whose lease expired (their node died
//!   mid-run) back to `pending`, or to `dead` past `max_attempts`.
//! - **retention**: keeps today's/tomorrow's `run_logs` partitions ready
//!   and drops whole UTC-day partitions once they age out of retention.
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
use coderunner_proto::{CapReq, CapResult, LogLevel};

use crate::broker::Broker;
use crate::storage::{PgStore, QuotaExceeded, StoreError};
use crate::supervisor::{RunObserver, RunRequest, Supervisor};

#[derive(Clone)]
pub struct SchedulerConfig {
    pub node_id: String,
    pub materializer_batch: i64,
    pub misfire_backfill_cap: usize,
    pub dispatcher_batch: i64,
    pub lease_seconds: i64,
    pub reaper_batch: i64,
    pub run_log_retention_days: i64,
}

/// Persists log lines as the run streams them, rather than buffering
/// everything until the run finishes — a long-running script's logs stay
/// visible via `GET /v1/runs/{id}/logs` while it's still in flight.
///
/// One background task per run (not one per line, which an earlier
/// version of this did) drains an unbounded channel and inserts
/// sequentially, in the exact order lines were logged. That ordering is
/// the actual reason for the channel, not just avoiding N spawned tasks:
/// `run_logs.seq` is a plain identity column (migrations/0002) with no
/// read-before-write, so nothing about the SQL itself preserves call
/// order across *independent* inserts — if N lines each raced to the DB
/// on their own connection, whichever happened to commit first would get
/// the lowest seq, regardless of which was logged first. Routing them
/// through one single-consumer queue is what makes seq order match
/// logging order. `on_log` itself stays fire-and-forget (`send` on an
/// unbounded channel never blocks); dropping the sender when the
/// observer goes out of scope lets the writer task drain whatever's
/// still queued and then exit on its own, so no explicit shutdown
/// handshake is needed to avoid losing buffered lines.
struct StoringObserver {
    tx: tokio::sync::mpsc::UnboundedSender<(&'static str, String)>,
}

impl StoringObserver {
    fn spawn(store: PgStore, run_id: coderunner_core::RunId) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(&'static str, String)>();
        tokio::spawn(async move {
            while let Some((level, message)) = rx.recv().await {
                let _ = store.append_run_log(run_id, level, &message).await;
            }
        });
        StoringObserver { tx }
    }
}

impl RunObserver for StoringObserver {
    fn on_log(&mut self, level: LogLevel, message: &str) {
        let level_str = match level {
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        };
        // A closed receiver only happens if the writer task itself
        // panicked; dropping the log line rather than the run is correct
        // either way.
        let _ = self.tx.send((level_str, message.to_string()));
    }
}

struct HostBudgetObserver<O> {
    inner: O,
    remaining_log_bytes: usize,
}

impl<O> HostBudgetObserver<O> {
    fn new(inner: O, log_bytes: usize) -> Self {
        HostBudgetObserver {
            inner,
            remaining_log_bytes: log_bytes,
        }
    }
}

impl<O: RunObserver> RunObserver for HostBudgetObserver<O> {
    fn on_log(&mut self, level: LogLevel, message: &str) {
        if message.len() > self.remaining_log_bytes {
            self.remaining_log_bytes = 0;
            return;
        }
        self.remaining_log_bytes -= message.len();
        self.inner.on_log(level, message);
    }
}

struct HostBudgetState {
    http_calls: u32,
    kv_ops: u32,
    emits: u32,
    chain_depth: u32,
    limits: coderunner_core::RunLimits,
}

impl HostBudgetState {
    fn new(limits: coderunner_core::RunLimits, chain_depth: u32) -> Self {
        HostBudgetState {
            http_calls: 0,
            kv_ops: 0,
            emits: 0,
            chain_depth,
            limits,
        }
    }

    fn charge(&mut self, req: &CapReq) -> Option<CapResult> {
        match req {
            CapReq::HttpFetch { .. } => {
                if self.http_calls >= self.limits.http_budget {
                    return Some(CapResult::Error {
                        message: "http budget exceeded".to_string(),
                    });
                }
                self.http_calls += 1;
            }
            CapReq::KvGet { .. }
            | CapReq::KvSet { .. }
            | CapReq::KvDelete { .. }
            | CapReq::KvList { .. } => {
                if self.kv_ops >= self.limits.kv_ops_budget {
                    return Some(CapResult::Error {
                        message: "kv ops budget exceeded".to_string(),
                    });
                }
                self.kv_ops += 1;
            }
            CapReq::Emit { .. } => {
                if self.emits >= self.limits.emit_budget {
                    return Some(CapResult::Error {
                        message: "emit budget exceeded".to_string(),
                    });
                }
                if self.chain_depth >= self.limits.max_chain_depth {
                    return Some(CapResult::Error {
                        message: "max chain depth exceeded".to_string(),
                    });
                }
                self.emits += 1;
            }
        }
        None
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
#[tracing::instrument(skip_all)]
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
        // trigger already has in flight. Allow and Queue both materialize
        // normally here; Queue's distinction is only that lease-time
        // max_concurrency may leave the extra run pending. next_run_at
        // still advances below either way — Skip means "don't stack up",
        // not "pause forever".
        if matches!(trigger.overlap_policy, coderunner_core::OverlapPolicy::Skip) {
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
            match store
                .insert_pending_run(
                    script.tenant_id,
                    script.id,
                    version_id,
                    Some(trigger.id),
                    Some(*occurrence),
                    0,
                    serde_json::json!({}),
                    &key,
                )
                .await
            {
                Ok(Some(_)) => created += 1,
                Ok(None) => {}
                Err(StoreError::QuotaExceeded(QuotaExceeded::RunsPerMinute { limit })) => {
                    tracing::warn!(
                        trigger_id = %trigger.id,
                        tenant_id = %script.tenant_id,
                        limit,
                        "tenant run creation quota blocked scheduled run creation"
                    );
                    break;
                }
                Err(e) => return Err(e),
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
/// them *concurrently* — up to the whole leased batch at once, bounded by
/// `lease_pending_runs`'s own limit (`dispatcher_batch`, set to
/// `pool_size` by default in `main.rs`). Each leased run occupies exactly
/// one pooled worker (`Supervisor::run` blocks on the idle-pool mutex if
/// none is free), so running the batch concurrently is what actually
/// uses the pool — a `for` loop with `.await` inside it here would leave
/// every worker but one sitting idle regardless of pool size, which is
/// exactly the bug an earlier version of this function had.
#[tracing::instrument(skip_all)]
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

    let results = futures::future::join_all(
        runs.into_iter()
            .map(|run| process_leased_run(store, supervisor, broker, run)),
    )
    .await;

    // Every run's own failure (script missing, execution error, DB error
    // while recording the outcome) is already persisted onto that run's
    // row inside process_leased_run — nothing here needs it to decide
    // whether to keep going. Surface the first infrastructure-level error
    // (if any) to the caller for logging, but don't let one run's DB
    // hiccup swallow the fact that N-1 others succeeded, the way
    // propagating on the first `?` in a sequential loop would have.
    if let Some(Err(e)) = results.into_iter().find(|r| r.is_err()) {
        return Err(e);
    }
    Ok(n)
}

#[tracing::instrument(skip_all, fields(run_id = %run.id, script_id = %run.script_id))]
async fn process_leased_run(
    store: &PgStore,
    supervisor: &Arc<Supervisor>,
    broker: &Broker,
    run: coderunner_core::Run,
) -> Result<(), StoreError> {
    let queue_delay = (Utc::now() - run.run_at).to_std().unwrap_or_default();
    metrics::histogram!("run_queue_delay_seconds").record(queue_delay.as_secs_f64());

    let Ok(version) = store.get_script_version(run.script_version_id).await else {
        tracing::warn!("script version not found; failing run");
        return store
            .finish_run(
                run.id,
                RunStatus::Failed,
                None,
                None,
                None,
                Some("script version not found"),
            )
            .await;
    };
    let Ok(script) = store.get_script(run.script_id).await else {
        tracing::warn!("script not found; failing run");
        return store
            .finish_run(
                run.id,
                RunStatus::Failed,
                None,
                None,
                None,
                Some("script not found"),
            )
            .await;
    };

    let limits = coderunner_core::RunLimits {
        timeout_ms: script.timeout_ms as u64,
        memory_bytes: script.memory_bytes as usize,
        ..Default::default()
    };
    if run.chain_depth >= limits.max_chain_depth {
        tracing::warn!(
            chain_depth = run.chain_depth,
            max_chain_depth = limits.max_chain_depth,
            "run chain depth exceeds configured limit; failing run before execution"
        );
        return store
            .finish_run(
                run.id,
                RunStatus::Failed,
                None,
                None,
                None,
                Some("event chain depth exceeded"),
            )
            .await;
    }

    store.mark_run_started(run.id).await?;

    let payload = serde_json::to_vec(&run.payload).unwrap_or_default();
    let observer = HostBudgetObserver::new(
        StoringObserver::spawn(store.clone(), run.id),
        limits.log_bytes,
    );
    let broker = broker.clone();
    let chain_depth = run.chain_depth;
    let budget = Arc::new(std::sync::Mutex::new(HostBudgetState::new(
        limits,
        chain_depth,
    )));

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
            move |req| {
                let broker = broker.clone();
                let budget = budget.clone();
                async move {
                    if let Some(result) = budget.lock().unwrap().charge(&req) {
                        return result;
                    }
                    broker.handle(run.script_id, chain_depth, req).await
                }
            },
        )
        .await;

    match outcome_result {
        Ok((coderunner_proto::RunOutcome::Succeeded { result }, stats)) => {
            record_run_metrics("succeeded", Some(stats.duration_ms));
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
                .await
        }
        Ok((coderunner_proto::RunOutcome::Failed { error }, stats)) => {
            record_run_metrics("failed", Some(stats.duration_ms));
            store
                .finish_run(
                    run.id,
                    RunStatus::Failed,
                    Some(stats.duration_ms as i64),
                    Some(stats.mem_peak_bytes as i64),
                    None,
                    Some(&error),
                )
                .await
        }
        Err(e) => {
            // No `stats` here: the supervisor call itself errored (e.g.
            // the worker died before ever reporting Finished), so there's
            // no worker-reported duration to record — only that this run
            // reached a terminal (failed) status at all.
            record_run_metrics("failed", None);
            store
                .finish_run(
                    run.id,
                    RunStatus::Failed,
                    None,
                    None,
                    None,
                    Some(&e.to_string()),
                )
                .await
        }
    }
}

fn record_run_metrics(status: &'static str, duration_ms: Option<u64>) {
    metrics::counter!("runs_total", "status" => status).increment(1);
    if let Some(ms) = duration_ms {
        metrics::histogram!("run_duration_seconds").record(ms as f64 / 1000.0);
    }
    // Called from inside process_leased_run's span, so this carries its
    // run_id/script_id fields in the structured (JSON) log output — the
    // single log line to grep for "how did run X finish".
    tracing::info!(status, duration_ms, "run finished");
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
    let reaped = store.reap_expired_leases(cfg.reaper_batch).await?;
    if reaped > 0 {
        metrics::counter!("lease_expired_total").increment(reaped as u64);
    }
    Ok(reaped)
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
        // Piggybacking the pending_runs gauge on the reaper's own cadence
        // rather than a fourth loop: it's a queue-depth signal, not
        // something that needs to be fresher than every ~10s.
        match store.count_pending_runs().await {
            Ok(n) => metrics::gauge!("pending_runs").set(n as f64),
            Err(e) => tracing::warn!(error = %e, "failed to read pending_runs count"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.cancelled() => break,
        }
    }
}

#[tracing::instrument(skip_all)]
pub async fn retention_tick(store: &PgStore, cfg: &SchedulerConfig) -> Result<usize, StoreError> {
    let today = Utc::now().date_naive();
    store.ensure_run_logs_partition(today).await?;
    if let Some(tomorrow) = today.succ_opt() {
        store.ensure_run_logs_partition(tomorrow).await?;
    }

    let cutoff = Utc::now() - chrono::Duration::days(cfg.run_log_retention_days);
    store.drop_run_logs_partitions_before(cutoff).await
}

pub async fn run_retention_loop(
    store: PgStore,
    cfg: SchedulerConfig,
    interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    while !shutdown.is_cancelled() {
        match retention_tick(&store, &cfg).await {
            Ok(n) if n > 0 => tracing::info!(partitions_dropped = n, "retention tick"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "retention tick failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.cancelled() => break,
        }
    }
}

#[cfg(test)]
mod host_budget_tests {
    use super::*;

    #[test]
    fn host_budget_denies_capability_requests_once_exhausted() {
        let limits = coderunner_core::RunLimits {
            http_budget: 1,
            kv_ops_budget: 1,
            emit_budget: 1,
            ..Default::default()
        };
        let mut state = HostBudgetState::new(limits, 0);

        assert!(state
            .charge(&CapReq::HttpFetch {
                method: "GET".to_string(),
                url: "https://example.com".to_string(),
                headers: vec![],
                body: None,
                timeout_ms: 1000,
            })
            .is_none());
        assert!(matches!(
            state.charge(&CapReq::HttpFetch {
                method: "GET".to_string(),
                url: "https://example.com".to_string(),
                headers: vec![],
                body: None,
                timeout_ms: 1000,
            }),
            Some(CapResult::Error { message }) if message == "http budget exceeded"
        ));

        assert!(state
            .charge(&CapReq::KvGet {
                key: "k".to_string()
            })
            .is_none());
        assert!(matches!(
            state.charge(&CapReq::KvList {
                prefix: "".to_string()
            }),
            Some(CapResult::Error { message }) if message == "kv ops budget exceeded"
        ));

        assert!(state
            .charge(&CapReq::Emit {
                topic: "topic".to_string(),
                payload: vec![],
            })
            .is_none());
        assert!(matches!(
            state.charge(&CapReq::Emit {
                topic: "topic".to_string(),
                payload: vec![],
            }),
            Some(CapResult::Error { message }) if message == "emit budget exceeded"
        ));
    }

    #[test]
    fn host_budget_blocks_emit_past_chain_depth_limit() {
        let limits = coderunner_core::RunLimits {
            max_chain_depth: 2,
            ..Default::default()
        };
        let mut state = HostBudgetState::new(limits, 2);
        assert!(matches!(
            state.charge(&CapReq::Emit {
                topic: "topic".to_string(),
                payload: vec![],
            }),
            Some(CapResult::Error { message }) if message == "max chain depth exceeded"
        ));
    }

    #[test]
    fn host_budget_observer_caps_forwarded_log_bytes() {
        struct Collector(Vec<String>);
        impl RunObserver for Collector {
            fn on_log(&mut self, _level: LogLevel, message: &str) {
                self.0.push(message.to_string());
            }
        }

        let mut observer = HostBudgetObserver::new(Collector(Vec::new()), 5);
        observer.on_log(LogLevel::Info, "hello");
        observer.on_log(LogLevel::Info, "!");

        assert_eq!(observer.inner.0, vec!["hello".to_string()]);
    }
}
