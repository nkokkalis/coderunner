//! Scheduler loop ticks against real Postgres and, for the dispatcher, a
//! real supervisor/worker/broker stack — the whole pipeline from "a
//! trigger is due" to "a run has a recorded result".

use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use coderunner_core::{MisfirePolicy, OverlapPolicy, RunLimits, RunStatus, TriggerKind};
use coderunner_server::broker::Broker;
use coderunner_server::compiler::Compiler;
use coderunner_server::scheduler::{
    dispatcher_tick, materializer_tick, reaper_tick, SchedulerConfig,
};
use coderunner_server::storage::PgStore;
use coderunner_server::supervisor::{Supervisor, SupervisorConfig};
use uuid::Uuid;

fn runner_bin_path() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    path.pop();
    path.push("coderunner-runner");
    assert!(
        path.exists(),
        "{path:?} not found — run `cargo build --workspace` first"
    );
    path
}

async fn store() -> PgStore {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    PgStore::connect_with_max_connections(&url, 4)
        .await
        .expect("connect to test database")
}

fn cfg(node_id: &str) -> SchedulerConfig {
    SchedulerConfig {
        node_id: node_id.to_string(),
        materializer_batch: 100,
        misfire_backfill_cap: 10,
        // Generous, not 100: this dev database is shared and long-lived
        // across a whole session's worth of test runs (lease_pending_runs
        // is deliberately global, per its own doc comment), so pending
        // rows accumulate — observed 94 and climbing. order by run_at
        // means older leftover rows sort first, so a tight batch limit
        // can silently starve a test's own just-inserted rows out of the
        // leased batch. Caught this exact way: a concurrency-proving test
        // flaked with workers_spawned()==1 instead of >=2 once accumulated
        // cruft pushed past the old limit of 100.
        dispatcher_batch: 100_000,
        lease_seconds: 30,
        reaper_batch: 100,
        run_log_retention_days: 30,
    }
}

async fn fresh_script_with_source(store: &PgStore, source: &str) -> Uuid {
    let tenant_id = store
        .create_tenant(&format!("sched-test-{}", Uuid::new_v4()))
        .await
        .unwrap();
    let script_id = store
        .create_script(
            tenant_id,
            &format!("script-{}", Uuid::new_v4()),
            RunLimits::default(),
        )
        .await
        .unwrap();
    let compiler = Compiler::new(runner_bin_path(), true);
    let bytecode = compiler.compile(source).await.unwrap();
    store
        .create_script_version(
            script_id,
            source,
            &coderunner_server::storage::sha256(source.as_bytes()),
            &bytecode,
            1,
        )
        .await
        .unwrap();
    script_id
}

#[tokio::test]
async fn materializer_creates_a_run_for_a_due_interval_trigger() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let past = Utc::now() - chrono::Duration::seconds(5);
    let trigger_id = store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(60_000),
            None,
            MisfirePolicy::Skip,
            OverlapPolicy::Skip,
            Some(past),
        )
        .await
        .unwrap();

    let created = materializer_tick(&store, &cfg("node-a")).await.unwrap();
    assert!(created >= 1);

    let runs = store.list_runs(script_id, 10).await.unwrap();
    assert!(runs.iter().any(|r| r.trigger_id == Some(trigger_id)));

    let trigger = store.get_trigger(trigger_id).await.unwrap();
    assert!(trigger.next_run_at.unwrap() > Utc::now());
}

#[tokio::test]
async fn materializer_is_idempotent_within_one_tick_pass() {
    // Running two materializer ticks back to back must not double-fire:
    // the first tick advances next_run_at into the future, so the second
    // tick shouldn't find the trigger due at all.
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let past = Utc::now() - chrono::Duration::seconds(5);
    let trigger_id = store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(3_600_000),
            None,
            MisfirePolicy::Skip,
            OverlapPolicy::Skip,
            Some(past),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_first = store.list_runs(script_id, 10).await.unwrap().len();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_second = store.list_runs(script_id, 10).await.unwrap().len();

    assert_eq!(
        after_first, after_second,
        "a second tick right after the first must not create another run for {trigger_id}"
    );
}

#[tokio::test]
async fn misfire_skip_default_does_not_backfill_missed_ticks() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    // 10 minutes overdue on a 1-minute interval: 10 missed ticks.
    let long_ago = Utc::now() - chrono::Duration::minutes(10);
    store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(60_000),
            None,
            MisfirePolicy::Skip,
            OverlapPolicy::Skip,
            Some(long_ago),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let runs = store.list_runs(script_id, 100).await.unwrap();
    assert_eq!(
        runs.len(),
        0,
        "Skip policy must not backfill any of the missed occurrences"
    );
}

#[tokio::test]
async fn misfire_backfill_all_creates_one_run_per_missed_tick_up_to_cap() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let long_ago = Utc::now() - chrono::Duration::minutes(5); // 5 missed 1-min ticks
    store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(60_000),
            None,
            MisfirePolicy::BackfillAll,
            OverlapPolicy::Allow,
            Some(long_ago),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let runs = store.list_runs(script_id, 100).await.unwrap();
    assert!(
        runs.len() >= 5,
        "expected at least 5 backfilled runs, got {}",
        runs.len()
    );
}

#[tokio::test]
async fn overlap_skip_does_not_materialize_while_a_previous_run_is_still_active() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let past = Utc::now() - chrono::Duration::seconds(5);
    let trigger_id = store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(60_000),
            None,
            MisfirePolicy::Skip,
            OverlapPolicy::Skip,
            Some(past),
        )
        .await
        .unwrap();

    // First tick: nothing in flight yet, so it fires normally.
    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_first = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(
        after_first.len(),
        1,
        "first tick should fire since nothing was in flight"
    );

    // Force the trigger due again immediately, without the previous run
    // having finished — simulates the tick landing while a slow run from
    // last time is still pending/leased/running.
    let now = Utc::now();
    store
        .set_trigger_next_run(
            trigger_id,
            now - chrono::Duration::seconds(1),
            now - chrono::Duration::minutes(2),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_second = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(
        after_second.len(),
        1,
        "overlap Skip must not materialize a new run while the previous one is still active"
    );

    // But next_run_at still advances — Skip isn't a pause, it's "don't stack up".
    let trigger = store.get_trigger(trigger_id).await.unwrap();
    assert!(trigger.next_run_at.unwrap() > now);
}

#[tokio::test]
async fn overlap_allow_materializes_while_a_previous_run_is_still_active() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let past = Utc::now() - chrono::Duration::seconds(5);
    let trigger_id = store
        .create_trigger(
            script_id,
            TriggerKind::Interval,
            None,
            None,
            Some(60_000),
            None,
            MisfirePolicy::Skip,
            OverlapPolicy::Allow,
            Some(past),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_first = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(after_first.len(), 1);

    let now = Utc::now();
    store
        .set_trigger_next_run(
            trigger_id,
            now - chrono::Duration::seconds(1),
            now - chrono::Duration::minutes(2),
        )
        .await
        .unwrap();

    materializer_tick(&store, &cfg("node-a")).await.unwrap();
    let after_second = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(
        after_second.len(),
        2,
        "overlap Allow must materialize a new run even while the previous one is still active"
    );
}

#[tokio::test]
async fn dispatcher_runs_a_leased_run_to_completion() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "local p = ... return p.n + 1").await;
    let tenant_id = store.get_script(script_id).await.unwrap().tenant_id;
    let version_id = store
        .get_script(script_id)
        .await
        .unwrap()
        .active_version_id
        .unwrap();

    let run_id = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({"n": 9}),
            &format!("disp-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());

    let n = dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();
    assert!(n >= 1);

    let run = store.get_run(run_id).await.unwrap();
    assert_eq!(run.status, RunStatus::Succeeded);
}

#[tokio::test]
async fn dispatcher_tick_actually_runs_a_batch_concurrently() {
    // Regression test for a real bug: dispatcher_tick used to process a
    // leased batch with a sequential `for run in runs { ...await... }`
    // loop, so only one pooled worker was ever busy at a time no matter
    // how big the pool was. The signal that distinguishes "processed
    // concurrently" from "processed sequentially with worker reuse": if
    // run 1 finishes and returns its worker to the idle pool *before* run
    // 2 starts (sequential), run 2 reuses that same worker and
    // Supervisor::workers_spawned() stays at 1 even for a batch of many
    // runs. If they're genuinely concurrent, multiple workers have to be
    // spawned near-simultaneously since none are idle yet.
    let store = store().await;
    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 3,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());

    let mut run_ids = Vec::new();
    for _ in 0..3 {
        let script_id = fresh_script_with_source(&store, "return 1").await;
        let script = store.get_script(script_id).await.unwrap();
        let run_id = store
            .insert_pending_run(
                script.tenant_id,
                script_id,
                script.active_version_id.unwrap(),
                None,
                None,
                0,
                serde_json::json!({}),
                &format!("concurrent-{}", Uuid::new_v4()),
            )
            .await
            .unwrap()
            .unwrap();
        run_ids.push(run_id);
    }

    // >= not ==: lease_pending_runs is deliberately global (see the
    // module doc), so leftover pending rows from other tests sharing this
    // dev database can also get swept up in the same tick.
    let n = dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();
    assert!(n >= 3);

    for run_id in run_ids {
        assert_eq!(
            store.get_run(run_id).await.unwrap().status,
            RunStatus::Succeeded
        );
    }
    assert!(
        sup.workers_spawned() >= 2,
        "expected concurrent dispatch to spawn multiple workers for one batch, spawned {}",
        sup.workers_spawned()
    );
}

#[tokio::test]
async fn dispatcher_records_a_script_failure_not_a_crash() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "error('boom')").await;
    let script = store.get_script(script_id).await.unwrap();

    let run_id = store
        .insert_pending_run(
            script.tenant_id,
            script_id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("fail-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());
    dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();

    let run = store.get_run(run_id).await.unwrap();
    assert_eq!(run.status, RunStatus::Failed);
}

#[tokio::test]
async fn logs_are_persisted_during_dispatch() {
    let store = store().await;
    let script_id =
        fresh_script_with_source(&store, "log.info('from the dispatcher test') return 1").await;
    let script = store.get_script(script_id).await.unwrap();

    let run_id = store
        .insert_pending_run(
            script.tenant_id,
            script_id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("logtest-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());
    dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();

    // Log persistence is fire-and-forget (tokio::spawn in StoringObserver);
    // give it a moment to land before checking.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let logged: (i64,) = sqlx::query_as("select count(*) from run_logs where run_id = $1 and message like '%from the dispatcher test%'")
        .bind(run_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(logged.0, 1);
}

#[tokio::test]
async fn log_lines_persist_in_the_order_they_were_logged() {
    // Regression test: log persistence used to spawn an independent
    // tokio task per line with no ordering guarantee between them, so
    // whichever insert happened to reach Postgres first got the lowest
    // seq — not necessarily the one logged first. StoringObserver now
    // routes every line for a run through one single-consumer channel,
    // which is what actually fixes this (a plain identity column on its
    // own only fixes the O(n^2) query cost, not the ordering).
    let store = store().await;
    let script_id = fresh_script_with_source(
        &store,
        "for i = 1, 10 do log.info('line ' .. i) end return 1",
    )
    .await;
    let script = store.get_script(script_id).await.unwrap();
    let run_id = store
        .insert_pending_run(
            script.tenant_id,
            script_id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("order-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());
    dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();

    // Poll rather than a fixed sleep: persistence happens on a background
    // task independent of dispatcher_tick returning.
    let mut messages = Vec::new();
    for _ in 0..50 {
        let rows: Vec<(String,)> =
            sqlx::query_as("select message from run_logs where run_id = $1 order by seq")
                .bind(run_id)
                .fetch_all(store.pool())
                .await
                .unwrap();
        if rows.len() >= 10 {
            messages = rows.into_iter().map(|(m,)| m).collect();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let expected: Vec<String> = (1..=10).map(|i| format!("line {i}")).collect();
    assert_eq!(
        messages, expected,
        "log lines must persist in the order they were logged, not insertion-race order"
    );
}

#[tokio::test]
async fn reaper_tick_reclaims_expired_leases() {
    let store = store().await;
    let script_id = fresh_script_with_source(&store, "return 1").await;
    let script = store.get_script(script_id).await.unwrap();
    let run_id = store
        .insert_pending_run(
            script.tenant_id,
            script_id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("reap-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    store
        .lease_pending_runs("node-a", -1, 10_000)
        .await
        .unwrap();
    let reaped = reaper_tick(&store, &cfg("node-a")).await.unwrap();
    assert!(reaped >= 1);
    let run = store.get_run(run_id).await.unwrap();
    assert_eq!(run.status, RunStatus::Pending);
}

#[tokio::test]
async fn dispatcher_fails_a_run_whose_chain_depth_is_at_or_over_limit() {
    let store = store().await;
    let tenant_id = store
        .create_tenant(&format!("sched-test-{}", Uuid::new_v4()))
        .await
        .unwrap();
    let script_id = store
        .create_script(
            tenant_id,
            &format!("script-{}", Uuid::new_v4()),
            RunLimits::default(),
        )
        .await
        .unwrap();
    let version_id = store
        .create_script_version(
            script_id,
            "return 1",
            &coderunner_server::storage::sha256(b"return 1"),
            &[1],
            1,
        )
        .await
        .unwrap();
    let run_id = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            coderunner_core::RunLimits::default().max_chain_depth,
            serde_json::json!({}),
            &format!("deep-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: PathBuf::from("/bin/false"),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_secs(2),
    });
    let broker = Broker::new(store.clone());

    dispatcher_tick(&store, &sup, &broker, &cfg("node-a"))
        .await
        .unwrap();

    let run = store.get_run(run_id).await.unwrap();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("event chain depth exceeded"));
}
