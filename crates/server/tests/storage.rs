//! Integration tests against a real Postgres. Reads `DATABASE_URL` (falls
//! back to the local dev instance from `compose.yaml`); `#[ignore]`d isn't
//! used here deliberately — a missing DB should be a loud failure, not a
//! silently skipped test, since this is the only thing that proves the
//! SQL in `storage.rs` (SKIP LOCKED leasing, the misfire-relevant trigger
//! claim, idempotent inserts) is actually correct against a real engine,
//! not just "compiles".
//!
//! Run: `DATABASE_URL=postgres://postgres:dev@localhost:5432/coderunner \
//!   cargo test -p coderunner-server --test storage -- --test-threads=1`
//!
//! `--test-threads=1` is required, not optional: `lease_pending_runs` is
//! deliberately global (any node leases any due work — that's the whole
//! point of `SKIP LOCKED` coordination), so two tests in this file
//! running concurrently can lease *each other's* freshly-inserted rows
//! out from under them even though each test uses its own tenant/script.
//! That's a test-isolation artifact of sharing one Postgres across
//! parallel test threads, not a bug in `storage.rs` — confirmed by
//! running the exact same assertions serially and watching them all pass.

use chrono::{DateTime, Days, Utc};
use coderunner_core::{MisfirePolicy, OverlapPolicy, RunLimits, RunStatus, TriggerKind};
use coderunner_server::scheduler::{retention_tick, SchedulerConfig};
use coderunner_server::storage::{PgStore, QuotaExceeded, TenantResourceQuotas};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;
use uuid::Uuid;

async fn store() -> PgStore {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    PgStore::connect_with_max_connections(&url, 4)
        .await
        .expect("connect to test database (see module doc for DATABASE_URL)")
}

/// Each test gets its own tenant so tests can run concurrently (`cargo
/// test` default) without stepping on each other's rows — cheaper than
/// wrapping every test in a transaction rollback given sqlx's pool model.
async fn fresh_tenant(store: &PgStore) -> Uuid {
    store
        .create_tenant(&format!("test-{}", Uuid::new_v4()))
        .await
        .unwrap()
}

async fn fresh_script(store: &PgStore, tenant_id: Uuid) -> (Uuid, Uuid) {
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
            &[1, 2, 3],
            1,
        )
        .await
        .unwrap();
    (script_id, version_id)
}

fn run_logs_partition_name(day: chrono::NaiveDate) -> String {
    format!("run_logs_p{}", day.format("%Y%m%d"))
}

async fn drop_run_logs_partition_if_exists(store: &PgStore, day: chrono::NaiveDate) {
    let sql = format!("drop table if exists \"{}\"", run_logs_partition_name(day));
    sqlx::query(&sql).execute(store.pool()).await.unwrap();
}

async fn run_logs_partition_exists(store: &PgStore, day: chrono::NaiveDate) -> bool {
    let name = run_logs_partition_name(day);
    let row: (Option<String>,) = sqlx::query_as("select to_regclass($1)::text")
        .bind(name)
        .fetch_one(store.pool())
        .await
        .unwrap();
    row.0.is_some()
}

#[tokio::test]
async fn script_and_version_round_trip() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;

    let script = store.get_script(script_id).await.unwrap();
    assert_eq!(script.active_version_id, Some(version_id));

    let version = store.get_script_version(version_id).await.unwrap();
    assert_eq!(version.source, "return 1");
    assert_eq!(version.bytecode, vec![1, 2, 3]);

    let list = store.list_scripts(tenant_id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, script_id);
}

#[tokio::test]
async fn second_version_becomes_active() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, v1) = fresh_script(&store, tenant_id).await;
    let v2 = store
        .create_script_version(
            script_id,
            "return 2",
            &coderunner_server::storage::sha256(b"return 2"),
            &[4, 5],
            1,
        )
        .await
        .unwrap();
    assert_ne!(v1, v2);
    let script = store.get_script(script_id).await.unwrap();
    assert_eq!(script.active_version_id, Some(v2));
}

#[tokio::test]
async fn retention_tick_keeps_current_partitions_ready_and_drops_expired_ones() {
    let store = store().await;
    let today = Utc::now().date_naive();
    let tomorrow = today.checked_add_days(Days::new(1)).unwrap();
    let old_day = today.checked_sub_days(Days::new(40)).unwrap();

    drop_run_logs_partition_if_exists(&store, tomorrow).await;
    drop_run_logs_partition_if_exists(&store, old_day).await;
    store
        .drop_run_logs_partitions_before(Utc::now() - chrono::Duration::days(30))
        .await
        .unwrap();
    store.ensure_run_logs_partition(old_day).await.unwrap();

    assert!(!run_logs_partition_exists(&store, tomorrow).await);
    assert!(run_logs_partition_exists(&store, old_day).await);

    let dropped = retention_tick(
        &store,
        &SchedulerConfig {
            node_id: "node-a".to_string(),
            materializer_batch: 100,
            misfire_backfill_cap: 10,
            dispatcher_batch: 100,
            lease_seconds: 30,
            reaper_batch: 100,
            run_log_retention_days: 30,
        },
    )
    .await
    .unwrap();

    assert!(run_logs_partition_exists(&store, today).await);
    assert!(
        run_logs_partition_exists(&store, tomorrow).await,
        "retention tick should recreate tomorrow's partition if it's missing"
    );
    assert!(
        !run_logs_partition_exists(&store, old_day).await,
        "retention tick should drop partitions older than the retention window"
    );
    assert_eq!(dropped, 1);
}

#[tokio::test]
async fn run_insert_is_idempotent_on_key() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    let key = format!("idem-{}", Uuid::new_v4());

    let first = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap();
    assert!(first.is_some());

    let second = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap();
    assert!(
        second.is_none(),
        "duplicate idempotency key must not insert a second row"
    );

    let runs = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, RunStatus::Pending);
}

#[tokio::test]
async fn lease_pending_runs_transitions_status_and_is_exclusive() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    let key = format!("lease-{}", Uuid::new_v4());
    let run_id = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap()
        .unwrap();

    let leased_a = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    assert!(leased_a.iter().any(|r| r.id == run_id));

    // A second lease pass (simulating another node) must not re-lease the
    // same row while its lease is still valid — SKIP LOCKED only helps
    // with in-flight transactions, but the `status = 'pending'` predicate
    // is what actually excludes it here since the first lease already
    // committed.
    let leased_b = store
        .lease_pending_runs("node-b", 30, 10_000)
        .await
        .unwrap();
    assert!(!leased_b.iter().any(|r| r.id == run_id));

    store.mark_run_started(run_id).await.unwrap();
    store
        .finish_run(
            run_id,
            RunStatus::Succeeded,
            Some(12),
            Some(1024),
            Some(serde_json::json!(42)),
            None,
        )
        .await
        .unwrap();
    let run = store.get_run(run_id).await.unwrap();
    assert_eq!(run.status, RunStatus::Succeeded);
}

#[tokio::test]
async fn lease_pending_runs_respects_max_concurrency() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    // create_script hardcodes max_concurrency to 1 today (no API to set
    // it otherwise yet) — exactly what this test wants to exercise.
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;

    let run_a = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("mc-a-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    let run_b = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("mc-b-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    // Even with a generous limit, only 1 of the 2 should lease — the
    // script's max_concurrency is 1 and neither run is in flight yet, so
    // exactly one gets through.
    let leased = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    let leased_for_script: Vec<_> = leased
        .iter()
        .filter(|r| r.id == run_a || r.id == run_b)
        .collect();
    assert_eq!(
        leased_for_script.len(),
        1,
        "max_concurrency=1 must cap in-flight runs for this script to 1"
    );

    // The other one stays pending until the first finishes.
    let still_leased = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    assert!(
        !still_leased.iter().any(|r| r.id == run_a || r.id == run_b),
        "second run must not lease while the first is still in flight"
    );

    let in_flight_id = leased_for_script[0].id;
    store
        .finish_run(
            in_flight_id,
            RunStatus::Succeeded,
            Some(1),
            Some(1),
            Some(serde_json::json!(null)),
            None,
        )
        .await
        .unwrap();

    let other_id = if in_flight_id == run_a { run_b } else { run_a };
    let after_finish = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    assert!(
        after_finish.iter().any(|r| r.id == other_id),
        "the remaining run should lease now that concurrency freed up"
    );
}

#[tokio::test]
async fn lease_pending_runs_never_exceeds_max_concurrency_across_concurrent_nodes() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    let run_a = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("race-a-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    let run_b = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("race-b-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("lease_pending_runs_sleep_{suffix}");
    let trigger_name = format!("lease_pending_runs_sleep_{suffix}");
    sqlx::query(&format!(
        "create function {function_name}() returns trigger language plpgsql as $$
         begin
             if new.status = 'leased' and old.status = 'pending' and new.script_id = '{script_id}'::uuid then
                 perform pg_sleep(0.2);
             end if;
             return new;
         end;
         $$"
    ))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(&format!(
        "create trigger {trigger_name} \
         before update of status on runs \
         for each row execute function {function_name}()"
    ))
    .execute(store.pool())
    .await
    .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let store_a = store.clone();
    let store_b = store.clone();
    let barrier_a = barrier.clone();
    let barrier_b = barrier.clone();
    let lease_a = tokio::spawn(async move {
        barrier_a.wait().await;
        store_a
            .lease_pending_runs("node-a", 30, 10_000)
            .await
            .unwrap()
    });
    let lease_b = tokio::spawn(async move {
        barrier_b.wait().await;
        store_b
            .lease_pending_runs("node-b", 30, 10_000)
            .await
            .unwrap()
    });
    let (leased_a, leased_b) = tokio::join!(lease_a, lease_b);

    sqlx::query(&format!("drop trigger if exists {trigger_name} on runs"))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(&format!("drop function if exists {function_name}()"))
        .execute(store.pool())
        .await
        .unwrap();

    let leased_a = leased_a.unwrap();
    let leased_b = leased_b.unwrap();
    let leased_for_script = leased_a
        .iter()
        .chain(leased_b.iter())
        .filter(|run| run.id == run_a || run.id == run_b)
        .count();
    assert_eq!(
        leased_for_script, 1,
        "concurrent nodes must not lease more runs than max_concurrency allows"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    let runs = store.list_runs(script_id, 10).await.unwrap();
    let in_flight = runs
        .iter()
        .filter(|run| matches!(run.status, RunStatus::Leased | RunStatus::Running))
        .count();
    assert_eq!(in_flight, 1);
}

#[tokio::test]
async fn tenant_runs_per_minute_quota_rejects_new_run_creation_but_not_idempotent_retries() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    store
        .set_tenant_resource_quotas(
            tenant_id,
            TenantResourceQuotas {
                max_runs_per_minute: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let key = format!("rpm-{}", Uuid::new_v4());
    assert!(store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap()
        .is_some());

    assert!(store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap()
        .is_none());

    let err = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("rpm-{}", Uuid::new_v4()),
        )
        .await
        .unwrap_err();
    match err {
        coderunner_server::storage::StoreError::QuotaExceeded(QuotaExceeded::RunsPerMinute {
            limit,
        }) => assert_eq!(limit, 1),
        other => panic!("expected runs/minute quota error, got {other:?}"),
    }
}

#[tokio::test]
async fn tenant_concurrent_run_quota_caps_leases_across_scripts() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_a, version_a) = fresh_script(&store, tenant_id).await;
    let (script_b, version_b) = fresh_script(&store, tenant_id).await;
    store
        .set_tenant_resource_quotas(
            tenant_id,
            TenantResourceQuotas {
                max_concurrent_runs: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let run_a = store
        .insert_pending_run(
            tenant_id,
            script_a,
            version_a,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("tenant-cap-a-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    let run_b = store
        .insert_pending_run(
            tenant_id,
            script_b,
            version_b,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("tenant-cap-b-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let leased = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    let leased_for_tenant: Vec<_> = leased
        .iter()
        .filter(|r| r.id == run_a || r.id == run_b)
        .collect();
    assert_eq!(leased_for_tenant.len(), 1);

    let none_left = store
        .lease_pending_runs("node-b", 30, 10_000)
        .await
        .unwrap();
    assert!(!none_left.iter().any(|r| r.id == run_a || r.id == run_b));

    store
        .finish_run(
            leased_for_tenant[0].id,
            RunStatus::Succeeded,
            Some(1),
            Some(1),
            Some(serde_json::json!(null)),
            None,
        )
        .await
        .unwrap();

    let other_id = if leased_for_tenant[0].id == run_a {
        run_b
    } else {
        run_a
    };
    let after_finish = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    assert!(after_finish.iter().any(|r| r.id == other_id));
}

#[tokio::test]
async fn tenant_cpu_seconds_per_day_quota_blocks_new_leases_once_spent() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    store
        .set_tenant_resource_quotas(
            tenant_id,
            TenantResourceQuotas {
                max_cpu_seconds_per_day: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let spent_run = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("cpu-spent-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    store
        .finish_run(
            spent_run,
            RunStatus::Succeeded,
            Some(1_000),
            Some(1),
            Some(serde_json::json!(null)),
            None,
        )
        .await
        .unwrap();

    let queued_run = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("cpu-next-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();

    let leased = store
        .lease_pending_runs("node-a", 30, 10_000)
        .await
        .unwrap();
    assert!(
        !leased.iter().any(|r| r.id == queued_run),
        "run should stay pending once the tenant has already spent its daily CPU budget"
    );
}

#[tokio::test]
async fn reap_expired_leases_requeues_and_kills_past_max_attempts() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, version_id) = fresh_script(&store, tenant_id).await;
    let key = format!("reap-{}", Uuid::new_v4());
    let run_id = store
        .insert_pending_run(
            tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            serde_json::json!({}),
            &key,
        )
        .await
        .unwrap()
        .unwrap();

    // Lease with a negative TTL so it's already "expired".
    store
        .lease_pending_runs("node-a", -1, 10_000)
        .await
        .unwrap();
    let reaped = store.reap_expired_leases(100).await.unwrap();
    assert!(reaped >= 1);

    let run = store.get_run(run_id).await.unwrap();
    // Default max_attempts for a manual/no-trigger run is 3 (see the SQL
    // in reap_expired_leases); attempt 1 -> 2 is still under that, so it
    // should be back to pending, not dead.
    assert_eq!(run.status, RunStatus::Pending);
}

#[tokio::test]
async fn trigger_lifecycle_and_due_claim() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, _version_id) = fresh_script(&store, tenant_id).await;

    let past: DateTime<Utc> = Utc::now() - chrono::Duration::seconds(60);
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

    let trigger = store.get_trigger(trigger_id).await.unwrap();
    assert_eq!(trigger.kind, TriggerKind::Interval);
    assert_eq!(trigger.interval_ms, Some(60_000));

    let due = store.claim_due_triggers(100).await.unwrap();
    assert!(due.iter().any(|t| t.id == trigger_id));

    let now = Utc::now();
    let next = now + chrono::Duration::milliseconds(60_000);
    store
        .set_trigger_next_run(trigger_id, next, now)
        .await
        .unwrap();

    // No longer due immediately after being advanced into the future.
    let due_again = store.claim_due_triggers(100).await.unwrap();
    assert!(!due_again.iter().any(|t| t.id == trigger_id));
}

#[tokio::test]
async fn kv_get_set_delete_list_and_ttl_expiry() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (script_id, _version_id) = fresh_script(&store, tenant_id).await;

    assert_eq!(store.kv_get(script_id, "missing").await.unwrap(), None);

    store
        .kv_set(script_id, "a", serde_json::json!({"x": 1}), None)
        .await
        .unwrap();
    store
        .kv_set(script_id, "b", serde_json::json!(2), None)
        .await
        .unwrap();
    assert_eq!(
        store.kv_get(script_id, "a").await.unwrap(),
        Some(serde_json::json!({"x": 1}))
    );

    let keys = store.kv_list(script_id, "").await.unwrap();
    assert_eq!(keys, vec!["a".to_string(), "b".to_string()]);

    store.kv_delete(script_id, "a").await.unwrap();
    assert_eq!(store.kv_get(script_id, "a").await.unwrap(), None);

    // Already-expired TTL (negative seconds) must read back as absent.
    store
        .kv_set(script_id, "c", serde_json::json!(3), Some(-1))
        .await
        .unwrap();
    assert_eq!(store.kv_get(script_id, "c").await.unwrap(), None);
}

#[tokio::test]
async fn api_key_authenticates_to_the_right_tenant_and_rejects_garbage() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;

    let (_id, raw_key) = store
        .create_api_key(tenant_id, "test key", &["*".to_string()])
        .await
        .unwrap();
    assert_eq!(raw_key.len(), 64, "32 random bytes hex-encoded is 64 chars");

    let authed = store.authenticate_api_key(&raw_key).await.unwrap();
    assert_eq!(authed, Some(tenant_id));

    let garbage = store.authenticate_api_key("not-a-real-key").await.unwrap();
    assert_eq!(garbage, None);
}

#[tokio::test]
async fn revoked_api_key_no_longer_authenticates() {
    let store = store().await;
    let tenant_id = fresh_tenant(&store).await;
    let (id, raw_key) = store
        .create_api_key(tenant_id, "test key", &[])
        .await
        .unwrap();
    assert_eq!(
        store.authenticate_api_key(&raw_key).await.unwrap(),
        Some(tenant_id)
    );

    sqlx::query("update api_keys set revoked_at = now() where id = $1")
        .bind(id)
        .execute(store.pool())
        .await
        .unwrap();

    assert_eq!(store.authenticate_api_key(&raw_key).await.unwrap(), None);
}
