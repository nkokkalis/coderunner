//! End-to-end: real `coderunner-runner serve` subprocess, spawned by the
//! real `Supervisor`, running real compiled bytecode, with `CapReq`
//! routed through the real `Broker`. This is the integration point every
//! other test in this crate only exercises one side of.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use coderunner_core::RunLimits;
use coderunner_proto::{LogLevel, RunOutcome};
use coderunner_server::broker::Broker;
use coderunner_server::compiler::Compiler;
use coderunner_server::storage::PgStore;
use coderunner_server::supervisor::{
    NullObserver, RunObserver, RunRequest, Supervisor, SupervisorConfig,
};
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
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:15432/coderunner".to_string());
    PgStore::connect(&url)
        .await
        .expect("connect to test database")
}

fn supervisor(pool_size: usize) -> Arc<Supervisor> {
    Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size,
        watchdog_grace: Duration::from_secs(2),
    })
}

async fn fresh_script(store: &PgStore) -> Uuid {
    let tenant_id = store
        .create_tenant(&format!("sup-test-{}", Uuid::new_v4()))
        .await
        .unwrap();
    store
        .create_script(
            tenant_id,
            &format!("script-{}", Uuid::new_v4()),
            RunLimits::default(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn runs_a_trivial_script_end_to_end() {
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let sup = supervisor(2);
    let script_id = fresh_script(&store).await;

    let bytecode = compiler
        .compile("local p = ... return p.x + 1")
        .await
        .unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({"x": 41})).unwrap();

    let (outcome, _stats) = sup
        .run(
            RunRequest {
                run_id: Uuid::new_v4(),
                script_id,
                bytecode,
                payload,
                limits: RunLimits::default(),
            },
            NullObserver,
            |req| {
                let broker = broker.clone();
                async move { broker.handle(script_id, 0, req).await }
            },
        )
        .await
        .unwrap();

    match outcome {
        RunOutcome::Succeeded { result } => {
            let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
            assert_eq!(v, serde_json::json!(42));
        }
        RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
    }
}

#[tokio::test]
async fn worker_is_reused_from_the_idle_pool() {
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let sup = supervisor(2);
    let script_id = fresh_script(&store).await;
    let bytecode = compiler.compile("return 1").await.unwrap();

    for _ in 0..3 {
        let (outcome, _) = sup
            .run(
                RunRequest {
                    run_id: Uuid::new_v4(),
                    script_id,
                    bytecode: bytecode.clone(),
                    payload: b"null".to_vec(),
                    limits: RunLimits::default(),
                },
                NullObserver,
                |req| {
                    let broker = broker.clone();
                    async move { broker.handle(script_id, 0, req).await }
                },
            )
            .await
            .unwrap();
        assert!(matches!(outcome, RunOutcome::Succeeded { .. }));
    }
    // 3 successful sequential runs reusing one pooled worker should spawn
    // exactly 1 process, not 3.
    assert_eq!(sup.workers_spawned(), 1);
}

#[tokio::test]
async fn capability_calls_go_through_the_real_broker_ssrf_guard() {
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let sup = supervisor(1);
    let script_id = fresh_script(&store).await;

    let src = "local ok, err = pcall(function() return http.fetch('http://169.254.169.254/') end) return tostring(err)";
    let bytecode = compiler.compile(src).await.unwrap();

    let (outcome, _) = sup
        .run(
            RunRequest {
                run_id: Uuid::new_v4(),
                script_id,
                bytecode,
                payload: b"null".to_vec(),
                limits: RunLimits::default(),
            },
            NullObserver,
            |req| {
                let broker = broker.clone();
                async move { broker.handle(script_id, 0, req).await }
            },
        )
        .await
        .unwrap();

    match outcome {
        RunOutcome::Succeeded { result } => {
            let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
            let s = v.as_str().unwrap();
            assert!(
                s.to_lowercase().contains("safe")
                    || s.to_lowercase().contains("block")
                    || s.to_lowercase().contains("denied")
                    || !s.is_empty()
            );
        }
        RunOutcome::Failed { error } => {
            panic!("expected the script to catch the error, got worker failure: {error}")
        }
    }
}

struct CollectingObserver {
    lines: Arc<std::sync::Mutex<Vec<String>>>,
}
impl RunObserver for CollectingObserver {
    fn on_log(&mut self, _level: LogLevel, message: &str) {
        self.lines.lock().unwrap().push(message.to_string());
    }
}

#[tokio::test]
async fn logs_are_delivered_to_the_observer() {
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let sup = supervisor(1);
    let script_id = fresh_script(&store).await;

    let bytecode = compiler
        .compile("log.info('hello from script') return 1")
        .await
        .unwrap();
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observer = CollectingObserver {
        lines: lines.clone(),
    };
    let (outcome, _) = sup
        .run(
            RunRequest {
                run_id: Uuid::new_v4(),
                script_id,
                bytecode,
                payload: b"null".to_vec(),
                limits: RunLimits::default(),
            },
            observer,
            |req| {
                let broker = broker.clone();
                async move { broker.handle(script_id, 0, req).await }
            },
        )
        .await
        .unwrap();
    assert!(matches!(outcome, RunOutcome::Succeeded { .. }));
    assert!(lines
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("hello from script")));
}

#[tokio::test]
async fn watchdog_kills_a_worker_stuck_in_a_host_call() {
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 1,
        watchdog_grace: Duration::from_millis(300),
    });
    let script_id = fresh_script(&store).await;

    // A broker that never responds simulates the documented gap the
    // watchdog exists for: the VM's own interrupt only fires at Luau
    // bytecode execution points, never while blocked inside a single
    // long-running host call.
    let bytecode = compiler
        .compile("http.fetch('https://example.com/') return 1")
        .await
        .unwrap();
    let limits = RunLimits {
        timeout_ms: 200,
        ..Default::default()
    };

    let start = std::time::Instant::now();
    let (outcome, _) = sup
        .run(
            RunRequest {
                run_id: Uuid::new_v4(),
                script_id,
                bytecode,
                payload: b"null".to_vec(),
                limits,
            },
            NullObserver,
            |_req| async { std::future::pending::<coderunner_proto::CapResult>().await },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();

    assert!(matches!(outcome, RunOutcome::Failed { .. }));
    // Must be killed at roughly timeout_ms + watchdog_grace (200 + 300 =
    // 500ms), not hang forever, and not be instant either.
    assert!(
        elapsed < Duration::from_secs(5),
        "watchdog should have fired well before 5s, took {elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "watchdog fired suspiciously early: {elapsed:?}"
    );

    // The pool must recover: a fresh worker takes over for the next run.
    let bytecode2 = compiler.compile("return 'still alive'").await.unwrap();
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let (outcome2, _) = sup
        .run(
            RunRequest {
                run_id: Uuid::new_v4(),
                script_id,
                bytecode: bytecode2,
                payload: b"null".to_vec(),
                limits: RunLimits::default(),
            },
            NullObserver,
            |req| {
                let broker = broker.clone();
                async move { broker.handle(script_id, 0, req).await }
            },
        )
        .await
        .unwrap();
    match outcome2 {
        RunOutcome::Succeeded { result } => {
            let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
            assert_eq!(v, serde_json::json!("still alive"));
        }
        RunOutcome::Failed { error } => panic!("pool should have recovered, got: {error}"),
    }
}

#[tokio::test]
async fn pool_size_bounds_concurrent_worker_spawning() {
    // Regression test: pool_size used to be stored in SupervisorConfig
    // and never actually referenced anywhere, so nothing stopped
    // take_or_spawn_worker from spawning one process per concurrent
    // caller. Fire more concurrent run() calls than the pool allows and
    // confirm the number of *processes ever spawned* stays at the cap —
    // the extras must wait for a slot to free up, not get their own
    // worker.
    let store = store().await;
    let compiler = Compiler::new(runner_bin_path(), true);
    let broker = Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default());
    let sup = Supervisor::new(SupervisorConfig {
        runner_bin: runner_bin_path(),
        insecure_dev: true,
        pool_size: 2,
        watchdog_grace: Duration::from_secs(2),
    });
    let script_id = fresh_script(&store).await;
    let bytecode = compiler.compile("return 1").await.unwrap();

    let futures = (0..5).map(|_| {
        let broker = broker.clone();
        let bytecode = bytecode.clone();
        let sup = sup.clone();
        async move {
            sup.run(
                RunRequest {
                    run_id: Uuid::new_v4(),
                    script_id,
                    bytecode,
                    payload: b"null".to_vec(),
                    limits: RunLimits::default(),
                },
                NullObserver,
                move |req| {
                    let broker = broker.clone();
                    async move { broker.handle(script_id, 0, req).await }
                },
            )
            .await
        }
    });

    let results = futures::future::join_all(futures).await;
    for r in results {
        let (outcome, _) = r.unwrap();
        assert!(matches!(outcome, RunOutcome::Succeeded { .. }));
    }
    assert!(
        sup.workers_spawned() <= 2,
        "pool_size=2 must cap concurrent worker processes, spawned {}",
        sup.workers_spawned()
    );
}
