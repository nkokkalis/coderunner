//! Real NATS JetStream server required (see compose.yaml / the README's
//! local dev instructions) — `NATS_URL` env var, defaults to the local
//! dev instance. Each test uses its own stream/consumer/subject so tests
//! can run concurrently without stepping on each other's messages.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use coderunner_core::{MisfirePolicy, OverlapPolicy, RunLimits, TriggerKind, CHAIN_DEPTH_HEADER};
use coderunner_server::events::{run_event_loop, EventSourceConfig};
use coderunner_server::storage::PgStore;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

static NATS_SERVER_LOCK: RwLock<()> = RwLock::const_new(());

async fn store() -> PgStore {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    PgStore::connect_with_max_connections(&url, 4)
        .await
        .expect("connect to test database")
}

fn nats_url() -> String {
    std::env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:14222".to_string())
}

fn compose_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compose.yaml")
}

fn resolve_nats_container() -> String {
    if let Ok(name) = std::env::var("CODERUNNER_TEST_NATS_CONTAINER") {
        return name;
    }

    let nats_url = nats_url();
    let port = nats_url
        .rsplit_once(':')
        .map(|(_, port)| port)
        .expect("NATS_URL should include an explicit port");

    // `docker ps --filter publish=<port>` isn't portable: real Docker
    // supports it, but Podman's `docker`-compatibility shim rejects it
    // outright ("Error: publish is an invalid filter") -- confirmed by
    // actually running it, not assumed. List names+ports and match the
    // host port client-side instead, which both runtimes format
    // identically (`0.0.0.0:<host>-><container>/tcp[, ...]`).
    let output = Command::new("docker")
        .args(["ps", "--format", "{{.Names}}\t{{.Ports}}"])
        .output()
        .expect("run docker ps to discover the NATS container");
    assert!(
        output.status.success(),
        "docker ps failed while discovering the NATS container"
    );

    let output = String::from_utf8(output.stdout).expect("docker ps output should be UTF-8");
    let host_port_prefix = format!(":{port}->");
    let mut names = output
        .lines()
        .filter(|line| line.contains(&host_port_prefix))
        .filter_map(|line| line.split('\t').next())
        .map(str::to_owned);
    let name = names
        .next()
        .unwrap_or_else(|| panic!("no running Docker container publishes NATS_URL port {port}"));
    assert!(
        names.next().is_none(),
        "multiple Docker containers publish NATS_URL port {port}; set CODERUNNER_TEST_NATS_CONTAINER to disambiguate"
    );
    name
}

fn control_nats(action: &str, container_name: &str) {
    let compose_args: &[&str] = match action {
        "stop" => &["stop", "-t", "0", "nats"],
        "start" => &["start", "nats"],
        other => panic!("unsupported NATS control action: {other}"),
    };
    let compose_status = Command::new("docker")
        .args(["compose", "-f"])
        .arg(compose_file())
        .args(compose_args)
        .status();
    if matches!(compose_status, Ok(status) if status.success()) {
        return;
    }

    let docker_status = match action {
        "stop" => Command::new("docker")
            .args(["stop", "-t", "0", container_name])
            .status(),
        "start" => Command::new("docker")
            .args(["start", container_name])
            .status(),
        _ => unreachable!(),
    };
    if matches!(docker_status, Ok(status) if status.success()) {
        return;
    }

    panic!(
        "failed to {action} local NATS with docker compose {:?} or docker container {:?}",
        compose_args, container_name
    );
}

async fn wait_for_run_count(store: &PgStore, script_id: Uuid, expected: usize) {
    for _ in 0..100 {
        if store.list_runs(script_id, 10).await.unwrap().len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("expected at least {expected} run(s) within 10s");
}

async fn wait_for_nats(url: &str) {
    for _ in 0..100 {
        if async_nats::connect(url).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("expected NATS at {url} to become reachable within 10s");
}

async fn fresh_script(store: &PgStore) -> Uuid {
    let tenant_id = store
        .create_tenant(&format!("events-test-{}", Uuid::new_v4()))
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
    store
        .create_script_version(
            script_id,
            "return 1",
            &coderunner_server::storage::sha256(b"return 1"),
            &[1],
            1,
        )
        .await
        .unwrap();
    script_id
}

#[tokio::test]
async fn nats_message_creates_a_pending_run_for_matching_trigger() {
    let _nats_guard = NATS_SERVER_LOCK.read().await;
    let store = store().await;
    let script_id = fresh_script(&store).await;
    let subject = format!("coderunner.events.test.{}", Uuid::new_v4());

    store
        .create_trigger(
            script_id,
            TriggerKind::Event,
            None,
            None,
            None,
            Some(&subject),
            MisfirePolicy::Skip,
            OverlapPolicy::Allow,
            None,
        )
        .await
        .unwrap();

    let cfg = EventSourceConfig {
        nats_url: nats_url(),
        stream_name: format!("test-stream-{}", Uuid::new_v4()),
        subject_filter: subject.clone(),
        consumer_name: format!("test-consumer-{}", Uuid::new_v4()),
    };

    let shutdown = CancellationToken::new();
    let loop_handle = tokio::spawn(run_event_loop(store.clone(), cfg.clone(), shutdown.clone()));

    // Give the consumer a moment to attach before publishing.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let client = async_nats::connect(&cfg.nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    js.publish(
        subject.clone(),
        serde_json::json!({"order_id": 42}).to_string().into(),
    )
    .await
    .unwrap()
    .await
    .unwrap();

    // Poll for the run to show up rather than a fixed sleep-then-check,
    // since event delivery + insert is async on both ends.
    let mut found = None;
    for _ in 0..50 {
        let runs = store.list_runs(script_id, 10).await.unwrap();
        if let Some(r) = runs.into_iter().next() {
            found = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), loop_handle).await;

    let run = found.expect("expected a run to be created from the NATS message within 5s");
    assert_eq!(run.payload, serde_json::json!({"order_id": 42}));
    assert!(run.idempotency_key.starts_with(&format!("nats:{subject}:")));
    assert_eq!(run.chain_depth, 0);
}

#[tokio::test]
async fn message_on_unsubscribed_subject_creates_no_run() {
    let _nats_guard = NATS_SERVER_LOCK.read().await;
    let store = store().await;
    let script_id = fresh_script(&store).await;
    let subject = format!("coderunner.events.test.{}", Uuid::new_v4());
    // Deliberately no trigger created for this subject.

    let cfg = EventSourceConfig {
        nats_url: nats_url(),
        stream_name: format!("test-stream-{}", Uuid::new_v4()),
        subject_filter: subject.clone(),
        consumer_name: format!("test-consumer-{}", Uuid::new_v4()),
    };
    let shutdown = CancellationToken::new();
    let loop_handle = tokio::spawn(run_event_loop(store.clone(), cfg.clone(), shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let client = async_nats::connect(&cfg.nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    js.publish(subject, serde_json::json!({}).to_string().into())
        .await
        .unwrap()
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), loop_handle).await;

    assert_eq!(store.list_runs(script_id, 10).await.unwrap().len(), 0);
}

#[tokio::test]
async fn chain_depth_header_is_carried_into_created_runs() {
    let _nats_guard = NATS_SERVER_LOCK.read().await;
    let store = store().await;
    let script_id = fresh_script(&store).await;
    let subject = format!("coderunner.events.test.{}", Uuid::new_v4());

    store
        .create_trigger(
            script_id,
            TriggerKind::Event,
            None,
            None,
            None,
            Some(&subject),
            MisfirePolicy::Skip,
            OverlapPolicy::Allow,
            None,
        )
        .await
        .unwrap();

    let cfg = EventSourceConfig {
        nats_url: nats_url(),
        stream_name: format!("test-stream-{}", Uuid::new_v4()),
        subject_filter: subject.clone(),
        consumer_name: format!("test-consumer-{}", Uuid::new_v4()),
    };

    let shutdown = CancellationToken::new();
    let loop_handle = tokio::spawn(run_event_loop(store.clone(), cfg.clone(), shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let client = async_nats::connect(&cfg.nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(CHAIN_DEPTH_HEADER, "3");
    js.publish_with_headers(
        subject.clone(),
        headers,
        serde_json::json!({"order_id": 42}).to_string().into(),
    )
    .await
    .unwrap()
    .await
    .unwrap();

    let mut found = None;
    for _ in 0..50 {
        let runs = store.list_runs(script_id, 10).await.unwrap();
        if let Some(r) = runs.into_iter().next() {
            found = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), loop_handle).await;

    let run = found.expect("expected a run to be created from the NATS message within 5s");
    assert_eq!(run.chain_depth, 3);
}

#[tokio::test]
async fn event_loop_reconnects_after_nats_restart() {
    let _nats_guard = NATS_SERVER_LOCK.write().await;
    let store = store().await;
    let script_id = fresh_script(&store).await;
    let subject = format!("coderunner.events.test.{}", Uuid::new_v4());
    let nats_container = resolve_nats_container();

    assert!(
        matches!(
            nats_url().as_str(),
            "nats://localhost:14222" | "nats://localhost:4222"
        ),
        "restart test expects a local dev NATS instance"
    );

    store
        .create_trigger(
            script_id,
            TriggerKind::Event,
            None,
            None,
            None,
            Some(&subject),
            MisfirePolicy::Skip,
            OverlapPolicy::Allow,
            None,
        )
        .await
        .unwrap();

    let cfg = EventSourceConfig {
        nats_url: nats_url(),
        stream_name: format!("test-stream-{}", Uuid::new_v4()),
        subject_filter: subject.clone(),
        consumer_name: format!("test-consumer-{}", Uuid::new_v4()),
    };

    let shutdown = CancellationToken::new();
    let loop_handle = tokio::spawn(run_event_loop(store.clone(), cfg.clone(), shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let client = async_nats::connect(&cfg.nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    js.publish(
        subject.clone(),
        serde_json::json!({"step": 1}).to_string().into(),
    )
    .await
    .unwrap()
    .await
    .unwrap();
    wait_for_run_count(&store, script_id, 1).await;

    control_nats("stop", &nats_container);
    tokio::time::sleep(Duration::from_secs(3)).await;
    control_nats("start", &nats_container);
    wait_for_nats(&cfg.nats_url).await;

    assert!(
        !loop_handle.is_finished(),
        "event loop task should keep retrying after NATS restarts"
    );

    let client = async_nats::connect(&cfg.nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    js.publish(subject, serde_json::json!({"step": 2}).to_string().into())
        .await
        .unwrap()
        .await
        .unwrap();
    wait_for_run_count(&store, script_id, 2).await;

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), loop_handle).await;

    let runs = store.list_runs(script_id, 10).await.unwrap();
    assert_eq!(runs.len(), 2);
    assert!(runs
        .iter()
        .any(|run| run.payload == serde_json::json!({"step": 1})));
    assert!(runs
        .iter()
        .any(|run| run.payload == serde_json::json!({"step": 2})));
}
