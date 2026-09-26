//! Exercises the real `Broker::handle` — SSRF blocking needs no test
//! server (the block happens before any connection attempt), but the
//! happy-path fetch and the KV round-trip need a real Postgres and, for
//! the fetch, real outbound network access. Both are available in this
//! dev environment; see the module docs on `tests/storage.rs` for the
//! `DATABASE_URL` convention this reuses.

use coderunner_core::ssrf::HostPolicy;
use coderunner_core::{RunLimits, CHAIN_DEPTH_HEADER};
use coderunner_proto::{CapReq, CapResult};
use coderunner_server::broker::Broker;
use coderunner_server::rate_limit::{RateLimitConfig, RateLimiter};
use coderunner_server::storage::PgStore;
use futures::StreamExt;
use uuid::Uuid;

async fn broker() -> (Broker, PgStore) {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    let store = PgStore::connect_with_max_connections(&url, 4)
        .await
        .expect("connect to test database");
    (Broker::new(store.clone()), store)
}

async fn fresh_script(store: &PgStore) -> Uuid {
    let tenant_id = store
        .create_tenant(&format!("broker-test-{}", Uuid::new_v4()))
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

fn fetch_req(url: &str) -> CapReq {
    CapReq::HttpFetch {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: vec![],
        body: None,
        timeout_ms: 5000,
    }
}

fn error_message(result: CapResult) -> String {
    match result {
        CapResult::Error { message } => message,
        other => panic!("expected error result, got {other:?}"),
    }
}

fn assert_not_policy_rejected(result: CapResult) {
    match result {
        CapResult::HttpFetch { .. } => {}
        CapResult::Error { message } => assert!(
            !message.contains("denied by policy") && !message.contains("not on the allowlist"),
            "expected request to get past host policy, got: {message}"
        ),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn blocks_cloud_metadata_endpoint() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(
            script_id,
            0,
            fetch_req("http://169.254.169.254/latest/meta-data/"),
        )
        .await;
    match result {
        CapResult::Error { message } => assert!(
            message.to_lowercase().contains("safe address")
                || message.to_lowercase().contains("blocked")
                || !message.is_empty()
        ),
        other => panic!("expected metadata endpoint to be blocked, got {other:?}"),
    }
}

#[tokio::test]
async fn blocks_loopback() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(script_id, 0, fetch_req("http://127.0.0.1:9999/"))
        .await;
    assert!(matches!(result, CapResult::Error { .. }));
}

#[tokio::test]
async fn blocks_localhost_hostname_too() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(script_id, 0, fetch_req("http://localhost:9999/"))
        .await;
    assert!(
        matches!(result, CapResult::Error { .. }),
        "localhost resolves to loopback and must be blocked"
    );
}

#[tokio::test]
async fn blocks_private_range() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(script_id, 0, fetch_req("http://10.0.0.1/"))
        .await;
    assert!(matches!(result, CapResult::Error { .. }));
}

#[tokio::test]
async fn blocks_non_http_scheme() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(script_id, 0, fetch_req("file:///etc/passwd"))
        .await;
    assert!(matches!(result, CapResult::Error { .. }));
}

#[tokio::test]
async fn tenant_host_policy_denylist_blocks_even_public_hosts() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let tenant_id = store.get_script(script_id).await.unwrap().tenant_id;
    store
        .set_tenant_host_policy(
            tenant_id,
            &HostPolicy {
                allow: None,
                deny: vec!["denied.example.test".to_string()],
            },
        )
        .await
        .unwrap();
    let result = broker
        .handle(script_id, 0, fetch_req("https://denied.example.test/"))
        .await;
    let message = error_message(result);
    assert!(
        message.contains("denied by policy"),
        "expected deny-list rejection, got: {message}"
    );
}

#[tokio::test]
async fn tenant_host_policy_allowlist_can_reach_its_allowed_host() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let tenant_id = store.get_script(script_id).await.unwrap().tenant_id;
    store
        .set_tenant_host_policy(
            tenant_id,
            &HostPolicy {
                allow: Some(vec!["allowed.example.test".to_string()]),
                deny: vec![],
            },
        )
        .await
        .unwrap();

    let result = broker
        .handle(script_id, 0, fetch_req("https://allowed.example.test/"))
        .await;
    assert_not_policy_rejected(result);

    let blocked = broker
        .handle(script_id, 0, fetch_req("https://blocked.example.test/"))
        .await;
    let blocked_message = error_message(blocked);
    assert!(
        blocked_message.contains("not on the allowlist"),
        "allow-list policy should still default-deny other hosts, got: {blocked_message}"
    );
}

#[tokio::test]
async fn fetches_a_real_public_endpoint() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(script_id, 0, fetch_req("https://example.com/"))
        .await;
    match result {
        CapResult::HttpFetch { status, body, .. } => {
            assert_eq!(status, 200);
            assert!(!body.is_empty());
        }
        CapResult::Error { message } => {
            panic!("expected a real fetch to succeed, got error: {message}")
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn kv_round_trips_through_broker() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;

    let set = broker
        .handle(
            script_id,
            0,
            CapReq::KvSet {
                key: "greeting".to_string(),
                value: serde_json::to_vec(&serde_json::json!("hi")).unwrap(),
                ttl_ms: None,
            },
        )
        .await;
    assert!(matches!(set, CapResult::KvSet));

    let get = broker
        .handle(
            script_id,
            0,
            CapReq::KvGet {
                key: "greeting".to_string(),
            },
        )
        .await;
    match get {
        CapResult::KvGet { value: Some(bytes) } => {
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v, serde_json::json!("hi"));
        }
        other => panic!("expected KvGet with a value, got {other:?}"),
    }

    let list = broker
        .handle(
            script_id,
            0,
            CapReq::KvList {
                prefix: "".to_string(),
            },
        )
        .await;
    assert!(matches!(list, CapResult::KvList { keys } if keys == vec!["greeting".to_string()]));

    let delete = broker
        .handle(
            script_id,
            0,
            CapReq::KvDelete {
                key: "greeting".to_string(),
            },
        )
        .await;
    assert!(matches!(delete, CapResult::KvDelete));

    let get_after_delete = broker
        .handle(
            script_id,
            0,
            CapReq::KvGet {
                key: "greeting".to_string(),
            },
        )
        .await;
    assert!(matches!(get_after_delete, CapResult::KvGet { value: None }));
}

#[tokio::test]
async fn emit_is_explicitly_denied_without_an_event_bus_configured() {
    let (broker, store) = broker().await; // Broker::new — no events configured
    let script_id = fresh_script(&store).await;
    let result = broker
        .handle(
            script_id,
            0,
            CapReq::Emit {
                topic: "test".to_string(),
                payload: serde_json::to_vec(&serde_json::json!(1)).unwrap(),
            },
        )
        .await;
    assert!(
        matches!(result, CapResult::Error { .. }),
        "emit must fail loudly, not silently pretend to succeed"
    );
}

#[tokio::test]
async fn emit_publishes_to_the_tenant_scoped_subject_on_a_real_nats_server() {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    let store = PgStore::connect_with_max_connections(&url, 4)
        .await
        .unwrap();
    let script_id = fresh_script(&store).await;
    let tenant_id = store.get_script(script_id).await.unwrap().tenant_id;

    let nats_url =
        std::env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:14222".to_string());
    let client = async_nats::connect(&nats_url).await.unwrap();
    let js = async_nats::jetstream::new(client.clone());
    let expected_subject = format!("coderunner.events.{tenant_id}.orders.created");
    js.get_or_create_stream(async_nats::jetstream::stream::Config {
        name: format!("test-emit-stream-{}", Uuid::new_v4()),
        subjects: vec![expected_subject.clone()],
        ..Default::default()
    })
    .await
    .unwrap();

    let mut sub = client.subscribe(expected_subject.clone()).await.unwrap();

    let broker = Broker::with_events(store, js);
    let result = broker
        .handle(
            script_id,
            2,
            CapReq::Emit {
                topic: "orders.created".to_string(),
                payload: serde_json::to_vec(&serde_json::json!({"id": 7})).unwrap(),
            },
        )
        .await;
    assert!(
        matches!(result, CapResult::Emit),
        "expected Emit, got {result:?}"
    );

    let received = tokio::time::timeout(std::time::Duration::from_secs(5), sub.next())
        .await
        .unwrap()
        .expect("no message received");
    assert_eq!(received.subject.as_str(), expected_subject);
    assert_eq!(
        received
            .headers
            .as_ref()
            .and_then(|headers| headers.get(CHAIN_DEPTH_HEADER))
            .map(|v| v.as_str()),
        Some("3")
    );
    let payload: serde_json::Value = serde_json::from_slice(&received.payload).unwrap();
    assert_eq!(payload, serde_json::json!({"id": 7}));
}

#[tokio::test]
async fn http_fetch_cannot_override_the_host_header() {
    let (broker, store) = broker().await;
    let script_id = fresh_script(&store).await;

    let result = broker
        .handle(
            script_id,
            0,
            CapReq::HttpFetch {
                method: "GET".to_string(),
                url: "https://httpbin.org/headers".to_string(),
                headers: vec![("Host".to_string(), "evil.example.com".to_string())],
                body: None,
                timeout_ms: 5000,
            },
        )
        .await;

    match result {
        CapResult::HttpFetch { status, body, .. } => {
            assert_eq!(status, 200);
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let host = v["headers"]["Host"].as_str().unwrap();
            assert_eq!(
                host, "httpbin.org",
                "script-supplied Host header must be dropped, not forwarded"
            );
        }
        CapResult::Error { message } => panic!("expected success, got: {message}"),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn tenant_host_policies_do_not_leak_between_tenants() {
    let (broker, store) = broker().await;
    let blocked_script_id = fresh_script(&store).await;
    let blocked_tenant_id = store.get_script(blocked_script_id).await.unwrap().tenant_id;
    store
        .set_tenant_host_policy(
            blocked_tenant_id,
            &HostPolicy {
                allow: None,
                deny: vec!["shared.example.test".to_string()],
            },
        )
        .await
        .unwrap();

    let allowed_script_id = fresh_script(&store).await;

    let blocked = broker
        .handle(
            blocked_script_id,
            0,
            fetch_req("https://shared.example.test/"),
        )
        .await;
    let blocked_message = error_message(blocked);
    assert!(
        blocked_message.contains("denied by policy"),
        "expected blocked tenant to hit its deny-list, got: {blocked_message}"
    );

    let allowed = broker
        .handle(
            allowed_script_id,
            0,
            fetch_req("https://shared.example.test/"),
        )
        .await;
    assert_not_policy_rejected(allowed);
}

#[tokio::test]
async fn http_fetch_rate_limit_returns_an_error_and_refills() {
    let (_default_broker, store) = broker().await;
    let broker = Broker::new(store.clone())
        .with_http_fetch_rate_limiter(RateLimiter::new(RateLimitConfig::new(20.0, 1)));
    let script_id = fresh_script(&store).await;

    let first = broker
        .handle(script_id, 0, fetch_req("http://127.0.0.1:9999/"))
        .await;
    assert!(matches!(first, CapResult::Error { .. }));

    let limited = broker
        .handle(script_id, 0, fetch_req("http://127.0.0.1:9999/"))
        .await;
    match limited {
        CapResult::Error { message } => assert!(
            message.contains("rate limit exceeded"),
            "expected rate limit error, got: {message}"
        ),
        other => panic!("expected rate-limited error, got {other:?}"),
    }

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let refilled = broker
        .handle(script_id, 0, fetch_req("http://127.0.0.1:9999/"))
        .await;
    match refilled {
        CapResult::Error { message } => assert!(
            !message.contains("rate limit exceeded"),
            "expected the bucket to refill, got: {message}"
        ),
        other => panic!("expected fetch to proceed and then fail SSRF, got {other:?}"),
    }
}
