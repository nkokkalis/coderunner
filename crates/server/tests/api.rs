//! HTTP-level tests via `tower::ServiceExt::oneshot` — no bound TCP port
//! needed since `axum::Router` is itself a `tower::Service`. Real
//! Postgres and a real compiler subprocess underneath, same as every
//! other integration test in this crate.

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use coderunner_server::api::{router, AppState};
use coderunner_server::compiler::Compiler;
use coderunner_server::rate_limit::{RateLimitConfig, RateLimiter};
use coderunner_server::scheduler::{retention_tick, SchedulerConfig};
use coderunner_server::storage::{PgStore, TenantResourceQuotas};
use tower::ServiceExt;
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

async fn test_app() -> (axum::Router, PgStore, String) {
    test_app_with_limits(
        RateLimiter::new(RateLimitConfig::new(20.0, 40)),
        RateLimiter::new(RateLimitConfig::new(10.0, 20)),
    )
    .await
}

async fn test_app_with_limits(
    api_rate_limiter: RateLimiter<coderunner_core::TenantId>,
    webhook_rate_limiter: RateLimiter<String>,
) -> (axum::Router, PgStore, String) {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:dev@localhost:5432/coderunner".to_string());
    let store = PgStore::connect_with_max_connections(&url, 4)
        .await
        .expect("connect to test database");
    let tenant_id = store
        .create_tenant(&format!("api-test-{}", Uuid::new_v4()))
        .await
        .unwrap();
    let (_key_id, raw_key) = store
        .create_api_key(tenant_id, "test", &["*".to_string()])
        .await
        .unwrap();
    let compiler = Compiler::new(runner_bin_path(), true);
    // Not install_recorder(): that sets the process-global recorder,
    // which can only happen once per test binary, but every test in this
    // file calls setup(). A local, uninstalled handle is all /metrics
    // needs to render something.
    let metrics_handle = metrics_exporter_prometheus::PrometheusBuilder::new()
        .build_recorder()
        .handle();
    let app = router(AppState {
        store: store.clone(),
        compiler,
        metrics_handle,
        api_rate_limiter,
        webhook_rate_limiter,
    });
    (app, store, raw_key)
}

fn req(
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(k) = key {
        b = b.header("Authorization", format!("Bearer {k}"));
    }
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn missing_auth_header_is_rejected() {
    let (app, _store, _key) = test_app().await;
    let resp = app
        .oneshot(req("GET", "/v1/scripts", None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_key_is_rejected() {
    let (app, _store, _key) = test_app().await;
    let resp = app
        .oneshot(req("GET", "/v1/scripts", Some("not-a-real-key"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn create_and_get_script() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "hello"})),
        ))
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let id = body_json(create).await["id"].as_str().unwrap().to_string();

    let get = app
        .oneshot(req("GET", &format!("/v1/scripts/{id}"), Some(&key), None))
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    let v = body_json(get).await;
    assert_eq!(v["name"], "hello");
}

#[tokio::test]
async fn cross_tenant_access_returns_404_not_403() {
    let (app, store, _key) = test_app().await;
    let other_tenant = store
        .create_tenant(&format!("other-{}", Uuid::new_v4()))
        .await
        .unwrap();
    let (_id, other_key) = store
        .create_api_key(other_tenant, "other", &[])
        .await
        .unwrap();

    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&other_key),
            Some(serde_json::json!({"name": "not-yours"})),
        ))
        .await
        .unwrap();
    let script_id = body_json(create).await["id"].as_str().unwrap().to_string();

    let (_app2, _store2, my_key) = test_app().await;
    let get = app
        .oneshot(req(
            "GET",
            &format!("/v1/scripts/{script_id}"),
            Some(&my_key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn valid_source_creates_a_version_invalid_source_is_rejected() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "s"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();

    let ok = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);

    let bad = app
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "this is not luau {{{"})),
        ))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn manual_run_is_idempotent_on_client_supplied_key() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "s"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();

    // Random per test *execution* (not per call — both calls below reuse
    // this same value on purpose, that's what exercises idempotency) so
    // reruns against the same persistent dev database don't collide with
    // a leftover row from a previous run.
    let body = serde_json::json!({"payload": {}, "idempotency_key": format!("fixed-key-{}", Uuid::new_v4())});
    let first = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/run"),
            Some(&key),
            Some(body.clone()),
        ))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::ACCEPTED);

    let second = app
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/run"),
            Some(&key),
            Some(body),
        ))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn manual_run_returns_429_when_tenant_run_creation_quota_is_exhausted() {
    let (app, store, key) = test_app().await;
    let tenant_id = store.authenticate_api_key(&key).await.unwrap().unwrap();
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

    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "quota-run"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();

    let first = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/run"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::ACCEPTED);

    let limited = app
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/run"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body_json(limited).await["error"],
        "run creation rate quota exceeded for this tenant; try again later"
    );
}

#[tokio::test]
async fn run_without_an_active_version_is_rejected() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "no-version"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();

    let run = app
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/run"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(run.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn interval_trigger_requires_interval_ms() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "s"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();

    let missing = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/triggers"),
            Some(&key),
            Some(serde_json::json!({"kind": "interval"})),
        ))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

    let ok = app
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/triggers"),
            Some(&key),
            Some(serde_json::json!({"kind": "interval", "interval_ms": 60000})),
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn event_trigger_source_is_derived_from_the_authenticated_tenant() {
    // Regression test: event_source used to be an arbitrary caller-
    // supplied string, so nothing stopped a tenant from subscribing an
    // Event trigger to another tenant's subject namespace (isolation
    // rested entirely on tenant ids being hard to guess). Now the API
    // only accepts a `topic` and derives the full tenant-scoped subject
    // itself, the same way Broker::emit does when publishing.
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "s"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();
    let script = body_json(
        app.clone()
            .oneshot(req("GET", &format!("/v1/scripts/{id}"), Some(&key), None))
            .await
            .unwrap(),
    )
    .await;
    let tenant_id = script["tenant_id"].as_str().unwrap().to_string();

    let missing_topic = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/triggers"),
            Some(&key),
            Some(serde_json::json!({"kind": "event"})),
        ))
        .await
        .unwrap();
    assert_eq!(missing_topic.status(), StatusCode::BAD_REQUEST);

    // Even if a caller tries to smuggle an event_source directly, only
    // `topic` is part of the request schema — unknown fields are just
    // ignored by serde's default behavior, not honored.
    let created = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/triggers"),
            Some(&key),
            Some(serde_json::json!({"kind": "event", "topic": "orders.created", "event_source": "coderunner.events.someone-elses-tenant.orders.created"})),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    let triggers = body_json(
        app.oneshot(req(
            "GET",
            &format!("/v1/scripts/{id}/triggers"),
            Some(&key),
            None,
        ))
        .await
        .unwrap(),
    )
    .await;
    let event_source = triggers[0]["event_source"].as_str().unwrap();
    assert_eq!(
        event_source,
        format!("coderunner.events.{tenant_id}.orders.created")
    );
}

#[tokio::test]
async fn webhook_ingress_accepts_valid_token_and_rejects_unknown() {
    let (app, _store, key) = test_app().await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "hook-test"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();
    let hook = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/webhooks"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(hook.status(), StatusCode::CREATED);
    let token = body_json(hook).await["token"].as_str().unwrap().to_string();

    let fired = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/hooks/{token}"),
            None,
            Some(serde_json::json!({"hello": "world"})),
        ))
        .await
        .unwrap();
    assert_eq!(fired.status(), StatusCode::ACCEPTED);

    let unknown = app
        .oneshot(req(
            "POST",
            "/hooks/not-a-real-token",
            None,
            Some(serde_json::json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn health_and_ready_need_no_auth() {
    let (app, _store, _key) = test_app().await;
    let health = app
        .clone()
        .oneshot(req("GET", "/healthz", None, None))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let ready = app
        .oneshot(req("GET", "/readyz", None, None))
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
}

#[tokio::test]
async fn memory_bytes_above_the_worker_ceiling_is_rejected() {
    let (app, _store, key) = test_app().await;
    let over_limit = coderunner_core::MAX_MEMORY_BYTES + 1;
    let resp = app
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "too-much-memory", "memory_bytes": over_limit})),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn memory_bytes_at_the_worker_ceiling_is_accepted() {
    let (app, _store, key) = test_app().await;
    let resp = app
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "max-memory", "memory_bytes": coderunner_core::MAX_MEMORY_BYTES})),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn api_rate_limit_returns_429_and_refills() {
    let (app, _store, key) = test_app_with_limits(
        RateLimiter::new(RateLimitConfig::new(20.0, 1)),
        RateLimiter::new(RateLimitConfig::new(20.0, 20)),
    )
    .await;

    let first = app
        .clone()
        .oneshot(req("GET", "/v1/scripts", Some(&key), None))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let limited = app
        .clone()
        .oneshot(req("GET", "/v1/scripts", Some(&key), None))
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body_json(limited).await["error"],
        "API rate limit exceeded for this tenant; try again later"
    );

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let refilled = app
        .oneshot(req("GET", "/v1/scripts", Some(&key), None))
        .await
        .unwrap();
    assert_eq!(refilled.status(), StatusCode::OK);
}

#[tokio::test]
async fn webhook_rate_limit_returns_429_and_refills() {
    let (app, _store, key) = test_app_with_limits(
        RateLimiter::new(RateLimitConfig::new(20.0, 20)),
        RateLimiter::new(RateLimitConfig::new(20.0, 1)),
    )
    .await;
    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": "hook-rate-limit"})),
        ))
        .await
        .unwrap();
    let id = body_json(create).await["id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();
    let hook = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{id}/webhooks"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(hook.status(), StatusCode::CREATED);
    let token = body_json(hook).await["token"].as_str().unwrap().to_string();

    let first = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/hooks/{token}"),
            None,
            Some(serde_json::json!({"hello": "world"})),
        ))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::ACCEPTED);

    let limited = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/hooks/{token}"),
            None,
            Some(serde_json::json!({"hello": "again"})),
        ))
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body_json(limited).await["error"],
        "webhook rate limit exceeded for this token; try again later"
    );

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let refilled = app
        .oneshot(req(
            "POST",
            &format!("/hooks/{token}"),
            None,
            Some(serde_json::json!({"hello": "refilled"})),
        ))
        .await
        .unwrap();
    assert_eq!(refilled.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn run_logs_endpoint_survives_retention_cleanup_of_unrelated_old_data() {
    let (app, store, key) = test_app().await;

    let create = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/scripts",
            Some(&key),
            Some(serde_json::json!({"name": format!("logs-{}", Uuid::new_v4())})),
        ))
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let script_id = body_json(create).await["id"].as_str().unwrap().to_string();

    let version = app
        .clone()
        .oneshot(req(
            "POST",
            &format!("/v1/scripts/{script_id}/versions"),
            Some(&key),
            Some(serde_json::json!({"source": "return 1"})),
        ))
        .await
        .unwrap();
    assert_eq!(version.status(), StatusCode::CREATED);

    let script = store.get_script(script_id.parse().unwrap()).await.unwrap();
    let recent_run_id = store
        .insert_pending_run(
            script.tenant_id,
            script.id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("recent-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    store
        .append_run_log(recent_run_id, "info", "recent log 1")
        .await
        .unwrap();
    store
        .append_run_log(recent_run_id, "info", "recent log 2")
        .await
        .unwrap();

    let before = app
        .clone()
        .oneshot(req(
            "GET",
            &format!("/v1/runs/{recent_run_id}/logs"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::OK);
    let before_body = body_json(before).await;
    assert_eq!(before_body.as_array().unwrap().len(), 2);
    assert_eq!(before_body[0]["message"], "recent log 1");
    assert_eq!(before_body[1]["message"], "recent log 2");

    let old_day = (Utc::now() - chrono::Duration::days(40)).date_naive();
    store.ensure_run_logs_partition(old_day).await.unwrap();
    let old_run_id = store
        .insert_pending_run(
            script.tenant_id,
            script.id,
            script.active_version_id.unwrap(),
            None,
            None,
            0,
            serde_json::json!({}),
            &format!("old-{}", Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    sqlx::query("insert into run_logs (run_id, ts, level, message) values ($1, $2, $3, $4)")
        .bind(old_run_id)
        .bind(Utc::now() - chrono::Duration::days(40))
        .bind("info")
        .bind("expired log")
        .execute(store.pool())
        .await
        .unwrap();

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
    assert!(dropped >= 1);

    let old_remaining: (i64,) = sqlx::query_as("select count(*) from run_logs where run_id = $1")
        .bind(old_run_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(old_remaining.0, 0);

    let recent_remaining: (i64,) =
        sqlx::query_as("select count(*) from run_logs where run_id = $1")
            .bind(recent_run_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(recent_remaining.0, 2);

    let after = app
        .oneshot(req(
            "GET",
            &format!("/v1/runs/{recent_run_id}/logs"),
            Some(&key),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);
    let after_body = body_json(after).await;
    assert_eq!(after_body, before_body);
}
