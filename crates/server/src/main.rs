use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use coderunner_server::api::{router, AppState};
use coderunner_server::broker::Broker;
use coderunner_server::compiler::Compiler;
use coderunner_server::events::{run_event_loop, EventSourceConfig};
use coderunner_server::rate_limit::{RateLimitConfig, RateLimiter};
use coderunner_server::scheduler::{
    run_dispatcher_loop, run_materializer_loop, run_reaper_loop, SchedulerConfig,
};
use coderunner_server::storage::PgStore;
use coderunner_server::supervisor::{Supervisor, SupervisorConfig};

fn env_var(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}
fn env_parse<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const DEFAULT_API_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(20.0, 40);
const DEFAULT_WEBHOOK_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(10.0, 20);
const DEFAULT_HTTP_FETCH_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(10.0, 20);

/// The runner binary ships in the same container image as this one (see
/// `deploy/k8s/`), conventionally right next to it. `RUNNER_BIN`
/// overrides for local dev where they land in different target dirs.
fn default_runner_bin() -> PathBuf {
    if let Ok(p) = env::var("RUNNER_BIN") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("coderunner-runner");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("coderunner-runner") // fall back to PATH lookup
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let tracing_guard = coderunner_server::telemetry::init_tracing("coderunner-server")?;

    let mut args = env::args().skip(1);
    let result = if let Some(cmd) = args.next() {
        if cmd == "bootstrap-tenant" {
            let name = args.next().ok_or_else(|| {
                anyhow::anyhow!("usage: coderunner-server bootstrap-tenant <name>")
            })?;
            bootstrap_tenant(&name).await
        } else if cmd == "migrate" {
            migrate().await
        } else {
            serve().await
        }
    } else {
        serve().await
    };
    tracing_guard.shutdown();
    result
}

/// Applies pending migrations and exits — `serve()` also runs them on
/// every boot (so a single-binary deployment never needs this), but a
/// standalone command is what lets CI (or a real rollout's migration
/// job, run once before new pods start) get a schema in place without
/// booting the full server and everything it tries to connect to
/// (NATS, binding a port).
async fn migrate() -> anyhow::Result<()> {
    let database_url = env_var(
        "DATABASE_URL",
        "postgres://postgres:postgres@localhost:5432/coderunner",
    );
    let store = PgStore::connect(&database_url).await?;
    sqlx::migrate!("../../migrations").run(store.pool()).await?;
    println!("migrations applied");
    Ok(())
}

/// One-shot CLI helper: create a tenant and print a fresh API key to
/// stdout. There's no UI or self-service signup in this version — this
/// is how an operator gets the very first credential to call the API
/// with at all.
async fn bootstrap_tenant(name: &str) -> anyhow::Result<()> {
    let database_url = env_var(
        "DATABASE_URL",
        "postgres://postgres:postgres@localhost:5432/coderunner",
    );
    let store = PgStore::connect(&database_url).await?;
    let tenant_id = store.create_tenant(name).await?;
    let (_key_id, raw_key) = store
        .create_api_key(tenant_id, "bootstrap", &["*".to_string()])
        .await?;
    println!("tenant_id: {tenant_id}");
    println!("api_key:   {raw_key}");
    println!("(the key is shown once — store it now; only its hash is kept)");
    Ok(())
}

async fn serve() -> anyhow::Result<()> {
    let database_url = env_var(
        "DATABASE_URL",
        "postgres://postgres:postgres@localhost:5432/coderunner",
    );
    let bind_addr = env_var("BIND_ADDR", "0.0.0.0:8080");
    let insecure_dev = env::var("INSECURE_DEV").is_ok();
    let pool_size = env_parse("WORKER_POOL_SIZE", 4usize);
    let termination_grace = Duration::from_secs(env_parse("TERMINATION_GRACE_SECONDS", 30u64));
    let api_rate_limiter = RateLimiter::new(DEFAULT_API_RATE_LIMIT);
    let webhook_rate_limiter = RateLimiter::new(DEFAULT_WEBHOOK_RATE_LIMIT);
    let http_fetch_rate_limiter = RateLimiter::new(DEFAULT_HTTP_FETCH_RATE_LIMIT);

    let store = PgStore::connect(&database_url).await?;
    tracing::info!("running migrations");
    sqlx::migrate!("../../migrations").run(store.pool()).await?;

    let runner_bin = default_runner_bin();
    tracing::info!(?runner_bin, "using runner binary");
    let compiler = Compiler::new(runner_bin.clone(), insecure_dev);
    let supervisor = Supervisor::new(SupervisorConfig {
        runner_bin,
        insecure_dev,
        pool_size,
        watchdog_grace: Duration::from_secs(env_parse("WATCHDOG_GRACE_SECONDS", 10u64)),
    });
    // Separate connection from the one run_event_loop makes below (if
    // NATS_URL is set) — simpler than threading a shared client through
    // both, and an extra idle NATS connection is cheap.
    let broker = match env::var("NATS_URL") {
        Ok(nats_url) => match async_nats::connect(&nats_url).await {
            Ok(client) => Broker::with_events(
                store.clone(),
                coderunner_core::ssrf::HostPolicy::default(),
                async_nats::jetstream::new(client),
            )
            .with_http_fetch_rate_limiter(http_fetch_rate_limiter.clone()),
            Err(e) => {
                tracing::warn!(error = %e, "failed to connect to NATS for emit(); scripts calling emit() will see a clear error");
                Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default())
                    .with_http_fetch_rate_limiter(http_fetch_rate_limiter.clone())
            }
        },
        Err(_) => Broker::new(store.clone(), coderunner_core::ssrf::HostPolicy::default())
            .with_http_fetch_rate_limiter(http_fetch_rate_limiter.clone()),
    };

    let scheduler_config = SchedulerConfig {
        node_id: env_var("NODE_ID", &format!("node-{}", uuid::Uuid::new_v4())),
        materializer_batch: 100,
        misfire_backfill_cap: env_parse("MISFIRE_BACKFILL_CAP", 20usize),
        dispatcher_batch: pool_size as i64,
        lease_seconds: env_parse("LEASE_SECONDS", 300i64),
        reaper_batch: 100,
    };

    let shutdown = tokio_util::sync::CancellationToken::new();

    let materializer = tokio::spawn(run_materializer_loop(
        store.clone(),
        scheduler_config.clone(),
        Duration::from_secs(1),
        shutdown.clone(),
    ));
    let dispatcher = tokio::spawn(run_dispatcher_loop(
        store.clone(),
        supervisor.clone(),
        broker.clone(),
        scheduler_config.clone(),
        Duration::from_millis(200),
        shutdown.clone(),
    ));
    let reaper = tokio::spawn(run_reaper_loop(
        store.clone(),
        scheduler_config.clone(),
        Duration::from_secs(10),
        shutdown.clone(),
    ));

    // NATS is an optional event source (alongside webhooks, which need no
    // extra config) — only spawned if NATS_URL is actually set, so a
    // deployment without a NATS cluster isn't forced to have one. No
    // reconnect/backoff loop here yet: if the connection drops, this task
    // exits and event-based triggers stop firing until the process
    // restarts. Fine for v1, worth revisiting before depending on it for
    // anything latency-sensitive.
    let events = env::var("NATS_URL").ok().map(|nats_url| {
        let cfg = EventSourceConfig {
            nats_url,
            stream_name: env_var("NATS_STREAM_NAME", "coderunner-events"),
            subject_filter: env_var("NATS_SUBJECT_FILTER", "coderunner.events.>"),
            consumer_name: env_var("NATS_CONSUMER_NAME", "coderunner-dispatcher"),
        };
        let store = store.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) = run_event_loop(store, cfg, shutdown).await {
                tracing::error!(error = %e, "event loop exited");
            }
        })
    });

    let metrics_handle = coderunner_server::telemetry::init_metrics()?;
    coderunner_server::telemetry::describe_metrics();

    let draining = Arc::new(AtomicBool::new(false));
    let app = router(AppState {
        store: store.clone(),
        compiler,
        metrics_handle,
        api_rate_limiter,
        webhook_rate_limiter,
    })
    .layer(tower_http::trace::TraceLayer::new_for_http());
    let app = with_draining_readyz(app, draining.clone());

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(%bind_addr, "listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(draining.clone()))
        .await?;

    // axum has already stopped accepting new connections and drained
    // in-flight HTTP requests by the time with_graceful_shutdown returns.
    // Cancel the scheduler loops (each finishes whatever tick is already
    // in progress before actually exiting — see run_*_loop in
    // scheduler.rs) and give them up to termination_grace to do so; if
    // that expires, the process exits anyway and k8s's own SIGKILL-after-
    // terminationGracePeriodSeconds is the final backstop. Any run that
    // was genuinely still executing gets reclaimed by the reaper on
    // whichever node picks it up next, once its lease expires.
    shutdown.cancel();
    let _ = tokio::time::timeout(termination_grace, async {
        let _ = tokio::join!(materializer, dispatcher, reaper);
        if let Some(events) = events {
            let _ = events.await;
        }
    })
    .await;

    Ok(())
}

async fn shutdown_signal(draining: Arc<AtomicBool>) {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install ctrl_c handler")
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, draining");
    draining.store(true, Ordering::Relaxed);
    // Give the Service/endpoint informer a moment to stop routing new
    // traffic here before we actually stop accepting connections — see
    // the Kubernetes deployment notes on the preStop/readyz sequencing.
    tokio::time::sleep(Duration::from_secs(2)).await;
}

/// Wraps `/readyz` so it starts returning 503 the moment a shutdown
/// signal arrives, even though the DB is still perfectly reachable —
/// that's the signal k8s's Service uses to stop sending new traffic here
/// during the drain window.
fn with_draining_readyz(app: axum::Router, draining: Arc<AtomicBool>) -> axum::Router {
    use axum::extract::Request;
    use axum::middleware::{self, Next};
    use axum::response::Response;

    async fn check(draining: Arc<AtomicBool>, req: Request, next: Next) -> Response {
        if req.uri().path() == "/readyz" && draining.load(Ordering::Relaxed) {
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        next.run(req).await
    }
    use axum::response::IntoResponse;

    app.layer(middleware::from_fn(move |req: Request, next: Next| {
        let draining = draining.clone();
        async move { check(draining, req, next).await }
    }))
}
