//! Tracing (structured logs + optional OTLP export) and Prometheus
//! metrics, wired once at process startup in `main.rs`.
//!
//! Every span created via `tracing::instrument`/`tracing::info_span!`
//! anywhere in this crate automatically becomes an OTel span with no
//! further plumbing, since `init_tracing` installs `OpenTelemetryLayer`
//! as a `tracing_subscriber` layer alongside the existing fmt layer.

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

/// Keeps the OTel tracer provider alive for the process lifetime — it
/// stops exporting the moment it's dropped — and gives `main` a place to
/// flush buffered spans on shutdown.
pub struct TracingGuard {
    provider: Option<SdkTracerProvider>,
}

impl TracingGuard {
    /// Best-effort flush of any spans still buffered in the batch
    /// exporter. If the collector is unreachable this can't do anything
    /// about it, but it gives a clean shutdown a chance to actually land.
    pub fn shutdown(self) {
        if let Some(provider) = self.provider {
            if let Err(e) = provider.shutdown() {
                eprintln!("otel tracer shutdown: {e}");
            }
        }
    }
}

/// `OTEL_EXPORTER_OTLP_ENDPOINT` is the standard OTel SDK env var. When
/// unset, this deployment gets structured logs on stdout only, same as
/// every version of this service before OTel support existed — tracing
/// stays fully optional, it just doesn't leave the process.
///
/// Logs are JSON by default — one object per line, the shape a
/// container log pipeline (Fluent Bit, Loki, CloudWatch, ...) expects,
/// with the active span's fields folded in via `with_current_span` so a
/// log line and the span it was logged inside of (e.g. `run_id`) can be
/// correlated without also going through a trace backend. Set
/// `LOG_FORMAT=text` for a human-readable console during local dev.
pub fn init_tracing(service_name: &str) -> anyhow::Result<TracingGuard> {
    let filter = EnvFilter::from_default_env();

    let json_logs = !std::env::var("LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("text"));
    let fmt_layer: Box<dyn Layer<Registry> + Send + Sync> = if json_logs {
        tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(true)
            // `with_span_list`, not just `with_current_span`, is what
            // actually includes a span's *fields* (e.g. process_leased_run's
            // run_id/script_id) in every log line emitted while it's
            // entered — with_current_span alone only adds the span's name.
            .with_span_list(true)
            .boxed()
    } else {
        tracing_subscriber::fmt::layer().boxed()
    };
    // fmt_layer is applied directly to the bare `Registry` here (its
    // boxed type is fixed to `Layer<Registry>`) — `filter` and the
    // optional otel layer below are layered on *after*, since both are
    // generic over whatever subscriber they're applied to and so don't
    // care where in the stack they land.
    let registry = tracing_subscriber::registry().with(fmt_layer);

    match std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        Ok(endpoint) => {
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .build()?;
            let resource = opentelemetry_sdk::Resource::builder()
                .with_service_name(service_name.to_string())
                .build();
            let provider = SdkTracerProvider::builder()
                .with_batch_exporter(exporter)
                .with_resource(resource)
                .build();
            let tracer = provider.tracer(service_name.to_string());
            let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

            registry.with(filter).with(otel_layer).try_init()?;

            tracing::info!(%endpoint, "OTLP trace export enabled");
            Ok(TracingGuard {
                provider: Some(provider),
            })
        }
        Err(_) => {
            registry.with(filter).try_init()?;
            Ok(TracingGuard { provider: None })
        }
    }
}

/// Installs the process-global `metrics` recorder. The returned handle
/// renders the current state as Prometheus text — the `/metrics` HTTP
/// handler calls `.render()` on every scrape, no separate listener.
pub fn init_metrics() -> anyhow::Result<PrometheusHandle> {
    Ok(PrometheusBuilder::new().install_recorder()?)
}

/// Registers HELP text for every metric this service emits, from the
/// architecture plan's Observability section (`scheduler.rs` for
/// `runs_total`/`run_duration_seconds`/`run_queue_delay_seconds`/
/// `pending_runs`/`lease_expired_total`, `supervisor.rs` for
/// `worker_restarts_total`, `broker.rs` for `cap_requests_total`).
/// Purely descriptive — recording a metric that was never described here
/// still works, it just shows up in `/metrics` without a `# HELP` line.
pub fn describe_metrics() {
    metrics::describe_counter!(
        "runs_total",
        "Runs that reached a terminal status, by status"
    );
    metrics::describe_histogram!(
        "run_duration_seconds",
        "Wall-clock time a run spent executing in the worker"
    );
    metrics::describe_histogram!(
        "run_queue_delay_seconds",
        "Time between a run's scheduled/creation time and when the dispatcher started it"
    );
    metrics::describe_gauge!(
        "pending_runs",
        "Runs currently waiting to be leased (queue depth)"
    );
    metrics::describe_counter!(
        "lease_expired_total",
        "Runs reclaimed by the reaper after their lease expired"
    );
    metrics::describe_counter!(
        "worker_restarts_total",
        "Sandboxed worker processes recycled, by reason"
    );
    metrics::describe_counter!(
        "cap_requests_total",
        "Capability broker requests from worker processes, by kind and result"
    );
}
