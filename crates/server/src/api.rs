//! The HTTP API. Every tenant-scoped route takes `AuthedTenant` (see
//! `auth.rs`) and re-checks the resource's `tenant_id` against it even
//! though the query already filters by id — belt and suspenders against
//! a future handler that forgets the filter. A cross-tenant lookup
//! returns 404, not 403, so tenants can't even probe for the existence of
//! another tenant's resources.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::json;

use coderunner_core::{MisfirePolicy, OverlapPolicy, RunLimits, ScriptId, TriggerKind};

use crate::auth::AuthedTenant;
use crate::compiler::Compiler;
use crate::rate_limit::RateLimiter;
use crate::storage::{PgStore, QuotaExceeded, StoreError};

/// Deliberately just store + compiler: the API only ever creates rows
/// (scripts, versions, triggers, pending runs) — it never touches the
/// supervisor or broker directly. Execution is the dispatcher's job
/// (`scheduler.rs`), picked up on its next tick after a run goes
/// `pending`; there's no synchronous "run this right now and wait" path,
/// so the API has no need to hold either of those.
#[derive(Clone)]
pub struct AppState {
    pub store: PgStore,
    pub compiler: Compiler,
    pub metrics_handle: metrics_exporter_prometheus::PrometheusHandle,
    pub api_rate_limiter: RateLimiter<coderunner_core::TenantId>,
    pub webhook_rate_limiter: RateLimiter<String>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/scripts", post(create_script).get(list_scripts))
        .route("/v1/scripts/{id}", get(get_script))
        .route("/v1/scripts/{id}/versions", post(create_version))
        .route("/v1/scripts/{id}/run", post(manual_run))
        .route("/v1/scripts/{id}/runs", get(list_runs))
        .route(
            "/v1/scripts/{id}/triggers",
            post(create_trigger).get(list_triggers),
        )
        .route("/v1/scripts/{id}/webhooks", post(create_webhook))
        .route("/v1/runs/{id}", get(get_run))
        .route("/v1/runs/{id}/logs", get(get_run_logs))
        .route("/hooks/{token}", post(webhook_ingress))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}
impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => ApiError(StatusCode::NOT_FOUND, "not found".to_string()),
            // Only `RunsPerMinute` is ever actually raised through this path today —
            // `insert_pending_run` checks it eagerly so a caller gets an immediate,
            // actionable 429. `ConcurrentRuns`/`CpuSecondsPerDay` are enforced at
            // lease time instead (see `PgStore::lease_pending_runs`): an over-quota
            // run just stays `pending` until capacity frees up, the same "wait,
            // don't reject" semantics `scripts.max_concurrency` already used. These
            // two arms exist so this match stays exhaustive if that ever changes.
            StoreError::QuotaExceeded(QuotaExceeded::RunsPerMinute { .. }) => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "run creation rate quota exceeded for this tenant; try again later".to_string(),
            ),
            StoreError::QuotaExceeded(QuotaExceeded::ConcurrentRuns { .. }) => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "concurrent run quota exceeded for this tenant; try again later".to_string(),
            ),
            StoreError::QuotaExceeded(QuotaExceeded::CpuSecondsPerDay { .. }) => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "CPU-seconds/day quota exceeded for this tenant; try again later".to_string(),
            ),
            StoreError::Db(e) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
}

// ---- scripts ----

#[derive(Deserialize)]
struct CreateScriptReq {
    name: String,
    timeout_ms: Option<u64>,
    memory_bytes: Option<usize>,
}

async fn create_script(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Json(req): Json<CreateScriptReq>,
) -> Result<impl IntoResponse, ApiError> {
    let defaults = RunLimits::default();
    let requested_memory = req.memory_bytes.unwrap_or(defaults.memory_bytes);
    if requested_memory > coderunner_core::MAX_MEMORY_BYTES {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "memory_bytes {requested_memory} exceeds the maximum of {} \
                 (every worker process's actual RLIMIT_AS)",
                coderunner_core::MAX_MEMORY_BYTES
            ),
        ));
    }
    let limits = RunLimits {
        timeout_ms: req
            .timeout_ms
            .unwrap_or(defaults.timeout_ms)
            .clamp(1, 600_000),
        memory_bytes: requested_memory.max(1),
        ..defaults
    };
    let id = state
        .store
        .create_script(tenant_id, &req.name, limits)
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

async fn list_scripts(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
) -> Result<impl IntoResponse, ApiError> {
    let scripts = state.store.list_scripts(tenant_id).await?;
    Ok(Json(scripts))
}

async fn get_script(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    Ok(Json(script))
}

// ---- versions ----

#[derive(Deserialize)]
struct CreateVersionReq {
    source: String,
}

async fn create_version(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
    Json(req): Json<CreateVersionReq>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    let bytecode = state
        .compiler
        .compile(&req.source)
        .await
        .map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let hash = crate::storage::sha256(req.source.as_bytes());
    let version_id = state
        .store
        .create_script_version(id, &req.source, &hash, &bytecode, 1)
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"id": version_id}))))
}

// ---- manual runs ----

#[derive(Deserialize, Default)]
struct ManualRunReq {
    #[serde(default)]
    payload: serde_json::Value,
    idempotency_key: Option<String>,
}

async fn manual_run(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
    body: Option<Json<ManualRunReq>>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    let Some(version_id) = script.active_version_id else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "script has no active version".to_string(),
        ));
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let key = req
        .idempotency_key
        .unwrap_or_else(|| format!("manual:{}", uuid::Uuid::new_v4()));

    let run_id = state
        .store
        .insert_pending_run(tenant_id, id, version_id, None, None, 0, req.payload, &key)
        .await?
        .ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "a run with this idempotency key already exists".to_string(),
            )
        })?;
    Ok((StatusCode::ACCEPTED, Json(json!({"run_id": run_id}))))
}

async fn list_runs(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    let runs = state.store.list_runs(id, 100).await?;
    Ok(Json(runs))
}

async fn get_run(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<coderunner_core::RunId>,
) -> Result<impl IntoResponse, ApiError> {
    let run = state.store.get_run(id).await?;
    if run.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    Ok(Json(run))
}

async fn get_run_logs(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<coderunner_core::RunId>,
) -> Result<impl IntoResponse, ApiError> {
    let run = state.store.get_run(id).await?;
    if run.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    #[derive(Serialize, sqlx::FromRow)]
    struct LogLine {
        seq: i64, // bigint identity column since migrations/0002
        ts: chrono::DateTime<chrono::Utc>,
        level: String,
        message: String,
    }
    let rows: Vec<LogLine> = sqlx::query_as(
        "select seq, ts, level, message from run_logs where run_id = $1 order by seq",
    )
    .bind(id)
    .fetch_all(state.store.pool())
    .await
    .map_err(StoreError::from)?;
    Ok(Json(rows))
}

// ---- triggers ----

#[derive(Deserialize)]
struct CreateTriggerReq {
    kind: String,
    cron: Option<String>,
    timezone: Option<String>,
    interval_ms: Option<i64>,
    /// For `kind: "event"` only. The full NATS subject (`event_source`
    /// in storage) is always derived server-side as
    /// `coderunner.events.{authenticated_tenant_id}.{topic}` — the exact
    /// convention `Broker::emit` publishes under — rather than accepting
    /// a caller-supplied subject string directly. A tenant that could
    /// set an arbitrary `event_source` could subscribe to (and receive)
    /// another tenant's events by guessing or otherwise learning their
    /// tenant id; deriving it here means that's structurally impossible
    /// rather than resting on tenant ids being hard to guess.
    topic: Option<String>,
    #[serde(default)]
    misfire_policy: MisfirePolicyReq,
    #[serde(default)]
    overlap_policy: OverlapPolicyReq,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum MisfirePolicyReq {
    #[default]
    Skip,
    BackfillOne,
    BackfillAll,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum OverlapPolicyReq {
    Allow,
    #[default]
    Skip,
    Queue,
}

async fn create_trigger(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
    Json(req): Json<CreateTriggerReq>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }

    let kind = match req.kind.as_str() {
        "cron" => TriggerKind::Cron,
        "interval" => TriggerKind::Interval,
        "event" => TriggerKind::Event,
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unknown trigger kind {other:?}"),
            ))
        }
    };

    let next_run_at = match kind {
        TriggerKind::Cron => {
            let (Some(cron), Some(tz)) = (&req.cron, &req.timezone) else {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "cron triggers require cron + timezone".to_string(),
                ));
            };
            let cadence = coderunner_core::schedule::Cadence::cron(cron, tz)
                .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
            cadence
                .next_after(chrono::Utc::now())
                .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?
        }
        TriggerKind::Interval => {
            let Some(ms) = req.interval_ms else {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "interval triggers require interval_ms".to_string(),
                ));
            };
            let cadence = coderunner_core::schedule::Cadence::interval(ms)
                .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
            cadence
                .next_after(chrono::Utc::now())
                .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?
        }
        TriggerKind::Event => chrono::Utc::now(), // irrelevant for event triggers; materializer never claims them
        TriggerKind::Manual => unreachable!(),
    };

    let event_source = match kind {
        TriggerKind::Event => {
            let Some(topic) = &req.topic else {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "event triggers require topic".to_string(),
                ));
            };
            Some(format!("coderunner.events.{tenant_id}.{topic}"))
        }
        _ => None,
    };

    let misfire = match req.misfire_policy {
        MisfirePolicyReq::Skip => MisfirePolicy::Skip,
        MisfirePolicyReq::BackfillOne => MisfirePolicy::BackfillOne,
        MisfirePolicyReq::BackfillAll => MisfirePolicy::BackfillAll,
    };
    let overlap = match req.overlap_policy {
        OverlapPolicyReq::Allow => OverlapPolicy::Allow,
        OverlapPolicyReq::Skip => OverlapPolicy::Skip,
        OverlapPolicyReq::Queue => OverlapPolicy::Queue,
    };

    let trigger_id = state
        .store
        .create_trigger(
            id,
            kind,
            req.cron.as_deref(),
            req.timezone.as_deref(),
            req.interval_ms,
            event_source.as_deref(),
            misfire,
            overlap,
            Some(next_run_at),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"id": trigger_id}))))
}

async fn list_triggers(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    let triggers = state.store.list_triggers_for_script(id).await?;
    Ok(Json(triggers))
}

async fn create_webhook(
    State(state): State<AppState>,
    AuthedTenant(tenant_id): AuthedTenant,
    Path(id): Path<ScriptId>,
) -> Result<impl IntoResponse, ApiError> {
    let script = state.store.get_script(id).await?;
    if script.tenant_id != tenant_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    }
    let (webhook_id, token) = state.store.create_webhook(id).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": webhook_id, "token": token})),
    ))
}

// ---- webhook ingress (public path — the token itself is the auth) ----

const MAX_WEBHOOK_BODY_BYTES: usize = 1 << 20; // 1 MiB

async fn webhook_ingress(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "webhook body too large".to_string(),
        ));
    }
    let Some((_webhook_id, script_id, _hmac_secret)) =
        state.store.find_webhook_by_token(&token).await?
    else {
        // Same status for unknown vs. disabled — don't help enumerate tokens.
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string()));
    };
    if !state.webhook_rate_limiter.check(token.clone()) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "webhook rate limit exceeded for this token; try again later".to_string(),
        ));
    }
    let script = state.store.get_script(script_id).await?;
    let Some(version_id) = script.active_version_id else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "script has no active version".to_string(),
        ));
    };

    let payload: serde_json::Value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({"raw_base64": crate::storage::base64_lite(&body)}));

    let idem = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .map(|s| format!("webhook:{token}:{s}"))
        .unwrap_or_else(|| {
            format!(
                "webhook:{token}:{}",
                hex::encode(crate::storage::sha256(&body))
            )
        });

    let run_id = state
        .store
        .insert_pending_run(
            script.tenant_id,
            script_id,
            version_id,
            None,
            None,
            0,
            payload,
            &idem,
        )
        .await?;
    match run_id {
        Some(id) => Ok((StatusCode::ACCEPTED, Json(json!({"run_id": id})))),
        None => Ok((
            StatusCode::ACCEPTED,
            Json(json!({"status": "duplicate delivery, already accepted"})),
        )),
    }
}

// ---- health ----

async fn healthz() -> impl IntoResponse {
    StatusCode::OK
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("select 1").fetch_one(state.store.pool()).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// No auth: this is the Prometheus scrape endpoint, matching `/healthz`
/// and `/readyz` above — cluster-internal by convention (see the
/// NetworkPolicy in `deploy/`), not tenant-scoped data.
async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    state.metrics_handle.render()
}
