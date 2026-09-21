//! The capability broker: services every `CapReq` a running script makes
//! (`http.fetch`, `store.*`, `emit`). This is where all the policy that
//! `coderunner-core::ssrf` only *describes* actually gets enforced — the
//! worker has no network of its own, so this is the sole path anything a
//! script does can reach the outside world through.
//!
//! `http.fetch` is the interesting one. reqwest's automatic redirect
//! following does its own fresh DNS lookup for the redirect target,
//! which would silently reopen the exact TOCTOU gap `pick_safe_ip`
//! exists to close — so redirects are followed *manually* here, one hop
//! at a time, each one re-resolved and re-validated exactly like the
//! original request.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use coderunner_core::ssrf::{self, SsrfError};
use coderunner_core::{ScriptId, TenantId, CHAIN_DEPTH_HEADER};
use coderunner_proto::{CapReq, CapResult};

use crate::rate_limit::{RateLimitConfig, RateLimiter};
use crate::storage::PgStore;

const MAX_REDIRECTS: u32 = 3;
const MAX_RESPONSE_BYTES: usize = 5 << 20; // 5 MiB
const MAX_HEADER_BYTES: usize = 64 << 10;
const DEFAULT_HTTP_FETCH_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(10.0, 20);
#[derive(Clone)]
pub struct Broker {
    store: PgStore,
    /// `None` when the deployment has no `NATS_URL` configured — `emit`
    /// then fails with a clear error instead of silently pretending to
    /// have published anything.
    events: Option<async_nats::jetstream::Context>,
    http_fetch_rate_limiter: RateLimiter<TenantId>,
}

impl Broker {
    pub fn new(store: PgStore) -> Self {
        Broker {
            store,
            events: None,
            http_fetch_rate_limiter: RateLimiter::new(DEFAULT_HTTP_FETCH_RATE_LIMIT),
        }
    }

    pub fn with_events(store: PgStore, events: async_nats::jetstream::Context) -> Self {
        Broker {
            store,
            events: Some(events),
            http_fetch_rate_limiter: RateLimiter::new(DEFAULT_HTTP_FETCH_RATE_LIMIT),
        }
    }

    pub fn with_http_fetch_rate_limiter(mut self, limiter: RateLimiter<TenantId>) -> Self {
        self.http_fetch_rate_limiter = limiter;
        self
    }

    #[tracing::instrument(skip_all, fields(script_id = %script_id, chain_depth, kind = cap_req_kind(&req)))]
    pub async fn handle(&self, script_id: ScriptId, chain_depth: u32, req: CapReq) -> CapResult {
        let kind = cap_req_kind(&req);
        let result = self.dispatch(script_id, chain_depth, req).await;
        let outcome = if matches!(result, CapResult::Error { .. }) {
            "error"
        } else {
            "ok"
        };
        metrics::counter!("cap_requests_total", "kind" => kind, "result" => outcome).increment(1);
        result
    }

    async fn dispatch(&self, script_id: ScriptId, chain_depth: u32, req: CapReq) -> CapResult {
        match req {
            CapReq::HttpFetch {
                method,
                url,
                headers,
                body,
                timeout_ms,
            } => match self.http_fetch_tenant(script_id).await {
                Ok(tenant_id) => {
                    if !self.http_fetch_rate_limiter.check(tenant_id) {
                        return CapResult::Error {
                            message:
                                "http.fetch rate limit exceeded for this tenant; try again later"
                                    .to_string(),
                        };
                    }
                    match self
                        .fetch(script_id, &method, &url, &headers, body, timeout_ms)
                        .await
                    {
                        Ok(result) => result,
                        Err(e) => CapResult::Error {
                            message: e.to_string(),
                        },
                    }
                }
                Err(e) => CapResult::Error {
                    message: e.to_string(),
                },
            },
            CapReq::KvGet { key } => match self.store.kv_get(script_id, &key).await {
                Ok(value) => CapResult::KvGet {
                    value: value.and_then(|v| serde_json::to_vec(&v).ok()),
                },
                Err(e) => CapResult::Error {
                    message: e.to_string(),
                },
            },
            CapReq::KvSet { key, value, ttl_ms } => {
                let Ok(json) = serde_json::from_slice::<serde_json::Value>(&value) else {
                    return CapResult::Error {
                        message: "invalid JSON value".to_string(),
                    };
                };
                let ttl_seconds = ttl_ms.map(|ms| (ms / 1000) as i64);
                match self.store.kv_set(script_id, &key, json, ttl_seconds).await {
                    Ok(()) => CapResult::KvSet,
                    Err(e) => CapResult::Error {
                        message: e.to_string(),
                    },
                }
            }
            CapReq::KvDelete { key } => match self.store.kv_delete(script_id, &key).await {
                Ok(()) => CapResult::KvDelete,
                Err(e) => CapResult::Error {
                    message: e.to_string(),
                },
            },
            CapReq::KvList { prefix } => match self.store.kv_list(script_id, &prefix).await {
                Ok(keys) => CapResult::KvList { keys },
                Err(e) => CapResult::Error {
                    message: e.to_string(),
                },
            },
            CapReq::Emit { topic, payload } => {
                self.emit(script_id, chain_depth, &topic, payload).await
            }
        }
    }

    async fn http_fetch_tenant(
        &self,
        script_id: ScriptId,
    ) -> Result<TenantId, crate::storage::StoreError> {
        Ok(self.store.get_script(script_id).await?.tenant_id)
    }

    /// Publishes to `coderunner.events.{tenant_id}.{topic}` — namespaced
    /// per tenant so one tenant's scripts can never accidentally (or
    /// deliberately) trigger another's event triggers, since
    /// `list_event_triggers_by_source` matches on the full subject.
    async fn emit(
        &self,
        script_id: ScriptId,
        chain_depth: u32,
        topic: &str,
        payload: Vec<u8>,
    ) -> CapResult {
        let Some(events) = &self.events else {
            return CapResult::Error {
                message: "emit: no event bus configured for this deployment (NATS_URL not set)"
                    .to_string(),
            };
        };
        let tenant_id = match self.store.get_script(script_id).await {
            Ok(s) => s.tenant_id,
            Err(e) => {
                return CapResult::Error {
                    message: e.to_string(),
                }
            }
        };
        let subject = format!("coderunner.events.{tenant_id}.{topic}");
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(
            CHAIN_DEPTH_HEADER,
            (chain_depth.saturating_add(1)).to_string(),
        );
        match events
            .publish_with_headers(subject, headers, payload.into())
            .await
        {
            Ok(ack) => match ack.await {
                Ok(_) => CapResult::Emit,
                Err(e) => CapResult::Error {
                    message: format!("emit: publish not acknowledged: {e}"),
                },
            },
            Err(e) => CapResult::Error {
                message: format!("emit: publish failed: {e}"),
            },
        }
    }

    async fn fetch(
        &self,
        script_id: ScriptId,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    ) -> Result<CapResult, FetchError> {
        let host_policy = self.store.get_script_host_policy(script_id).await?;
        let mut current_url = url.to_string();
        let mut redirects_left = MAX_REDIRECTS;
        let timeout = Duration::from_millis(timeout_ms.min(30_000));

        loop {
            let parsed = reqwest::Url::parse(&current_url).map_err(|_| FetchError::InvalidUrl)?;
            ssrf::validate_scheme(parsed.scheme()).map_err(FetchError::Ssrf)?;
            let host = parsed.host_str().ok_or(FetchError::InvalidUrl)?;
            host_policy.check_host(host).map_err(FetchError::Ssrf)?;
            let port = parsed
                .port_or_known_default()
                .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

            let candidates = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| FetchError::Dns(e.to_string()))?
                .map(|s| s.ip())
                .collect::<Vec<IpAddr>>();
            let safe_ip = ssrf::pick_safe_ip(&candidates).map_err(FetchError::Ssrf)?;

            let client = reqwest::Client::builder()
                .resolve(host, SocketAddr::new(safe_ip, port))
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|e| FetchError::Client(e.to_string()))?;

            let m = reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|_| FetchError::InvalidMethod)?;
            let mut req = client.request(m, parsed.clone());
            let mut header_bytes = 0usize;
            for (k, v) in headers {
                if is_request_header_denied(k) {
                    // Silently dropped, not an error: a script setting a
                    // denied header alongside legitimate ones shouldn't
                    // fail the whole request over it.
                    continue;
                }
                header_bytes += k.len() + v.len();
                if header_bytes > MAX_HEADER_BYTES {
                    return Err(FetchError::HeadersTooLarge);
                }
                req = req.header(k, v);
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }

            let resp = req
                .send()
                .await
                .map_err(|e| FetchError::Request(e.to_string()))?;
            let status = resp.status();

            if status.is_redirection() {
                if redirects_left == 0 {
                    return Err(FetchError::TooManyRedirects);
                }
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(FetchError::InvalidRedirect)?;
                current_url = parsed
                    .join(location)
                    .map_err(|_| FetchError::InvalidRedirect)?
                    .to_string();
                redirects_left -= 1;
                continue;
            }

            let resp_headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .filter(|(name, _)| !is_hop_by_hop(name.as_str()))
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        String::from_utf8_lossy(v.as_bytes()).to_string(),
                    )
                })
                .collect();

            let body_bytes = read_capped(resp, MAX_RESPONSE_BYTES).await?;

            return Ok(CapResult::HttpFetch {
                status: status.as_u16(),
                headers: resp_headers,
                body: body_bytes,
            });
        }
    }
}

async fn read_capped(resp: reqwest::Response, max: usize) -> Result<Vec<u8>, FetchError> {
    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| FetchError::Request(e.to_string()))?;
        if buf.len() + chunk.len() > max {
            return Err(FetchError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Request headers a script may not set, silently dropped rather than
/// erroring the whole request. `Host` is the important one: the plan
/// explicitly called for "no Host override" — otherwise, even though the
/// TCP connection is pinned to a validated-safe IP, a script could still
/// send an arbitrary `Host:` value and reach a different virtual host
/// behind a shared/reverse-proxied public target than the request URL's
/// own hostname implies (a known technique against Host-based routing on
/// the target side). `Content-Length`/`Transfer-Encoding` are left to
/// reqwest to manage from the actual body so they can't be set
/// inconsistently with what's actually sent.
fn is_request_header_denied(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding"
    )
}

fn cap_req_kind(req: &CapReq) -> &'static str {
    match req {
        CapReq::HttpFetch { .. } => "http.fetch",
        CapReq::KvGet { .. } => "kv.get",
        CapReq::KvSet { .. } => "kv.set",
        CapReq::KvDelete { .. } => "kv.delete",
        CapReq::KvList { .. } => "kv.list",
        CapReq::Emit { .. } => "emit",
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "set-cookie"
    )
}

#[derive(Debug, thiserror::Error)]
enum FetchError {
    #[error("invalid URL")]
    InvalidUrl,
    #[error("invalid HTTP method")]
    InvalidMethod,
    #[error(transparent)]
    Ssrf(#[from] SsrfError),
    #[error(transparent)]
    Store(#[from] crate::storage::StoreError),
    #[error("DNS resolution failed: {0}")]
    Dns(String),
    #[error("failed to build HTTP client: {0}")]
    Client(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("invalid redirect")]
    InvalidRedirect,
    #[error("request headers exceed {MAX_HEADER_BYTES} bytes")]
    HeadersTooLarge,
    #[error("response exceeds {MAX_RESPONSE_BYTES} bytes")]
    ResponseTooLarge,
}
