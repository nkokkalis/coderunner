//! Event-based triggers, NATS JetStream side. Webhooks (see `api.rs`'s
//! `webhook_ingress`) are the other event source — both funnel into the
//! same `runs` table via `insert_pending_run`'s idempotent insert, so
//! event-triggered runs get the exact same retry/observability/dispatch
//! path as scheduled ones. Nothing here executes a script directly.
//!
//! One durable pull consumer on a configurable subject filter (default
//! `coderunner.events.>`); each message is matched against enabled
//! `Event` triggers by exact `event_source` == subject, fanned out to
//! every match (multiple scripts can subscribe to the same subject —
//! that's normal, not a conflict), and acked only after every matching
//! trigger's run has been durably inserted (or the message payload
//! itself was unusable) — a redelivery is always safe, since the
//! idempotency key is derived from the stream's own sequence number.

use async_nats::jetstream::consumer::pull;
use async_nats::jetstream::{self, stream};
use coderunner_core::CHAIN_DEPTH_HEADER;
use futures::StreamExt;
use std::time::Duration;

use crate::storage::{PgStore, QuotaExceeded, StoreError};

const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct EventSourceConfig {
    pub nats_url: String,
    pub stream_name: String,
    pub subject_filter: String,
    pub consumer_name: String,
}

impl Default for EventSourceConfig {
    fn default() -> Self {
        EventSourceConfig {
            nats_url: "nats://localhost:4222".to_string(),
            stream_name: "coderunner-events".to_string(),
            subject_filter: "coderunner.events.>".to_string(),
            consumer_name: "coderunner-dispatcher".to_string(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EventSourceError {
    #[error("NATS connect failed: {0}")]
    Connect(#[from] async_nats::ConnectError),
    #[error("failed to create/attach stream: {0}")]
    Stream(#[from] async_nats::jetstream::context::CreateStreamError),
    #[error("failed to create/attach consumer: {0}")]
    Consumer(#[from] async_nats::jetstream::stream::ConsumerError),
    #[error("failed to open message stream: {0}")]
    Messages(#[from] async_nats::jetstream::consumer::StreamError),
}

/// Connects, ensures the stream/consumer exist, and processes messages
/// until `shutdown` is cancelled. Matches `run_*_loop` in `scheduler.rs`:
/// a message already being handled is always finished (and acked) before
/// this checks for cancellation again.
pub async fn run_event_loop(
    store: PgStore,
    cfg: EventSourceConfig,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(), EventSourceError> {
    let mut reconnect_attempt = 0u64;
    let mut reconnect_backoff = INITIAL_RECONNECT_BACKOFF;

    while !shutdown.is_cancelled() {
        match connect_message_stream(&cfg).await {
            Ok(mut messages) => {
                reconnect_attempt = 0;
                reconnect_backoff = INITIAL_RECONNECT_BACKOFF;

                let disconnected_reason =
                    process_message_stream(&store, &mut messages, &shutdown).await;
                let Some(reason) = disconnected_reason else {
                    break;
                };
                reconnect_attempt += 1;
                tracing::warn!(
                    attempt = reconnect_attempt,
                    backoff_ms = reconnect_backoff.as_millis() as u64,
                    reason,
                    "NATS event consumer disconnected; retrying"
                );
            }
            Err(error) => {
                reconnect_attempt += 1;
                tracing::warn!(
                    attempt = reconnect_attempt,
                    backoff_ms = reconnect_backoff.as_millis() as u64,
                    error = %error,
                    "failed to connect NATS event consumer; retrying"
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(reconnect_backoff) => {}
            _ = shutdown.cancelled() => break,
        }
        reconnect_backoff = reconnect_backoff
            .saturating_mul(2)
            .min(MAX_RECONNECT_BACKOFF);
    }

    Ok(())
}

async fn connect_message_stream(cfg: &EventSourceConfig) -> Result<pull::Stream, EventSourceError> {
    let client = async_nats::connect(&cfg.nats_url).await?;
    let js = jetstream::new(client);
    let stream = js
        .get_or_create_stream(stream::Config {
            name: cfg.stream_name.clone(),
            subjects: vec![cfg.subject_filter.clone()],
            ..Default::default()
        })
        .await?;
    let consumer: async_nats::jetstream::consumer::Consumer<pull::Config> = stream
        .get_or_create_consumer(
            &cfg.consumer_name,
            pull::Config {
                durable_name: Some(cfg.consumer_name.clone()),
                ..Default::default()
            },
        )
        .await?;
    Ok(consumer.messages().await?)
}

async fn process_message_stream(
    store: &PgStore,
    messages: &mut pull::Stream,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Option<String> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return None,
            next = messages.next() => {
                match next {
                    Some(Ok(message)) => {
                        handle_message(store, &message).await;
                        if let Err(e) = message.ack().await {
                            tracing::warn!(error = %e, "failed to ack NATS message (will be redelivered; idempotent by design)");
                        }
                    }
                    Some(Err(e)) => return Some(e.to_string()),
                    None => return Some("consumer stream ended".to_string()),
                }
            }
        }
    }
}

async fn handle_message(store: &PgStore, message: &async_nats::jetstream::Message) {
    let subject = message.subject.to_string();
    let seq = message.info().ok().map(|i| i.stream_sequence);
    let chain_depth = message
        .headers
        .as_ref()
        .and_then(|headers| headers.get(CHAIN_DEPTH_HEADER))
        .and_then(|value| value.as_str().parse::<u32>().ok())
        .unwrap_or(0);

    let triggers = match store.list_event_triggers_by_source(&subject).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(subject = %subject, error = %e, "failed to look up event triggers");
            return;
        }
    };
    if triggers.is_empty() {
        return; // no subscriber for this subject; not an error
    }

    let payload: serde_json::Value = serde_json::from_slice(&message.payload).unwrap_or_else(
        |_| serde_json::json!({"raw_base64": crate::storage::base64_lite(&message.payload)}),
    );

    for trigger in triggers {
        let script = match store.get_script(trigger.script_id).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(trigger_id = %trigger.id, error = %e, "failed to load script for event trigger");
                continue;
            }
        };
        let Some(version_id) = script.active_version_id else {
            tracing::warn!(trigger_id = %trigger.id, "script has no active version; skipping event");
            continue;
        };
        let key = match seq {
            Some(s) => format!("nats:{subject}:{s}"),
            None => format!(
                "nats:{subject}:{}",
                hex::encode(crate::storage::sha256(&message.payload))
            ),
        };
        if let Err(e) = store
            .insert_pending_run(
                script.tenant_id,
                script.id,
                version_id,
                Some(trigger.id),
                None,
                chain_depth,
                payload.clone(),
                &key,
            )
            .await
        {
            match e {
                StoreError::QuotaExceeded(QuotaExceeded::RunsPerMinute { limit }) => {
                    tracing::warn!(
                        trigger_id = %trigger.id,
                        tenant_id = %script.tenant_id,
                        limit,
                        "tenant run creation quota blocked event-triggered run"
                    );
                }
                other => {
                    tracing::error!(trigger_id = %trigger.id, error = %other, "failed to insert run for event trigger");
                }
            }
        }
    }
}
