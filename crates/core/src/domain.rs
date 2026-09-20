//! Domain types shared by the server and (a subset of) the runner.
//!
//! These mirror the Postgres schema in `migrations/` but carry no sqlx
//! dependency, so `coderunner-core` stays usable from the sandboxed
//! `runner` binary without pulling in a DB driver.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type TenantId = Uuid;
pub type ScriptId = Uuid;
pub type ScriptVersionId = Uuid;
pub type TriggerId = Uuid;
pub type RunId = Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    Cron,
    Interval,
    Event,
    Manual,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MisfirePolicy {
    /// Jump straight to the next future occurrence; skip anything missed
    /// while the trigger was unable to run (default).
    #[default]
    Skip,
    /// Run exactly one missed occurrence, then resume from "now".
    BackfillOne,
    /// Run every missed occurrence, up to `misfire_backfill_cap`.
    BackfillAll,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    /// Let multiple runs of the same script execute concurrently.
    Allow,
    /// Drop the new run if one is already in flight (default).
    #[default]
    Skip,
    /// Leave the new run `pending`; the dispatcher won't lease it until
    /// `scripts.max_concurrency` frees up.
    Queue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Pending,
    Leased,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Dead,
}

impl RunStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RunStatus::Succeeded
                | RunStatus::Failed
                | RunStatus::TimedOut
                | RunStatus::Cancelled
                | RunStatus::Dead
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Script {
    pub id: ScriptId,
    pub tenant_id: TenantId,
    pub name: String,
    pub active_version_id: Option<ScriptVersionId>,
    pub max_concurrency: i32,
    pub timeout_ms: i64,
    pub memory_bytes: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptVersion {
    pub id: ScriptVersionId,
    pub script_id: ScriptId,
    pub version: i32,
    pub source: String,
    pub source_sha256: String,
    pub bytecode: Vec<u8>,
    pub luau_abi: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trigger {
    pub id: TriggerId,
    pub script_id: ScriptId,
    pub kind: TriggerKind,
    pub enabled: bool,
    pub cron: Option<String>,
    pub timezone: Option<String>,
    pub interval_ms: Option<i64>,
    pub event_source: Option<String>,
    pub event_filter: Option<serde_json::Value>,
    pub misfire_policy: MisfirePolicy,
    pub overlap_policy: OverlapPolicy,
    pub max_attempts: i32,
    pub backoff_ms: i64,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: RunId,
    pub tenant_id: TenantId,
    pub script_id: ScriptId,
    pub script_version_id: ScriptVersionId,
    pub trigger_id: Option<TriggerId>,
    pub chain_depth: u32,
    pub status: RunStatus,
    pub scheduled_for: Option<DateTime<Utc>>,
    pub run_at: DateTime<Utc>,
    pub attempt: i32,
    pub payload: serde_json::Value,
    pub idempotency_key: String,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<i64>,
    pub mem_peak_bytes: Option<i64>,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

/// Resource limits applied to one run, both inside the Luau VM and by the
/// supervisor watchdog. Travels over IPC with `proto::HostMsg::Start`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RunLimits {
    pub timeout_ms: u64,
    pub memory_bytes: usize,
    pub log_bytes: usize,
    pub http_budget: u32,
    pub emit_budget: u32,
    pub kv_ops_budget: u32,
    pub max_chain_depth: u32,
}

/// The real, physical ceiling on `RunLimits::memory_bytes`: every worker
/// process gets exactly this much address space via `RLIMIT_AS`
/// (`crates/runner/src/main.rs`), regardless of what any individual
/// script's own `memory_bytes` says. A single shared constant so the API
/// layer's validation and the worker's actual rlimit can't drift apart —
/// they used to be two independent hardcoded numbers, which meant a
/// script could be created with e.g. `memory_bytes: 2_000_000_000` and
/// get no error until it actually ran and hit the real, silently lower
/// ceiling.
pub const MAX_MEMORY_BYTES: usize = 512 << 20; // 512 MiB
pub const CHAIN_DEPTH_HEADER: &str = "X-Coderunner-Chain-Depth";

impl Default for RunLimits {
    fn default() -> Self {
        RunLimits {
            timeout_ms: 5_000,
            memory_bytes: 64 << 20, // 64 MiB
            log_bytes: 256 << 10,   // 256 KiB
            http_budget: 20,
            emit_budget: 20,
            kv_ops_budget: 100,
            max_chain_depth: 5,
        }
    }
}
