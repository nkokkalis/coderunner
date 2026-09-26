//! Postgres storage. Deliberately a concrete `PgStore`, not a trait behind
//! an abstraction: the architecture plan's earlier "storage trait so
//! Postgres can swap in later" was written when SQLite-first was still on
//! the table, but the actual decision (multi-node from day one, Postgres
//! as the coordination point via `SKIP LOCKED` leasing) makes Postgres
//! load-bearing, not swappable — a trait with one implementation is
//! premature abstraction.
//!
//! No `sqlx::query!`/`query_as!` compile-time macros: this environment
//! doesn't have `sqlx-cli` to prepare an offline query cache, and
//! requiring a live `DATABASE_URL` just to `cargo build` is worse than
//! runtime-checked queries. Enum columns are native Postgres enums (see
//! migrations/0001_init.sql); queries bind/read them as text with an
//! explicit `::type_name` cast rather than pulling `sqlx::Type` derives
//! into `coderunner-core` just for this boundary.

use chrono::{DateTime, Days, NaiveDate, Utc};
use coderunner_core::ssrf::HostPolicy;
use coderunner_core::{
    MisfirePolicy, OverlapPolicy, Run, RunId, RunLimits, RunStatus, Script, ScriptId,
    ScriptVersion, ScriptVersionId, TenantId, Trigger, TriggerId, TriggerKind,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("not found")]
    NotFound,
    // Only `max_runs_per_minute` is ever checked eagerly (at insert time,
    // where a caller can act on an immediate error). `max_concurrent_runs`
    // and `max_cpu_seconds_per_day` are enforced at lease time instead (see
    // `PgStore::lease_pending_runs`): an over-quota run just stays pending
    // until capacity frees up, so they never need an error variant here.
    #[error("tenant runs/minute quota exceeded (limit {limit})")]
    RunsPerMinuteQuotaExceeded { limit: i32 },
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Per-tenant quota overrides. `None` means "unlimited" so tenants are
/// unrestricted by default until an operator explicitly sets a cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantResourceQuotas {
    pub max_concurrent_runs: Option<i32>,
    pub max_runs_per_minute: Option<i32>,
    pub max_cpu_seconds_per_day: Option<i64>,
}

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(database_url: &str) -> Result<Self> {
        Self::connect_with_max_connections(database_url, 20).await
    }

    pub async fn connect_with_max_connections(
        database_url: &str,
        max_connections: u32,
    ) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(database_url)
            .await?;
        Ok(PgStore { pool })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    // ---- tenants ----

    pub async fn create_tenant(&self, name: &str) -> Result<TenantId> {
        let row = sqlx::query("insert into tenants (name) values ($1) returning id")
            .bind(name)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("id"))
    }

    pub async fn set_tenant_host_policy(
        &self,
        tenant_id: TenantId,
        host_policy: &HostPolicy,
    ) -> Result<()> {
        let result = sqlx::query("update tenants set host_policy = $2 where id = $1")
            .bind(tenant_id)
            .bind(Json(host_policy))
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub async fn set_tenant_resource_quotas(
        &self,
        tenant_id: TenantId,
        quotas: TenantResourceQuotas,
    ) -> Result<()> {
        let result = sqlx::query(
            "update tenants
             set max_concurrent_runs = $2,
                 max_runs_per_minute = $3,
                 max_cpu_seconds_per_day = $4
             where id = $1",
        )
        .bind(tenant_id)
        .bind(quotas.max_concurrent_runs)
        .bind(quotas.max_runs_per_minute)
        .bind(quotas.max_cpu_seconds_per_day)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub async fn get_script_host_policy(&self, script_id: ScriptId) -> Result<HostPolicy> {
        let row = sqlx::query(
            "select t.host_policy
             from tenants t
             join scripts s on s.tenant_id = t.id
             where s.id = $1",
        )
        .bind(script_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(row.get::<Json<HostPolicy>, _>("host_policy").0)
    }

    // ---- api keys ----

    /// Creates a key and returns its id alongside the *raw* secret — the
    /// only time it's ever available in cleartext. Only `key_sha256` is
    /// persisted; there is no way to recover a lost key, only to revoke
    /// and reissue.
    pub async fn create_api_key(
        &self,
        tenant_id: TenantId,
        name: &str,
        scopes: &[String],
    ) -> Result<(Uuid, String)> {
        let raw = generate_api_key();
        let hash = sha256(raw.as_bytes());
        let row = sqlx::query("insert into api_keys (tenant_id, name, key_sha256, scopes) values ($1, $2, $3, $4) returning id")
            .bind(tenant_id)
            .bind(name)
            .bind(&hash)
            .bind(scopes)
            .fetch_one(&self.pool)
            .await?;
        Ok((row.get("id"), raw))
    }

    /// Looks up the tenant for a raw API key presented in a request.
    /// `None` for an unknown or revoked key — callers must not
    /// distinguish those cases in the response (both are just "401").
    pub async fn authenticate_api_key(&self, raw_key: &str) -> Result<Option<TenantId>> {
        let hash = sha256(raw_key.as_bytes());
        let row = sqlx::query(
            "select tenant_id from api_keys where key_sha256 = $1 and revoked_at is null",
        )
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get("tenant_id")))
    }

    // ---- scripts ----

    pub async fn create_script(
        &self,
        tenant_id: TenantId,
        name: &str,
        limits: RunLimits,
    ) -> Result<ScriptId> {
        let row = sqlx::query(
            "insert into scripts (tenant_id, name, max_concurrency, timeout_ms, memory_bytes)
             values ($1, $2, 1, $3, $4) returning id",
        )
        .bind(tenant_id)
        .bind(name)
        .bind(limits.timeout_ms as i64)
        .bind(limits.memory_bytes as i64)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get("id"))
    }

    pub async fn get_script(&self, id: ScriptId) -> Result<Script> {
        let row = sqlx::query(
            "select id, tenant_id, name, active_version_id, max_concurrency,
                    timeout_ms, memory_bytes, created_at, updated_at
             from scripts where id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(script_from_row(&row))
    }

    pub async fn list_scripts(&self, tenant_id: TenantId) -> Result<Vec<Script>> {
        let rows = sqlx::query(
            "select id, tenant_id, name, active_version_id, max_concurrency,
                    timeout_ms, memory_bytes, created_at, updated_at
             from scripts where tenant_id = $1 order by name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(script_from_row).collect())
    }

    /// Insert a new version and atomically make it the script's active
    /// version. `bytecode`/`luau_abi` come from the compiler (see
    /// `compiler.rs`), never from the API caller directly.
    pub async fn create_script_version(
        &self,
        script_id: ScriptId,
        source: &str,
        source_sha256: &[u8],
        bytecode: &[u8],
        luau_abi: i32,
    ) -> Result<ScriptVersionId> {
        let mut tx = self.pool.begin().await?;
        let next_version: i32 = sqlx::query(
            "select coalesce(max(version), 0) + 1 as v from script_versions where script_id = $1",
        )
        .bind(script_id)
        .fetch_one(&mut *tx)
        .await?
        .get("v");
        let row = sqlx::query(
            "insert into script_versions (script_id, version, source, source_sha256, bytecode, luau_abi)
             values ($1, $2, $3, $4, $5, $6) returning id",
        )
        .bind(script_id)
        .bind(next_version)
        .bind(source)
        .bind(source_sha256)
        .bind(bytecode)
        .bind(luau_abi)
        .fetch_one(&mut *tx)
        .await?;
        let version_id: ScriptVersionId = row.get("id");
        sqlx::query("update scripts set active_version_id = $1, updated_at = now() where id = $2")
            .bind(version_id)
            .bind(script_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(version_id)
    }

    pub async fn get_script_version(&self, id: ScriptVersionId) -> Result<ScriptVersion> {
        let row = sqlx::query(
            "select id, script_id, version, source, source_sha256, bytecode, luau_abi, created_at
             from script_versions where id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(ScriptVersion {
            id: row.get("id"),
            script_id: row.get("script_id"),
            version: row.get("version"),
            source: row.get("source"),
            source_sha256: hex::encode(row.get::<Vec<u8>, _>("source_sha256")),
            bytecode: row.get("bytecode"),
            luau_abi: row.get("luau_abi"),
            created_at: row.get("created_at"),
        })
    }

    // ---- triggers ----

    #[allow(clippy::too_many_arguments)]
    pub async fn create_trigger(
        &self,
        script_id: ScriptId,
        kind: TriggerKind,
        cron: Option<&str>,
        timezone: Option<&str>,
        interval_ms: Option<i64>,
        event_source: Option<&str>,
        misfire_policy: MisfirePolicy,
        overlap_policy: OverlapPolicy,
        next_run_at: Option<DateTime<Utc>>,
    ) -> Result<TriggerId> {
        let row = sqlx::query(
            "insert into triggers
                (script_id, kind, cron, timezone, interval_ms, event_source,
                 misfire_policy, overlap_policy, next_run_at)
             values ($1, $2::trigger_kind, $3, $4, $5, $6, $7::misfire_policy, $8::overlap_policy, $9)
             returning id",
        )
        .bind(script_id)
        .bind(trigger_kind_str(kind))
        .bind(cron)
        .bind(timezone)
        .bind(interval_ms)
        .bind(event_source)
        .bind(misfire_policy_str(misfire_policy))
        .bind(overlap_policy_str(overlap_policy))
        .bind(next_run_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get("id"))
    }

    pub async fn get_trigger(&self, id: TriggerId) -> Result<Trigger> {
        let row = sqlx::query(
            "select id, script_id, kind::text, enabled, cron, timezone, interval_ms,
                    event_source, event_filter, misfire_policy::text, overlap_policy::text,
                    max_attempts, backoff_ms, next_run_at, last_run_at
             from triggers where id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(trigger_from_row(&row))
    }

    pub async fn list_triggers_for_script(&self, script_id: ScriptId) -> Result<Vec<Trigger>> {
        let rows = sqlx::query(
            "select id, script_id, kind::text, enabled, cron, timezone, interval_ms,
                    event_source, event_filter, misfire_policy::text, overlap_policy::text,
                    max_attempts, backoff_ms, next_run_at, last_run_at
             from triggers where script_id = $1 order by created_at",
        )
        .bind(script_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(trigger_from_row).collect())
    }

    /// Claim up to `limit` enabled cron/interval triggers that are due
    /// (`next_run_at <= now`), locking each row so concurrent
    /// materializers on other nodes skip it rather than double-fire.
    /// Caller (the materializer loop) must update `next_run_at` in the
    /// same transaction it inserts the resulting run.
    pub async fn claim_due_triggers(&self, limit: i64) -> Result<Vec<Trigger>> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "select id, script_id, kind::text, enabled, cron, timezone, interval_ms,
                    event_source, event_filter, misfire_policy::text, overlap_policy::text,
                    max_attempts, backoff_ms, next_run_at, last_run_at
             from triggers
             where enabled and kind in ('cron', 'interval') and next_run_at <= now()
             order by next_run_at
             limit $1
             for update skip locked",
        )
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        let triggers: Vec<Trigger> = rows.iter().map(trigger_from_row).collect();
        tx.commit().await?;
        Ok(triggers)
    }

    /// Enabled event triggers whose `event_source` matches an inbound
    /// event's subject exactly. No `SKIP LOCKED`/leasing here — unlike
    /// cron/interval triggers there's no `next_run_at` to race over, and
    /// a fan-out to multiple matching triggers (multiple scripts
    /// subscribed to the same subject) is the intended behavior, not a
    /// conflict to arbitrate.
    pub async fn list_event_triggers_by_source(&self, source: &str) -> Result<Vec<Trigger>> {
        let rows = sqlx::query(
            "select id, script_id, kind::text, enabled, cron, timezone, interval_ms,
                    event_source, event_filter, misfire_policy::text, overlap_policy::text,
                    max_attempts, backoff_ms, next_run_at, last_run_at
             from triggers
             where enabled and kind = 'event' and event_source = $1",
        )
        .bind(source)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(trigger_from_row).collect())
    }

    /// Whether this trigger has a run that hasn't finished yet
    /// (`pending`, `leased`, or `running`) — what `OverlapPolicy::Skip`
    /// checks before materializing a new one.
    pub async fn trigger_has_active_run(&self, trigger_id: TriggerId) -> Result<bool> {
        let row = sqlx::query("select exists(select 1 from runs where trigger_id = $1 and status in ('pending', 'leased', 'running')) as e")
            .bind(trigger_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("e"))
    }

    pub async fn set_trigger_next_run(
        &self,
        id: TriggerId,
        next_run_at: DateTime<Utc>,
        last_run_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query("update triggers set next_run_at = $1, last_run_at = $2, updated_at = now() where id = $3")
            .bind(next_run_at)
            .bind(last_run_at)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- runs ----

    /// Idempotent insert: `ON CONFLICT (idempotency_key) DO NOTHING`, so a
    /// duplicate materializer pass, a redelivered event, or a retried
    /// webhook is free. Returns `None` when the row already existed.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_pending_run(
        &self,
        tenant_id: TenantId,
        script_id: ScriptId,
        script_version_id: ScriptVersionId,
        trigger_id: Option<TriggerId>,
        scheduled_for: Option<DateTime<Utc>>,
        chain_depth: u32,
        payload: serde_json::Value,
        idempotency_key: &str,
    ) -> Result<Option<RunId>> {
        let mut tx = self.pool.begin().await?;
        let existing = sqlx::query("select 1 from runs where idempotency_key = $1")
            .bind(idempotency_key)
            .fetch_optional(&mut *tx)
            .await?;
        if existing.is_some() {
            tx.commit().await?;
            return Ok(None);
        }
        // Unlocked read first: the common case is no quota configured at
        // all, and taking a row lock on every insert would serialize every
        // concurrent run-creation request for a tenant on this hot path for
        // zero benefit when there's nothing to enforce. Only escalate to a
        // lock (below) once a limit is actually configured.
        let max_runs_per_minute: Option<i32> =
            sqlx::query_scalar("select max_runs_per_minute from tenants where id = $1")
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(StoreError::NotFound)?;
        if let Some(limit) = max_runs_per_minute {
            // Re-fetch under a lock so concurrent inserts for this tenant
            // serialize here — needed for the count check below to mean
            // anything under concurrency.
            sqlx::query("select 1 from tenants where id = $1 for update")
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
            let recent_runs: i64 = sqlx::query_scalar(
                "select count(*)
                 from runs
                 where tenant_id = $1
                   and run_at >= now() - interval '1 minute'",
            )
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
            if recent_runs >= i64::from(limit) {
                return Err(StoreError::RunsPerMinuteQuotaExceeded { limit });
            }
        }
        let row = sqlx::query(
            "insert into runs
               (tenant_id, script_id, script_version_id, trigger_id, scheduled_for, chain_depth, payload, idempotency_key)
             values ($1, $2, $3, $4, $5, $6, $7, $8)
             on conflict (idempotency_key) do nothing
             returning id",
        )
        .bind(tenant_id)
        .bind(script_id)
        .bind(script_version_id)
        .bind(trigger_id)
        .bind(scheduled_for)
        .bind(chain_depth as i32)
        .bind(payload)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(|r| r.get("id")))
    }

    pub async fn get_run(&self, id: RunId) -> Result<Run> {
        let row = sqlx::query(
            "select id, tenant_id, script_id, script_version_id, trigger_id, chain_depth, status::text,
                    scheduled_for, run_at, attempt, payload, idempotency_key,
                    started_at, finished_at, duration_ms, mem_peak_bytes, result, error
             from runs where id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(run_from_row(&row))
    }

    pub async fn list_runs(&self, script_id: ScriptId, limit: i64) -> Result<Vec<Run>> {
        let rows = sqlx::query(
            "select id, tenant_id, script_id, script_version_id, trigger_id, chain_depth, status::text,
                    scheduled_for, run_at, attempt, payload, idempotency_key,
                    started_at, finished_at, duration_ms, mem_peak_bytes, result, error
             from runs where script_id = $1 order by run_at desc limit $2",
        )
        .bind(script_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(run_from_row).collect())
    }

    /// Lease up to `limit` pending runs for `owner` (this node's id),
    /// setting `status = leased` and a lease deadline. `SKIP LOCKED` means
    /// N dispatcher nodes cooperate for free — each just takes whatever
    /// isn't already locked by another node's in-flight transaction.
    ///
    /// Leases due `pending` runs, skipping any whose script is already at
    /// `scripts.max_concurrency` in-flight runs (`leased` + `running`).
    /// The per-script cap is enforced under a row lock on each candidate
    /// script (see the locking loop below), so concurrent dispatcher nodes
    /// can't both race past the same script's remaining capacity in one
    /// tick — that guarantee is airtight.
    ///
    /// Eligibility also checks two per-tenant quotas: `max_concurrent_runs`
    /// across every script the tenant owns, and `max_cpu_seconds_per_day`
    /// against trailing-24h `runs.duration_ms`. Unlike `max_concurrency`,
    /// these are snapshot-based, not airtight: the `for update of r, t skip
    /// locked` lock on `due` prevents two nodes from leasing the exact same
    /// run row, but doesn't stop them from each reading the same stale
    /// tenant in-flight/CPU count for *different* rows of the same tenant
    /// and both leasing against it — the same class of best-effort gap
    /// `max_concurrency` had before it got the script-locking loop. Making
    /// tenant quotas equally airtight would need the same kind of
    /// incremental per-tenant locking loop; not done here since these are
    /// soft resource guards, not a security boundary.
    pub async fn lease_pending_runs(
        &self,
        owner: &str,
        lease_seconds: i64,
        limit: i64,
    ) -> Result<Vec<Run>> {
        // `in_flight` is a snapshot at the start of the lease query — it
        // does NOT update as rows get leased further down in the same
        // statement, so a plain `count < max_concurrency` filter would
        // let every pending run of a script pass independently, all
        // seeing the same stale count (caught by a test leasing 2 pending
        // runs on a max_concurrency=1 script in one call and getting
        // both). `ranked`'s per-script row_number fixes that *within one
        // statement*. The extra row lock on each candidate `scripts` row
        // below makes the same guarantee hold across concurrent nodes too.
        let mut tx = self.pool.begin().await?;
        let mut locked_script_ids: Vec<ScriptId> = Vec::new();
        let mut remaining_capacity = 0_i64;

        // Locks a batch of due scripts per round trip (rather than one at a
        // time) — `limit` due scripts is always enough to cover `limit`
        // capacity, so the common case finishes in a single query. Still
        // loops if a batch turns out to be all zero-capacity (fully busy)
        // scripts, since `for update ... skip locked` only skips rows
        // already locked elsewhere, not ones that turn out unhelpful here.
        while remaining_capacity < limit {
            let rows = sqlx::query(
                "with due_scripts as (
                    select r.script_id, min(r.run_at) as first_run_at
                    from runs r
                    where r.status = 'pending'
                      and r.run_at <= now()
                      and not (r.script_id = any($1::uuid[]))
                    group by r.script_id
                 ),
                 in_flight as (
                    select script_id, count(*) as n
                    from runs
                    where status in ('leased', 'running')
                    group by script_id
                 )
                 select s.id, greatest(s.max_concurrency - coalesce(f.n, 0), 0) as capacity
                 from due_scripts d
                 join scripts s on s.id = d.script_id
                 left join in_flight f on f.script_id = s.id
                 order by d.first_run_at
                 limit $2
                 for update of s skip locked",
            )
            .bind(&locked_script_ids)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await?;

            if rows.is_empty() {
                break;
            }
            for row in rows {
                locked_script_ids.push(row.get("id"));
                remaining_capacity += row.get::<i64, _>("capacity");
            }
        }

        if locked_script_ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "with in_flight as (
                select script_id, count(*) as n
                from runs
                where status in ('leased', 'running')
                  and script_id = any($4::uuid[])
                group by script_id
             ),
             tenant_in_flight as (
               select tenant_id, count(*) as n
               from runs
               where status in ('leased', 'running')
               group by tenant_id
             ),
             cpu_24h as (
               select tenant_id, coalesce(sum(duration_ms), 0) as used_ms
               from runs
               where duration_ms is not null
                 and finished_at >= now() - interval '24 hours'
               group by tenant_id
             ),
             ranked as (
                select r.id,
                       row_number() over (partition by r.script_id order by r.run_at) as script_rn,
                       row_number() over (partition by r.tenant_id order by r.run_at) as tenant_rn,
                       s.max_concurrency - coalesce(f.n, 0) as script_capacity,
                       case
                           when t.max_concurrent_runs is null then null
                           else t.max_concurrent_runs - coalesce(tf.n, 0)
                       end as tenant_capacity,
                       coalesce(c.used_ms, 0) as used_ms,
                       t.max_cpu_seconds_per_day
                from runs r
                join scripts s on s.id = r.script_id
                join tenants t on t.id = r.tenant_id
                left join in_flight f on f.script_id = r.script_id
                left join tenant_in_flight tf on tf.tenant_id = r.tenant_id
                left join cpu_24h c on c.tenant_id = r.tenant_id
                where r.status = 'pending'
                  and r.run_at <= now()
                  and r.script_id = any($4::uuid[])
             ),
             eligible as (
                select id
                from ranked
                where script_rn <= script_capacity
                  and (tenant_capacity is null or tenant_rn <= tenant_capacity)
                  and (
                       max_cpu_seconds_per_day is null
                       or used_ms < max_cpu_seconds_per_day * 1000
                  )
             ),
             due as (
                select r.id
                from runs r
                join tenants t on t.id = r.tenant_id
                where r.id in (select id from eligible)
                order by r.run_at
                limit $3
                for update of r, t skip locked
             )
             update runs set status = 'leased', lease_owner = $1,
                    lease_expires_at = now() + make_interval(secs => $2)
             from due where runs.id = due.id
             returning runs.id, runs.tenant_id, runs.script_id, runs.script_version_id, runs.trigger_id,
                       runs.chain_depth, runs.status::text, runs.scheduled_for, runs.run_at, runs.attempt, runs.payload,
                       runs.idempotency_key, runs.started_at, runs.finished_at, runs.duration_ms,
                       runs.mem_peak_bytes, runs.result, runs.error",
        )
        .bind(owner)
        .bind(lease_seconds)
        .bind(limit)
        .bind(&locked_script_ids)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(run_from_row).collect())
    }

    pub async fn mark_run_started(&self, id: RunId) -> Result<()> {
        sqlx::query("update runs set status = 'running', started_at = now() where id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finish_run(
        &self,
        id: RunId,
        status: RunStatus,
        duration_ms: Option<i64>,
        mem_peak_bytes: Option<i64>,
        result: Option<serde_json::Value>,
        error: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "update runs set status = $1::run_status, finished_at = now(),
                    duration_ms = $2, mem_peak_bytes = $3, result = $4, error = $5
             where id = $6",
        )
        .bind(run_status_str(status))
        .bind(duration_ms)
        .bind(mem_peak_bytes)
        .bind(result)
        .bind(error)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// `seq` is a plain identity column (see migrations/0002) — no
    /// read-before-write, so this is a single O(1) insert regardless of
    /// how many log lines a run has already produced. It used to compute
    /// `coalesce((select max(seq)+1 from run_logs where run_id = $1), 1)`
    /// per insert, which was O(n) per line (O(n^2) total for n lines in
    /// one run) and raced under concurrent inserts for the same run.
    pub async fn append_run_log(&self, run_id: RunId, level: &str, message: &str) -> Result<()> {
        sqlx::query("insert into run_logs (run_id, level, message) values ($1, $2, $3)")
            .bind(run_id)
            .bind(level)
            .bind(message)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Requeue runs whose lease expired (the node holding them died or
    /// stalled) back to `pending` with `attempt + 1`, or to `dead` once
    /// `max_attempts` (read from the owning trigger, default 3 for
    /// manual/event runs with no trigger) is exceeded.
    pub async fn reap_expired_leases(&self, limit: i64) -> Result<i64> {
        let result = sqlx::query(
            "with expired as (
                select r.id, coalesce(t.max_attempts, 3) as max_attempts
                from runs r
                left join triggers t on t.id = r.trigger_id
                where r.status = 'leased' and r.lease_expires_at < now()
                limit $1
             )
             update runs set
                status = case when runs.attempt >= expired.max_attempts then 'dead' else 'pending' end::run_status,
                attempt = runs.attempt + 1,
                lease_owner = null,
                lease_expires_at = null
             from expired where runs.id = expired.id",
        )
        .bind(limit)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() as i64)
    }

    /// Backs the `pending_runs` gauge (see `telemetry.rs`) — the queue
    /// depth is the single most direct signal that dispatch is falling
    /// behind materialization, whatever the cause.
    pub async fn count_pending_runs(&self) -> Result<i64> {
        let row: (i64,) = sqlx::query_as("select count(*) from runs where status = 'pending'")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.0)
    }

    pub async fn ensure_run_logs_partition(&self, day: NaiveDate) -> Result<()> {
        let start = day.and_hms_opt(0, 0, 0).expect("valid midnight").and_utc();
        let end = day
            .checked_add_days(Days::new(1))
            .expect("next day")
            .and_hms_opt(0, 0, 0)
            .expect("valid midnight")
            .and_utc();
        let partition = run_logs_partition_name(day);
        let sql = format!(
            "create table if not exists {partition} partition of run_logs for values from ('{start}') to ('{end}')",
            start = start.to_rfc3339(),
            end = end.to_rfc3339(),
        );
        sqlx::query(&sql).execute(&self.pool).await?;
        Ok(())
    }

    /// Retention works at whole-day granularity because the table is
    /// partitioned by UTC day: partitions strictly before the cutoff day
    /// are dropped, and the cutoff day itself is kept until it ages out
    /// fully on the next pass.
    pub async fn drop_run_logs_partitions_before(&self, cutoff: DateTime<Utc>) -> Result<usize> {
        let rows = sqlx::query(
            "select child.relname
             from pg_inherits
             join pg_class parent on parent.oid = pg_inherits.inhparent
             join pg_namespace parent_ns on parent_ns.oid = parent.relnamespace
             join pg_class child on child.oid = pg_inherits.inhrelid
             join pg_namespace child_ns on child_ns.oid = child.relnamespace
             where parent_ns.nspname = current_schema()
               and child_ns.nspname = current_schema()
               and parent.relname = 'run_logs'",
        )
        .fetch_all(&self.pool)
        .await?;

        let cutoff_day = cutoff.date_naive();
        let mut dropped = 0;
        for row in rows {
            let name: String = row.get("relname");
            let Some(day) = parse_run_logs_partition_day(&name) else {
                continue;
            };
            let Some(end_day) = day.checked_add_days(Days::new(1)) else {
                continue;
            };
            if end_day <= cutoff_day {
                let sql = format!("drop table if exists {name}");
                sqlx::query(&sql).execute(&self.pool).await?;
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    // ---- webhooks ----

    /// Returns the raw token (shown once, like an API key — only the hash
    /// is persisted) alongside the webhook id.
    pub async fn create_webhook(&self, script_id: ScriptId) -> Result<(Uuid, String)> {
        let raw = generate_api_key(); // same shape/entropy requirements as an API key
        let hash = sha256(raw.as_bytes());
        let row = sqlx::query(
            "insert into webhooks (script_id, token_sha256) values ($1, $2) returning id",
        )
        .bind(script_id)
        .bind(&hash)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get("id"), raw))
    }

    /// `(webhook_id, script_id, hmac_secret)` for an enabled webhook
    /// matching this raw token, or `None`.
    pub async fn find_webhook_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<(Uuid, ScriptId, Option<Vec<u8>>)>> {
        let hash = sha256(raw_token.as_bytes());
        let row = sqlx::query(
            "select id, script_id, hmac_secret from webhooks where token_sha256 = $1 and enabled",
        )
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| (r.get("id"), r.get("script_id"), r.get("hmac_secret"))))
    }

    // ---- kv (per-script state, used by the capability broker) ----

    pub async fn kv_get(
        &self,
        script_id: ScriptId,
        key: &str,
    ) -> Result<Option<serde_json::Value>> {
        let row = sqlx::query(
            "select value from kv where script_id = $1 and key = $2
             and (expires_at is null or expires_at > now())",
        )
        .bind(script_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get("value")))
    }

    pub async fn kv_set(
        &self,
        script_id: ScriptId,
        key: &str,
        value: serde_json::Value,
        ttl_seconds: Option<i64>,
    ) -> Result<()> {
        sqlx::query(
            "insert into kv (script_id, key, value, updated_at, expires_at)
             values ($1, $2, $3, now(), case when $4::bigint is null then null else now() + make_interval(secs => $4) end)
             on conflict (script_id, key) do update set value = excluded.value, updated_at = now(), expires_at = excluded.expires_at",
        )
        .bind(script_id)
        .bind(key)
        .bind(value)
        .bind(ttl_seconds)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn kv_delete(&self, script_id: ScriptId, key: &str) -> Result<()> {
        sqlx::query("delete from kv where script_id = $1 and key = $2")
            .bind(script_id)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn kv_list(&self, script_id: ScriptId, prefix: &str) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "select key from kv where script_id = $1 and key like $2 || '%'
             and (expires_at is null or expires_at > now()) order by key",
        )
        .bind(script_id)
        .bind(prefix)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| r.get("key")).collect())
    }
}

fn script_from_row(row: &sqlx::postgres::PgRow) -> Script {
    Script {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        name: row.get("name"),
        active_version_id: row.get("active_version_id"),
        max_concurrency: row.get("max_concurrency"),
        timeout_ms: row.get("timeout_ms"),
        memory_bytes: row.get("memory_bytes"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

pub fn run_logs_partition_name(day: NaiveDate) -> String {
    format!("run_logs_p{}", day.format("%Y%m%d"))
}

fn parse_run_logs_partition_day(name: &str) -> Option<NaiveDate> {
    let suffix = name.strip_prefix("run_logs_p")?;
    NaiveDate::parse_from_str(suffix, "%Y%m%d").ok()
}

fn trigger_kind_str(k: TriggerKind) -> &'static str {
    match k {
        TriggerKind::Cron => "cron",
        TriggerKind::Interval => "interval",
        TriggerKind::Event => "event",
        TriggerKind::Manual => "manual",
    }
}
fn parse_trigger_kind(s: &str) -> TriggerKind {
    match s {
        "cron" => TriggerKind::Cron,
        "interval" => TriggerKind::Interval,
        "event" => TriggerKind::Event,
        _ => TriggerKind::Manual,
    }
}

fn misfire_policy_str(p: MisfirePolicy) -> &'static str {
    match p {
        MisfirePolicy::Skip => "skip",
        MisfirePolicy::BackfillOne => "backfill_one",
        MisfirePolicy::BackfillAll => "backfill_all",
    }
}
fn parse_misfire_policy(s: &str) -> MisfirePolicy {
    match s {
        "backfill_one" => MisfirePolicy::BackfillOne,
        "backfill_all" => MisfirePolicy::BackfillAll,
        _ => MisfirePolicy::Skip,
    }
}

fn overlap_policy_str(p: OverlapPolicy) -> &'static str {
    match p {
        OverlapPolicy::Allow => "allow",
        OverlapPolicy::Skip => "skip",
        OverlapPolicy::Queue => "queue",
    }
}
fn parse_overlap_policy(s: &str) -> OverlapPolicy {
    match s {
        "allow" => OverlapPolicy::Allow,
        "queue" => OverlapPolicy::Queue,
        _ => OverlapPolicy::Skip,
    }
}

fn run_status_str(s: RunStatus) -> &'static str {
    match s {
        RunStatus::Pending => "pending",
        RunStatus::Leased => "leased",
        RunStatus::Running => "running",
        RunStatus::Succeeded => "succeeded",
        RunStatus::Failed => "failed",
        RunStatus::TimedOut => "timed_out",
        RunStatus::Cancelled => "cancelled",
        RunStatus::Dead => "dead",
    }
}
fn parse_run_status(s: &str) -> RunStatus {
    match s {
        "leased" => RunStatus::Leased,
        "running" => RunStatus::Running,
        "succeeded" => RunStatus::Succeeded,
        "failed" => RunStatus::Failed,
        "timed_out" => RunStatus::TimedOut,
        "cancelled" => RunStatus::Cancelled,
        "dead" => RunStatus::Dead,
        _ => RunStatus::Pending,
    }
}

fn trigger_from_row(row: &sqlx::postgres::PgRow) -> Trigger {
    Trigger {
        id: row.get("id"),
        script_id: row.get("script_id"),
        kind: parse_trigger_kind(row.get::<String, _>("kind").as_str()),
        enabled: row.get("enabled"),
        cron: row.get("cron"),
        timezone: row.get("timezone"),
        interval_ms: row.get("interval_ms"),
        event_source: row.get("event_source"),
        event_filter: row.get("event_filter"),
        misfire_policy: parse_misfire_policy(row.get::<String, _>("misfire_policy").as_str()),
        overlap_policy: parse_overlap_policy(row.get::<String, _>("overlap_policy").as_str()),
        max_attempts: row.get("max_attempts"),
        backoff_ms: row.get("backoff_ms"),
        next_run_at: row.get("next_run_at"),
        last_run_at: row.get("last_run_at"),
    }
}

fn run_from_row(row: &sqlx::postgres::PgRow) -> Run {
    Run {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        script_id: row.get("script_id"),
        script_version_id: row.get("script_version_id"),
        trigger_id: row.get("trigger_id"),
        chain_depth: row.get::<i32, _>("chain_depth") as u32,
        status: parse_run_status(row.get::<String, _>("status").as_str()),
        scheduled_for: row.get("scheduled_for"),
        run_at: row.get("run_at"),
        attempt: row.get("attempt"),
        payload: row.get("payload"),
        idempotency_key: row.get("idempotency_key"),
        started_at: row.get("started_at"),
        finished_at: row.get("finished_at"),
        duration_ms: row.get("duration_ms"),
        mem_peak_bytes: row.get("mem_peak_bytes"),
        result: row.get("result"),
        error: row.get("error"),
    }
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

/// Minimal base64 for the rare "inbound event/webhook body isn't JSON"
/// fallback path (both `api.rs`'s webhook ingress and `events.rs`'s NATS
/// handler use this) — not on any hot path, and pure trivially-verified
/// encoding rather than a security primitive, so a small hand-rolled
/// encoder is fine here (unlike hashing — see this crate's git history
/// for why that distinction matters).
pub fn base64_lite(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18 & 0x3f) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6 & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 32 random bytes (CSPRNG via `rand`'s `ThreadRng`), hex-encoded — safe
/// to put straight in an `Authorization: Bearer` header, unambiguous to
/// copy-paste (no base64 padding/URL-safety questions).
fn generate_api_key() -> String {
    use rand::Rng; // rand 0.10 renamed the old `RngCore` trait to `Rng`
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}
