> **This is the original planning document**, written before any code
> existed, kept here for the design rationale (especially the defense-in-depth
> reasoning in "How it's isolated"/"Execution and sandboxing"). It is not a
> live spec: some details below evolved during implementation, and later
> work (OpenTelemetry, structured logging, the Helm chart, the CI/CD and
> supply-chain security pipeline) isn't reflected here at all. For current
> behavior, see `README.md` and the commit history, which mirrors this
> plan's milestones and documents every real bug found building it. Notable
> divergences: no `POST /v1/scripts/{id}/test` dry-run endpoint or
> `POST /v1/runs/{id}/cancel` exist; the adversarial `.luau` corpus described
> under "Verification" was never built as a separate suite (its cases are
> covered individually across the unit/integration tests instead); later
> rate limiting and per-tenant quota work also landed after this draft, so
> prefer `README.md` and the current code for exact behavior.

# coderunner — a Rust service for running untrusted Luau on cron, intervals, and events

## Context

We need a service that lets users submit Luau scripts and have them executed on our
infrastructure on three kinds of trigger: a cron expression, a fixed interval, or an
inbound event. The scripts are **untrusted** — treat every submission as hostile.

Luau's own sandboxing guide is explicit that its in-VM sandbox is *not* a proven
security boundary ("for guaranteed isolation, deploy separate VMs"), and that a long
running host (C/Rust) function bypasses the VM's interrupt checks entirely. So the VM
sandbox is one layer, not the layer. The design below is defence in depth:

```
VM limits (memory cap, interrupt deadline, stdlib subset, sandbox(true))
  → process limits (rlimits, seccomp allowlist, Landlock: no FS, no network)
    → supervisor watchdog (SIGKILL + respawn)
      → capability brokering (worker can't do I/O at all; it asks the parent)
```

The last layer is the load-bearing one: **the worker process has no network and no
filesystem**. Everything a script can reach — HTTP, KV, event emission — is an RPC back
to the supervisor, which is where policy (SSRF guards, allowlists, budgets, quotas)
lives. That makes the trusted surface small and auditable.

Target is multi-node from day one with Postgres as the coordination point, so there is
no leader election and no single point of failure.

Greenfield: `/home/nicolas/coderunner` is empty. Nothing to reuse yet.

## Architecture

```
                    ┌──────────── node (one process) ────────────┐
  HTTP API   ───────▶ axum: /v1/scripts /v1/triggers /v1/runs     │
  webhooks   ───────▶ /hooks/{token}                              │
  NATS JS    ───────▶ consumer ──┐                                │
                      │          ▼                                │
                      │   materializer ─┐                         │
                      │   dispatcher  ──┼─▶ worker pool supervisor │
                      │   reaper      ──┘        │      ▲         │
                      │        │                 │ IPC  │ cap RPC │
                      └────────┼─────────────────┼──────┼─────────┘
                               ▼                 ▼      │
                         ┌──────────┐    ┌───────────────────────┐
                         │ Postgres │    │ runner proc (no net,  │
                         └──────────┘    │  no fs, seccomp)      │
                          SKIP LOCKED    │   one Luau VM per run │
                          leasing        └───────────────────────┘
```

Every node runs all loops. Work is distributed purely by `FOR UPDATE SKIP LOCKED`
leases on the `runs` table.

## Repo layout (cargo workspace)

```
coderunner/
  Cargo.toml                 # workspace
  compose.yaml               # postgres + nats for local dev
  migrations/                # sqlx migrations
  crates/
    proto/                   # IPC message enums, shared by server+runner. No deps on either.
    core/                    # domain types, trigger math, policy (SSRF, budgets), storage trait
    runner/                  # bin: the sandboxed worker. mlua lives ONLY here.
    server/                  # bin: api + scheduler + supervisor + capability broker
  tests/adversarial/*.luau   # hostile script corpus
```

Keeping `mlua` confined to `runner` matters: the server binary must not link the Luau VM.

## Crate choices

| Need | Crate | Note |
|---|---|---|
| Luau VM | `mlua` w/ `luau`, `vendored`, `serialize` | `sandbox()`, `set_memory_limit()`, `set_interrupt()` are all Luau-gated and all present. Swap to `mluau` fork if we hit yield/continuation limits. |
| Cron | `croner` + `chrono-tz` | Handles timezones and DST correctly; `cron`/`saffron` don't take a tz in the expression. |
| DB | `sqlx` (postgres, rustls) | Compile-time checked queries + migrations. |
| HTTP server | `axum` + `tower-http` | |
| HTTP client | `reqwest` (rustls) | Supervisor-side only, with a custom resolver. |
| Events | `async-nats` (JetStream) | Durable pull consumers. Behind an `EventBus` trait so Redis Streams/Kafka can slot in. |
| IPC | `tokio-util` LengthDelimitedCodec + `postcard` | Framed, length-prefixed, over a `socketpair`. |
| Sandbox | `extrasafe` (seccomp + Landlock + userns), `rlimit`, `nix` | Landlock ≥6.2 can deny `connect`/`bind`, which is what makes "no network" real. |
| Observability | `tracing`, `opentelemetry`, `metrics-exporter-prometheus` | |

## Data model (Postgres)

```
tenants(id, name, created_at)
api_keys(id, tenant_id, key_sha256, scopes[], revoked_at)

scripts(id, tenant_id, name, active_version_id, max_concurrency,
        timeout_ms, memory_bytes, created_at, updated_at)
        UNIQUE(tenant_id, name)

script_versions(id, script_id, version, source, source_sha256,
                bytecode, luau_abi, created_at)
        UNIQUE(script_id, version)

triggers(id, script_id, kind, enabled,
         cron, timezone, interval_ms,                -- cron/interval
         event_source, event_filter jsonb,            -- event
         misfire_policy, overlap_policy,
         max_attempts, backoff_ms,
         next_run_at, last_run_at)

runs(id, tenant_id, script_id, script_version_id, trigger_id,
     status, scheduled_for, run_at, attempt, payload jsonb,
     lease_owner, lease_expires_at,
     started_at, finished_at, duration_ms, mem_peak_bytes,
     result jsonb, error, error_kind,
     idempotency_key UNIQUE)

run_logs(run_id, seq, ts, level, message)             -- partition by day, retention job
kv(script_id, key, value jsonb, updated_at, expires_at)  PRIMARY KEY(script_id, key)
```

Enums: `trigger_kind(cron|interval|event|manual)`,
`run_status(pending|leased|running|succeeded|failed|timed_out|cancelled|dead)`.

Indexes that carry the system: partial `runs(run_at) WHERE status='pending'`, and
`triggers(next_run_at) WHERE enabled`.

`idempotency_key` is the dedup backbone — `trigger:{id}:{scheduled_for}` for schedules,
the NATS message id for broker events, a client header or body hash for webhooks. Every
insert is `ON CONFLICT DO NOTHING`, so duplicate delivery is free of charge.

## Scheduling

Three loops per node, all using `FOR UPDATE SKIP LOCKED` so N nodes cooperate without a leader:

- **materializer** (~1s): claim due `triggers`, insert a pending `run`, compute the next
  occurrence with `croner` (or `last + interval_ms`), advance `next_run_at`. Insert and
  advance happen in one transaction.
- **dispatcher**: lease `pending` runs up to the number of free local worker slots, set
  `lease_owner`/`lease_expires_at`, hand to the supervisor. Heartbeat extends the lease
  while running.
- **reaper** (~10s): runs whose lease expired (node died mid-run) go back to `pending`
  with `attempt+1`, or to `dead` past `max_attempts`.

Policies live on the trigger:
- **misfire** (what to do after downtime): `skip` (default — jump to the next future
  occurrence), `backfill_one`, `backfill_all` (capped).
- **overlap**: `allow`, `skip` (default), `queue` — enforced at lease time against
  `scripts.max_concurrency`.

## Execution and sandboxing

**Supervisor** forks a pool of `runner` processes at boot (size ≈ 2–4× cores, since most
runs will be I/O-bound on brokered HTTP), each with a `socketpair` on fd 3. One run at a
time per worker — that way a timeout kill has no collateral damage. A worker is recycled
after N runs (default 100) and unconditionally after any timeout, OOM, or abnormal exit.

**Worker hardening**, applied at startup before any user code exists:
1. drop privileges if root; `prctl(PR_SET_NO_NEW_PRIVS)`
2. `setrlimit`: `AS`, `CPU`, `NOFILE`, `FSIZE=0`, `CORE=0`, `NPROC=0`
3. Landlock: deny all filesystem access, deny `connect`/`bind`
4. seccomp allowlist (via `extrasafe`): socket read/write, mmap/brk, futex, clock_gettime,
   exit, signal returns. No `execve`, no `openat`, no `socket`, no `clone`.
5. send `Ready`, then loop on run requests

**Per run**, inside the worker:
```rust
let lua = Lua::new_with(
    StdLib::MATH | StdLib::STRING | StdLib::TABLE | StdLib::BIT32
        | StdLib::UTF8 | StdLib::VECTOR | StdLib::COROUTINE,
    LuaOptions::default(),
)?;                                   // no io, os, package, debug
lua.set_memory_limit(limits.memory_bytes)?;
install_host_shims(&lua, &ipc)?;      // log, http, store, emit, json
lua.sandbox(true)?;                   // globals + metatables readonly
lua.set_interrupt(move |_| if Instant::now() >= deadline {
    Err(Error::runtime("deadline exceeded"))   // Err aborts the VM
} else { Ok(VmState::Continue) });
```
Then load the cached bytecode with `ChunkMode::Binary` and call it with the payload
converted through `LuaSerdeExt` under explicit depth and size caps. Fresh `Lua` per run,
dropped at the end.

**Bytecode cache**: compile at deploy time via `mlua::Compiler`, store in
`script_versions.bytecode` keyed by `(source_sha256, luau_abi)`. Luau bytecode is *not*
version-stable across Luau upgrades, so `luau_abi` mismatch ⇒ recompile. **The API never
accepts bytecode** — source only, compiled server-side.

**Watchdog**: the supervisor arms a `timeout_ms + grace` timer independent of the VM
interrupt, because a script blocked inside a host call never reaches an interrupt check.
On expiry: SIGKILL, mark `timed_out`, respawn.

## IPC and the capability broker

Framed `postcard` messages both ways, request/response multiplexed by `id` so a run can
have a capability call in flight while streaming logs.

```rust
// host → worker
enum HostMsg { Start { run_id, bytecode, payload, limits }, CapResp { id, result }, Cancel { run_id } }
// worker → host
enum WorkerMsg { Ready, Log { run_id, level, msg }, CapReq { id, run_id, req }, Finished { run_id, result, stats } }

enum CapReq { HttpFetch {..}, KvGet {..}, KvSet {..}, KvDelete {..}, KvList {..}, Emit {..} }
```

`limits` travels with `Start`: `timeout_ms`, `memory_bytes`, `log_bytes`, `http_budget`,
`emit_budget`, `kv_ops_budget`. The worker enforces the cheap ones locally; the supervisor
re-checks every one of them (never trust the worker — it runs hostile code in-process).

## Luau-facing API

```lua
log.info(msg, fields?)   log.warn(...)   log.error(...)
http.fetch(url, { method, headers, body, timeout_ms }) -> { status, headers, body }
store.get(key) / store.set(key, value, ttl?) / store.delete(key) / store.list(prefix)
emit(topic, payload)
json.encode(v) / json.decode(s)
return <value>  -- persisted as runs.result
```

**`http.fetch` is the main risk surface.** Supervisor-side policy:
- resolve DNS ourselves, reject loopback/private/link-local/ULA/multicast, hard-block
  `169.254.169.254` and cloud metadata ranges; **connect to the pinned resolved IP** so
  DNS rebinding can't slip through the gap between check and connect
- max 3 redirects, each re-validated against the same rules
- per-tenant host allow/deny list, response body cap (5 MB), request timeout (10s),
  per-run request budget, per-tenant rate limit (v1 is in-memory per node, so
  fleet-wide throughput scales with node count)
- strip hop-by-hop headers; no `Host` override; no arbitrary auth header injection

**`emit`** publishes to `coderunner.events.{tenant}.{topic}` with an `x-depth` header
incremented from the triggering event. Beyond `max_chain_depth` (default 5) the emit
fails — that's the cutoff for runaway self-triggering loops, alongside the per-run budget.

## Events

- **Webhooks**: `POST /hooks/{token}` → constant-time token lookup → optional HMAC
  verification → body cap → insert pending run → `202 {run_id}`. Rate limited per hook
  with the same current per-node scope as the HTTP API and `http.fetch`.
- **NATS JetStream**: one durable pull consumer per subscription; each message inserts a
  run keyed on the message id and acks. Redelivery is idempotent by construction.
  Both go through the `runs` table rather than executing inline, so events inherit the
  same retries, quotas, and observability as scheduled work.

## HTTP API

```
POST   /v1/scripts                    create (compiles + validates, rejects syntax errors)
POST   /v1/scripts/{id}/versions      new version; activate atomically
GET    /v1/scripts/{id}
POST   /v1/scripts/{id}/run           manual invoke, returns run id
POST   /v1/scripts/{id}/test          dry run, not persisted
CRUD   /v1/triggers
GET    /v1/runs?script_id&status      list; GET /v1/runs/{id}, /v1/runs/{id}/logs
POST   /v1/runs/{id}/cancel
POST   /hooks/{token}                 webhook ingress (unauthenticated path, token-scoped)
GET    /metrics  /healthz  /readyz
```

Auth: per-tenant API keys (random 32 bytes, stored as SHA-256) with scopes.

## Observability and quotas

Metrics: `runs_total{status}`, `run_duration_seconds`, `run_queue_delay_seconds`,
`pending_runs`, `worker_restarts_total{reason}`, `cap_requests_total{kind,result}`,
`lease_expired_total`. Traces span API → run → each capability call.

Quotas per tenant: concurrent runs, runs/minute, total CPU-seconds/day, KV bytes,
log bytes/run. These quotas are unlimited by default: the tenant-level columns are
nullable, and `NULL` means "no cap configured yet". Run-creation quotas are enforced
when inserting runs; execution quotas are enforced at lease time and in the broker.

## Milestones

1. **Skeleton** — workspace, compose.yaml, migrations, sqlx wiring, script/trigger CRUD,
   compile-on-deploy validation. *Done when:* a script round-trips through the API.
2. **Execute** — `runner` bin, socketpair + framed IPC, Luau VM with memory limit and
   interrupt deadline, logs + result streamed back, `POST /run` works end to end.
3. **Harden** — rlimits, seccomp, Landlock, no-new-privs, supervisor watchdog + SIGKILL,
   worker recycling. *Done when:* the adversarial corpus is green.
4. **Schedule** — cron + interval triggers, SKIP LOCKED materializer/dispatcher/reaper,
   misfire + overlap policies, retries. *Done when:* two nodes share load with no dupes.
5. **Capabilities** — the broker: `http.fetch` with the full SSRF guard, `store`, `emit`,
   budgets.
6. **Events** — webhook ingress + NATS consumer/publisher, idempotency, chain depth caps.
7. **Production** — metrics, traces, quotas, log retention/partitioning, load test.

## Verification

- **Unit**: `croner` next-occurrence across DST spring-forward and fall-back; misfire and
  overlap state machines; the SSRF resolver against a table of hostile URLs
  (`169.254.169.254`, `127.0.0.1`, `[::1]`, `10.x`, rebinding domains, redirect chains);
  payload↔Lua conversion depth/size caps.
- **Integration** (`testcontainers`: postgres + nats): deploy → trigger → assert run row,
  logs, and result. A two-node test asserting no duplicate execution for one cron tick.
- **Adversarial corpus** — `tests/adversarial/*.luau`, each asserting a *specific*
  terminal status and that the worker pool recovered: infinite loop, allocation bomb,
  deep recursion, coroutine bomb, 1e9 string concat, `io.open`, `os.execute`,
  `require`, `loadstring`, `getfenv`, metatable escape on frozen globals, SSRF to
  metadata IP, self-emitting loop, oversized log flood, host-call hang (proves the
  watchdog fires where the interrupt can't).
- **Manual**: `docker compose up`, `cargo run -p coderunner-server -- serve`, then curl a
  script with a `*/1 * * * *` trigger and watch runs land.
- **Load**: `oha` against `/hooks/{token}`; assert p99 queue delay and — importantly —
  that the worker process count is stable afterward (no leaks, no zombies).

## Deployment: Kubernetes

Runs as a `Deployment` of N identical pods, each embedding one `server` process (API +
scheduler + supervisor + worker pool). No leader election needed — that's already how
the Postgres `SKIP LOCKED` leasing works, so this maps onto k8s with zero extra
coordination.

- **Pod security context**: `runAsNonRoot`, all Linux capabilities dropped,
  `readOnlyRootFilesystem: true` on the whole pod (workers already need no filesystem;
  server writes nothing to disk — logs to stdout, state in Postgres), pod-level
  `seccompProfile: RuntimeDefault`. Our per-worker in-process seccomp filter stacks on
  top of that (seccomp filters are cumulative/most-restrictive-wins), so it isn't in
  conflict.
- **Landlock kernel dependency**: node kernel versions vary across managed k8s (GKE/EKS/
  AKS) and 5.13+/6.2+ isn't guaranteed on every pool. Detect at boot; if unavailable,
  refuse to start in prod mode unless `--insecure-dev` is passed (same escape hatch as
  the existing macOS case — generalize that flag to "no Landlock" rather than
  "non-Linux").
- **Worker pool sizing**: derive from the pod's cgroup v2 limits
  (`/sys/fs/cgroup/cpu.max`, `memory.max`), not the node's core count — the pod's
  request/limit is the real budget, and a pod can share a large node.
- **Graceful shutdown**: k8s sends SIGTERM on rollout/scale-down. Server must stop
  leasing new runs immediately, let in-flight runs finish within
  `terminationGracePeriodSeconds` (config, default 30s, must exceed the largest
  `timeout_ms` in use or those runs get hard-killed and requeued instead of completing),
  then exit. `preStop` hook flips `/readyz` first so the Service stops routing before
  the drain starts.
- **Defense in depth at the network layer**: add a `NetworkPolicy` restricting pod
  egress away from node-local/link-local ranges (including the cloud metadata IP) in
  addition to the app-level SSRF guard in the capability broker — belt and suspenders,
  since NetworkPolicy enforcement/metadata-blocking defaults vary by cluster and cloud.
- **Manifests** under `deploy/k8s/`: `Deployment`, `Service`, `ServiceAccount` (no
  mounted token needed — `automountServiceAccountToken: false`), `HorizontalPodAutoscaler`
  on queue delay or CPU, `PodDisruptionBudget`, `NetworkPolicy`, plus a `ConfigMap`/
  `Secret` for DB DSN, NATS URL, and tenant quota defaults. `/metrics` gets a
  `ServiceMonitor` (or plain annotations) for Prometheus scraping.
- Postgres and NATS are treated as external dependencies (managed service or their own
  Helm-deployed clusters) — not bundled into this chart.

## Deferred

`require` between scripts / script sharing between tenants; per-worker cgroup v2 limits;
a web UI; WASM as an alternative runtime. Note the sandbox is Linux-only — on macOS the
build should refuse to start without an explicit `--insecure-dev` flag rather than
silently running unsandboxed.
