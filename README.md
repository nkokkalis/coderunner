# coderunner

Runs user-submitted Luau scripts, sandboxed, on a schedule (cron
expression or fixed interval) or on an event (an inbound webhook, or a
NATS JetStream message).

Full design rationale lives in `docs/architecture.md`, the original
planning document this was built from — see its own header for how it's
diverged since. The commit history mirrors the plan's milestones
one-for-one and documents every real bug found along the way (there were
several; each is called out in its commit message, not swept under the
rug).

## How it's isolated

```
Luau VM sandbox (sandbox(true), memory cap, interrupt deadline)
  -> process hardening (rlimits, Landlock, seccomp — no fs, no network)
    -> supervisor watchdog (independent SIGKILL on timeout + grace)
      -> capability broker (worker has no I/O of its own; everything
         with a side effect — http.fetch, kv.*, emit — is IPC to the
         parent, which is where SSRF/policy/budget enforcement lives)
```

A worker process (`coderunner-runner serve`) has no filesystem and no
network — verified by an integration test that spawns the *real* hardened
binary and drives it over a real socketpair
(`crates/runner/tests/hardened_worker.rs`), not just by reading the code.

## Workspace layout

| Crate | What it is |
|---|---|
| `coderunner-core` | Domain types, cron/interval scheduling math, SSRF policy. No I/O. |
| `coderunner-proto` | The IPC wire format between server and runner. No `mlua`, no `sqlx`. |
| `coderunner-runner` | The sandboxed worker. `mlua` lives *only* here. |
| `coderunner-server` | API, scheduler, supervisor, capability broker. Never links `mlua`. |

## Running it locally

```sh
docker compose up -d          # postgres + nats (nats is optional — see below)
cargo build --workspace       # needed once so both binaries exist next to each other
cargo run -p coderunner-server -- bootstrap-tenant "my-tenant"
# -> prints a tenant_id and an api_key; the key is shown once

DATABASE_URL=postgres://postgres:dev@localhost:5432/coderunner \
  NATS_URL=nats://localhost:4222 \
  INSECURE_DEV=1 \
  cargo run -p coderunner-server
```

`INSECURE_DEV=1` is required unless your kernel has Landlock (5.13+) —
without it or a compatible kernel, the server refuses to start rather
than silently running one sandboxing layer thinner. Never set it in
production; see `deploy/k8s/deployment.yaml`'s commented-out override for
where that decision belongs instead (fixing the node kernel).

Then:

```sh
KEY=<the api_key from bootstrap-tenant>

curl -s -X POST localhost:8080/v1/scripts \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"name":"greeter"}'
# -> {"id": "<script_id>"}

curl -s -X POST localhost:8080/v1/scripts/<script_id>/versions \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"source":"local p = ... return { greeting = \"hi \" .. (p.name or \"world\") }"}'

curl -s -X POST localhost:8080/v1/scripts/<script_id>/run \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"payload":{"name":"nikos"}}'
# -> {"run_id": "<run_id>"}

curl -s localhost:8080/v1/runs/<run_id> -H "Authorization: Bearer $KEY"
# -> {"status":"succeeded", ..., "result":{"greeting":"hi nikos"}, ...}
```

Scheduling a trigger instead of running manually:

```sh
curl -s -X POST localhost:8080/v1/scripts/<script_id>/triggers \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"kind":"interval","interval_ms":60000}'
# or: {"kind":"cron","cron":"*/5 * * * *","timezone":"UTC"}
```

Webhooks: `POST /v1/scripts/{id}/webhooks` mints a token; `POST
/hooks/{token}` (no auth — the token is the auth) fires the script with
the request body as the payload.

## The Luau-facing API

```lua
log.info(msg, fields?)   log.warn(...)   log.error(...)
http.fetch(url, { method, headers, body, timeout_ms }) -> { status, headers, body }
store.get(key) / store.set(key, value, ttl_ms?) / store.delete(key) / store.list(prefix)
emit(topic, payload)   -- publishes to coderunner.events.{tenant}.{topic} if NATS is configured
json.encode(v) / json.decode(s)
return <value>  -- persisted as the run's result
```

No `io`, `os`, `package`, `debug`, `require` (explicitly stomped even
though it's already inert with no backend configured), or `loadstring`
(this one *isn't* inert by default — it actually compiles and executes
arbitrary strings, which would reintroduce the Luau parser as
attacker-reachable code inside the sandbox).

## Verifying it

```sh
# Pure logic, no external services:
cargo test -p coderunner-core -p coderunner-proto

# Real hardened subprocess (rlimits/Landlock/seccomp actually applied):
cargo test -p coderunner-runner

# Real Postgres (docker compose up -d postgres first), single-threaded —
# lease_pending_runs is deliberately global, so parallel tests in this
# binary can lease each other's freshly-inserted rows:
DATABASE_URL=postgres://postgres:dev@localhost:5432/coderunner \
  cargo test -p coderunner-server -- --test-threads=1

# Same, plus NATS (docker compose up -d), for the event-trigger and
# emit() tests:
DATABASE_URL=postgres://postgres:dev@localhost:5432/coderunner \
  NATS_URL=nats://localhost:4222 \
  cargo test -p coderunner-server -- --test-threads=1

cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

103 tests total, all exercising real infrastructure where it matters
(real Postgres, a real hardened worker subprocess, real NATS, one real
outbound HTTPS request) rather than mocks — that's what caught the real
bugs listed below.

## Building the container image

```sh
docker build -t coderunner:latest .
```

Multi-stage; both binaries land in the same directory in the final image
so `coderunner-server`'s runner-binary lookup (next to itself) needs no
configuration. `rust:1.90-bookworm` builder stage needs `cmake` for the
vendored Luau build (already in the Dockerfile). Final stage is
`gcr.io/distroless/cc-debian12` — verified via `ldd` against the actual
built binaries that libc/libgcc_s/libm/libstdc++ is genuinely everything
either binary links against, nothing more. This isn't just a style
choice: scanning the previous `debian:bookworm-slim`-based image with
Trivy found a CRITICAL in `zlib1g` (Debian `will_not_fix`) plus several
CRITICAL/HIGH CVEs in `perl-base`/`util-linux` — base-OS packages never
invoked by anything coderunner actually does. distroless ships no
shell, package manager, perl, or util-linux, so that surface isn't
suppressed after the fact, it's just not present in the image.

## Deploying

Two equivalent options, same manifests underneath:

- `deploy/k8s/` — `kubectl apply -k deploy/k8s/`. Fill in
  `deploy/k8s/config.yaml`'s `coderunner-db` Secret and (if using event
  triggers) the `nats_url` ConfigMap key for your actual cluster — the
  checked-in versions are placeholders.
- `deploy/helm/coderunner/` — `helm install coderunner
  deploy/helm/coderunner/ --set database.url=postgres://...`. See that
  chart's `values.yaml` for every knob (image, replica count, worker
  pool size, resource limits, `database.existingSecret` to point at a
  Secret managed outside the chart, `nats.url`, autoscaling/PDB/
  NetworkPolicy toggles). `helm lint`/`helm template` were both run
  against it, including with `autoscaling.enabled=false`,
  `networkPolicy.enabled=false`, and `database.existingSecret` set, to
  confirm each toggle actually removes/rewires the resource it's meant
  to — not yet installed against a live cluster (see the limitations
  section below).

No leader election either way: N replicas coordinate purely through
Postgres `SKIP LOCKED` leasing, so it scales by changing `replicas`.

Notable choices, all commented in-file:
- Pod security context drops all capabilities, runs non-root,
  `readOnlyRootFilesystem: true` (workers have no filesystem need at all;
  the server writes nothing to disk either).
- `NetworkPolicy` blocks egress to link-local (including the cloud
  metadata endpoint) and RFC1918 ranges except the specific
  Postgres/NATS service ports — defense in depth alongside the app-level
  SSRF guard in `broker.rs`, in case that ever has a bug.
- Graceful shutdown: SIGTERM flips `/readyz` to 503 immediately (so the
  Service stops routing here), waits ~2s for that to propagate, lets
  axum drain in-flight HTTP requests, then cancels the scheduler loops —
  each finishes whatever tick is already in progress before actually
  stopping, rather than aborting an in-flight run mid-execution.

## Observability

**Logs**: JSON on stdout by default, one object per line — the shape a
container log pipeline (Fluent Bit, Loki, CloudWatch, ...) expects.
Every line logged while a `tracing::instrument`ed span is entered
carries that span's fields automatically — e.g. every line inside
`process_leased_run` includes that run's `run_id`/`script_id`, no
per-callsite plumbing. Set `LOG_FORMAT=text` for a human-readable
console during local dev instead. `RUST_LOG` controls verbosity as
before (unchanged by this feature).

**Metrics** (`crates/server/src/telemetry.rs`): `GET /metrics` always
exists and always works, no configuration needed — the `metrics` crate's
process-global recorder is installed at startup and rendered as
Prometheus text on every scrape (the Deployment/Helm chart's
`prometheus.io/scrape` annotations already point at it). Emitted today:

| Metric | Type | Labels | Where |
|---|---|---|---|
| `runs_total` | counter | `status` | `scheduler.rs`, on every terminal outcome |
| `run_duration_seconds` | histogram | — | `scheduler.rs`, worker-reported wall-clock time |
| `run_queue_delay_seconds` | histogram | — | `scheduler.rs`, `run_at` → dispatch start |
| `pending_runs` | gauge | — | `scheduler.rs`, sampled on the reaper's cadence |
| `lease_expired_total` | counter | — | `scheduler.rs`, runs the reaper reclaimed |
| `worker_restarts_total` | counter | `reason` (`ipc_error`\|`watchdog_timeout`) | `supervisor.rs` |
| `cap_requests_total` | counter | `kind`, `result` (`ok`\|`error`) | `broker.rs`, every capability call a script makes |

Verified against a real running server, not just read off the source:
created a script, ran it manually, and confirmed `runs_total`,
`run_duration_seconds`, `run_queue_delay_seconds`, and `pending_runs`
all showed real non-zero values on `/metrics`; a second script calling
`http.fetch` produced `cap_requests_total{kind="http.fetch",
result="ok"} 1`.

**Traces**: set `OTEL_EXPORTER_OTLP_ENDPOINT` (the standard OTel SDK env
var, e.g. `http://otel-collector:4317`) and every `tracing` span in the
server — `materializer_tick`, `dispatcher_tick`, `process_leased_run`
(tagged with `run_id`/`script_id`), every capability broker call
(tagged with `kind`) — exports over OTLP/gRPC via
`tracing-opentelemetry`, alongside the existing structured stdout logs
(both layers run together; OTLP is additive, not a replacement). Unset,
the service behaves exactly as before this feature existed: stdout
logs only, nothing leaves the process. Verified for real: ran a local
OTel Collector (`otel/opentelemetry-collector`, debug exporter),
pointed a live server at it, and confirmed real spans arrived with
correct trace IDs and parent/child nesting — `process_leased_run` spans
nested under their `dispatcher_tick` span, carrying the `run_id`/
`script_id` fields, with the run's own log lines attached as span
events.

Nothing here is per-tenant — `/metrics` and traces cover the whole
process, not one tenant's slice of it. That's intentional: this is
operator-facing telemetry (capacity planning, alerting, debugging a
stuck dispatcher), not tenant-facing usage data.

## CI/CD and supply-chain security

Three workflows under `.github/workflows/`, all validated locally before
being committed (`actionlint` for syntax, plus actually running every
tool they call against this repo — not just written and hoped-for):

- **`ci.yml`** — `cargo fmt --check`, `cargo clippy -D warnings`,
  `cargo build --workspace`, `cargo test --workspace` against real
  Postgres + NATS JetStream (the NATS service is started as a plain
  `docker run ... -js` step, not GitHub's `services:` block, since that
  block can't override a container's command and JetStream needs `-js`
  on NATS's own command line), and `helm lint`/`helm template` on the
  chart. Runs on every push to `main` and every PR.
- **`security.yml`** — `cargo-deny` (advisories/licenses/bans/sources,
  config in `deny.toml`), `gitleaks` (secret scanning, full git
  history), Trivy filesystem scan (dependency vulnerabilities, a second
  independent check alongside cargo-deny), Trivy config scan (Dockerfile
  + Kubernetes/Helm manifests against Trivy's misconfiguration rules),
  and `kube-linter` (a distinct Kubernetes-specific rule set) against
  both the rendered Helm output and the raw `deploy/k8s/` manifests.
  Runs on every push/PR to `main` plus a weekly schedule, since a new
  CVE can land against something already merged.
- **`release.yml`** — builds and pushes the container image to GHCR on
  every push to `main` and on version tags, generates a CycloneDX SBOM,
  scans the built image with Trivy (reports CRITICAL+HIGH to the
  Security tab; only an actual CRITICAL fails the job — a HIGH in a
  base-OS package on a schedule this repo doesn't control shouldn't
  block every push), and signs the resolved image digest with `cosign`
  using keyless signing (a short-lived cert from Fulcio via this job's
  own GitHub OIDC token, recorded in the public Rekor log) — no signing
  key to generate, store, or rotate.

**`deny.toml`**'s license allow-list and the one advisory ignore entry
(`atomic-polyfill`, transitive via `postcard -> heapless`, whose own
RUSTSEC advisory says "No safe upgrade is available") both come from
actually running `cargo deny check` against this workspace's real
dependency tree, not a template. Re-run it after bumping `postcard` to
see if that particular ignore can be dropped.

Setting this up found and fixed two real things, not hypothetical
gaps: `async-nats` was pinned to a version whose own `rustls-webpki`
requirement carried four live RUSTSEC advisories (see the commit that
bumped it), and the container's base image change (`debian:
bookworm-slim` → `gcr.io/distroless/cc-debian12`, see "Building the
container image" above) came directly from what Trivy found scanning
the image these workflows now scan on every build.

See `SECURITY.md` for the vulnerability reporting process.

## Known limitations (not fixed, flagged deliberately rather than silently)

- **`max_chain_depth` isn't enforced.** `emit()` can trigger another
  script's Event trigger, which can `emit()` again — `RunLimits::
  emit_budget` caps emits *within* one run, but nothing yet tracks depth
  *across* runs, so a pathological trigger cycle (A triggers B triggers
  A...) could loop indefinitely. Needs a `chain_depth` column threaded
  through `insert_pending_run` and into the broker. See the doc comment
  on `Broker::emit` in `crates/server/src/broker.rs`.
- **NATS has no reconnect/backoff loop.** If the connection drops, the
  event-consumer task exits and event-based triggers stop firing until
  the process restarts. Cron, interval, and webhook triggers are
  unaffected. Fine for v1; worth fixing before depending on NATS
  event triggers for anything latency-sensitive.
- **`mem_peak_bytes` is sampled once at the end of a run**, not tracked
  at its true peak (which would need periodic sampling or an allocator
  hook). Still far more useful than the alternative of not reporting it
  at all, which is what an early version of this did — see
  `crates/runner/src/vm.rs`.
- **`overlap_policy` is only half-enforced.** `Skip` is wired up (won't
  materialize a new run while a previous one for that trigger is still
  `pending`/`leased`/`running`) and `max_concurrency` is enforced at
  lease time for every script regardless of policy. `Queue` behaves the
  same as the default today (both just wait on `max_concurrency`); `Allow`
  is accepted and stored but doesn't yet do anything different from
  `Skip` at materialization time — it should let runs stack instead of
  skipping. The `max_concurrency` lease-time cap is also best-effort
  under concurrent multi-node dispatch, not airtight (see the doc
  comment on `PgStore::lease_pending_runs`): a true guarantee would need
  a lock on the `scripts` row itself, which is real contention to pay
  for a soft resource guard.
- **No per-tenant resource quotas** (concurrent runs across all of a
  tenant's scripts, runs/minute, CPU-seconds/day) — only the per-script
  `max_concurrency` above.
- **Per-run budgets (`http_budget`, `kv_ops_budget`, `log_bytes`,
  `emit_budget`) are enforced only inside the worker** (`crates/runner/
  src/vm.rs`), not re-checked by the supervisor/broker on the host side.
  The design doc is explicit that the worker's own enforcement can't be
  trusted on its own ("never trust the worker — it runs hostile code
  in-process"): a bug in the worker's Rust-side counting (not the Luau
  sandbox itself) would go uncaught, since nothing on the host side
  independently tracks how many `CapReq`s a given run has sent. Fixing
  this means threading the same limits into `Broker` and rejecting a
  capability request once a run's count exceeds them, independent of
  what the worker itself believes it has enforced.
- **No rate limiting** on the HTTP API, webhook ingress (`POST
  /hooks/{token}`), or `http.fetch` egress per tenant. A malicious or
  buggy client can call any endpoint (or a script can call
  `http.fetch`) as fast as the process allows; only the per-run
  `http_budget` count above bounds a single run, not sustained rate
  across runs or across a tenant's scripts.
- **`ssrf::HostPolicy` (per-tenant host allow/deny list) exists and is
  tested but is never actually configured per tenant** — every call
  site (`crates/server/src/main.rs`) constructs the broker with
  `HostPolicy::default()`, a single process-wide policy applied
  identically to every tenant. The private-IP/metadata-IP/loopback
  blocking that policy also does is real and active; what's missing is
  per-tenant customization (e.g. a tenant explicitly allow-listing a
  specific internal host). Needs a `host_policy` column or table read
  per-tenant before constructing (or parameterizing) the broker's SSRF
  check.
- **Log retention has no partitioning/cleanup job.** `run_logs` grows
  unbounded; the architecture plan called for daily partitioning plus a
  retention job, neither of which exists yet.
- **`compose.yaml`/k8s manifests/Helm chart haven't been run against a
  live Kubernetes cluster** (no cluster was available in the session
  this was built in) — the raw manifests are hand-validated for syntax,
  and the Helm chart was verified with `helm lint` and `helm template`
  across several value combinations (default, `autoscaling.enabled=
  false`, `networkPolicy.enabled=false`, `database.existingSecret` set)
  to confirm the rendered YAML is well-formed and each toggle actually
  changes what it's supposed to. The design choices are load-bearing
  and explained in both, but treat them as reviewed-not-battle-tested
  until they've actually rolled out somewhere.
  The **container image itself was built and run for real**, though:
  `docker build` succeeded, and inside the running container —
  `--network host` against the same dev Postgres/NATS as everything
  else — `coderunner-runner compile` produced real bytecode and a full
  create-script → add-version → manual-run → check-result round trip
  through the HTTP API returned the correct computed result, with a
  non-zero `mem_peak_bytes` confirming that fix too. That exercises the
  same binaries the k8s manifests would run; it just doesn't exercise
  the k8s scheduling/networking/RBAC layer around them.
