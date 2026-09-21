# Security

coderunner runs untrusted, user-submitted code by design (see README.md's
"How it's isolated" section) — the sandbox boundary is the whole point
of the project, so a bypass of it is a real, high-priority
vulnerability, not just a bug.

## Reporting a vulnerability

Please report suspected vulnerabilities privately rather than opening a
public issue — this includes:

- A sandbox escape: a Luau script reaching the filesystem, network, or
  another tenant's data/runs/scripts without going through the
  capability broker (`crates/server/src/broker.rs`).
- An SSRF bypass in `http.fetch` (`crates/core/src/ssrf.rs` +
  `broker.rs`'s DNS-resolve-then-pin-IP handling) reaching a private,
  link-local, or cloud metadata address.
- Cross-tenant data access through the HTTP API (`crates/server/src/
  api.rs`/`auth.rs`) that a fixed `tenant_id` check should have caught.
- Anything in the worker hardening layer (`crates/runner/src/harden.rs`
  — rlimits, Landlock, seccomp) that doesn't actually apply.

Use GitHub's private vulnerability reporting for this repository
(the "Security" tab → "Report a vulnerability") rather than a public
issue or PR, so a fix can be prepared before the details are public.

Include: the affected version/commit, a minimal reproduction (e.g. the
specific Luau script and trigger), and what you'd expect the sandbox to
have prevented.

## Scope

In scope: this repository's own code (`crates/`, `migrations/`,
`deploy/`, `Dockerfile`). Third-party dependency vulnerabilities are
tracked separately via `cargo deny check advisories` (`deny.toml`) and
the scheduled Trivy/cargo-deny CI runs (`.github/workflows/
security.yml`) — if you find one of those hasn't caught something,
that's still worth reporting.

Out of scope: a script consuming its own declared `RunLimits` (CPU
time, memory, log/HTTP/KV/emit budgets) and being killed or failing as
a result — that's the resource-limiting system working as intended, not
a vulnerability.

## Known, deliberately unfixed gaps

README.md's "Known limitations" section lists gaps that are already
tracked and flagged rather than silently present — please check there
first, since re-reporting one of those doesn't need a private report
(a normal issue/PR is fine). As of this writing the security-relevant
items from that list (NATS reconnect/backoff, rate limiting, and
per-tenant `ssrf::HostPolicy` wiring) have all been resolved; see
README.md directly for what's still open (lower-severity operational
gaps like log retention and `overlap_policy` enforcement).
