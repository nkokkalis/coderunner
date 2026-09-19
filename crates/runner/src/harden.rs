//! Process-level hardening applied once at worker startup, before the IPC
//! channel is touched or any Lua state is created. This is the second
//! layer of defense in depth behind the Luau VM sandbox (see `vm.rs`):
//! even a full VM escape (a Luau/mlua bug) lands in a process that has no
//! filesystem, no network, can't spawn children, and can't write a core
//! dump. Order matters — rlimits first (cheap, universally supported),
//! then Landlock (may be unavailable on older kernels; caller decides
//! whether that's fatal), then seccomp last, since after this the syscall
//! surface is fixed for the rest of the process's life.
//!
//! `RLIMIT_NPROC=0` (set here) and the seccomp filter (also set here) are
//! two *independent* kernel checks — satisfying one doesn't satisfy the
//! other. In particular no amount of seccomp allowlisting lets a thread
//! be spawned once `RLIMIT_NPROC=0` is in effect (`clone()` fails with
//! `EAGAIN` regardless). `main.rs` relies on this: it spawns the one
//! thread the worker ever needs (the IPC reader) *before* calling
//! `harden()`, specifically so this module doesn't need to grant `clone`
//! at all — tighter than threading the exception through here.
//!
//! kernel version note: this whole module assumes a k8s pod on a
//! reasonably modern kernel (Landlock needs 5.13+ for filesystem rules).
//! `harden()` returns whether Landlock was actually applied so the caller
//! (`main.rs`) can refuse to start in prod mode without it, per the
//! deploy plan's `--insecure-dev` escape hatch.

use extrasafe::builtins::{SystemIO, Time};
use extrasafe::SafetyContext;
use nix::sys::resource::{setrlimit, Resource};

#[derive(Debug, Clone, Copy)]
pub struct HardenLimits {
    /// Address-space rlimit, bytes. Independent backstop behind mlua's own
    /// `set_memory_limit` — catches allocations mlua's accounting doesn't
    /// see (e.g. inside the C++ Luau runtime itself before accounting
    /// hooks run).
    pub address_space_bytes: u64,
    /// CPU-time rlimit, seconds. Independent backstop behind the VM
    /// interrupt deadline — catches the documented gap where a script is
    /// blocked inside a single long-running host call and never reaches
    /// an interrupt check point.
    pub cpu_seconds: u64,
}

pub struct HardenReport {
    pub landlock_applied: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum HardenError {
    #[error("setrlimit({0:?}) failed: {1}")]
    Rlimit(Resource, nix::Error),
    #[error("seccomp filter setup failed: {0}")]
    Seccomp(#[from] extrasafe::ExtraSafeError),
}

/// Apply rlimits, then (best-effort) Landlock, then a seccomp allowlist.
/// Must be called exactly once, and only after any threads this process
/// will ever need already exist (see the module doc on `RLIMIT_NPROC`).
pub fn harden(limits: HardenLimits) -> Result<HardenReport, HardenError> {
    apply_rlimits(limits)?;
    let landlock_applied = apply_landlock();
    apply_seccomp()?;
    Ok(HardenReport { landlock_applied })
}

fn apply_rlimits(limits: HardenLimits) -> Result<(), HardenError> {
    let set = |res: Resource, soft: u64, hard: u64| {
        setrlimit(res, soft, hard).map_err(|e| HardenError::Rlimit(res, e))
    };
    set(
        Resource::RLIMIT_AS,
        limits.address_space_bytes,
        limits.address_space_bytes,
    )?;
    set(Resource::RLIMIT_CPU, limits.cpu_seconds, limits.cpu_seconds)?;
    set(Resource::RLIMIT_NOFILE, 16, 16)?;
    set(Resource::RLIMIT_FSIZE, 0, 0)?;
    set(Resource::RLIMIT_CORE, 0, 0)?;
    set(Resource::RLIMIT_NPROC, 0, 0)?;
    Ok(())
}

/// Deny all filesystem access. Returns `false` (rather than erroring) if
/// the running kernel doesn't support Landlock at all — the caller
/// decides whether that's acceptable (see the module doc's
/// `--insecure-dev` note).
fn apply_landlock() -> bool {
    match SafetyContext::new()
        .landlock_only()
        .apply_to_current_thread()
    {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "Landlock unavailable on this kernel; continuing without it");
            false
        }
    }
}

/// `sendto`/`recvfrom`/`sendmsg`/`recvmsg` on fds we already hold — *not*
/// `socket`/`connect`/`bind`/`accept`/`listen`, so this doesn't grant the
/// ability to create or connect anything, only to move bytes on a
/// connected fd we were handed at exec time (fd 3). Needed because Rust's
/// `std::os::unix::net::UnixStream` Read/Write impls go through these
/// syscalls rather than plain `read`/`write` (for `MSG_NOSIGNAL`, to avoid
/// `SIGPIPE` on a peer that's gone away) — verified empirically: with only
/// `SystemIO::allow_read/allow_write` granted, a `UnixStream::write_all`
/// fails with `EPERM` even though writing to a pipe or regular file with
/// the exact same grant works fine, because it's hitting a different
/// syscall number than plain files do.
struct SocketIo;
impl extrasafe::RuleSet for SocketIo {
    fn simple_rules(&self) -> Vec<extrasafe::syscalls::Sysno> {
        use extrasafe::syscalls::Sysno;
        vec![
            Sysno::sendto,
            Sysno::recvfrom,
            Sysno::sendmsg,
            Sysno::recvmsg,
        ]
    }
    fn name(&self) -> &'static str {
        "SocketIo"
    }
}

/// Minimal seccomp allowlist. `BasicCapabilities` (mmap/brk/futex/signal
/// handling/exit) is enabled automatically by `SafetyContext::apply()`
/// even without naming it here. Explicitly *not* granted: `openat`
/// (SystemIO's `allow_open*`), `socket`/`connect`/`bind`/`accept`/`listen`
/// (no `Networking` ruleset — the worker has no network, full stop, and
/// `SocketIo` above only covers moving bytes on an already-open fd),
/// `execve`/`fork` (no `ForkAndExec`), `clone`/`clone3` (no `Threads`
/// ruleset — the one thread the worker ever needs is spawned by the
/// caller before this runs, see the module doc).
fn apply_seccomp() -> Result<(), HardenError> {
    // allow_read/allow_write are unconditional (any fd) grants, which is
    // exactly what's needed for fd 3 (the IPC socket) — deliberately
    // *not* also calling allow_stdout()/allow_stderr()/allow_stdin(),
    // which install fd-conditional rules for the same syscalls and
    // conflict with the unconditional ones ("conditional rule ... would
    // be overridden by a simple rule", extrasafe refuses to combine them).
    SafetyContext::new()
        .enable(SystemIO::nothing().allow_read().allow_write().allow_close())?
        .enable(Time::nothing().allow_gettime())?
        .enable(SocketIo)?
        .apply_to_current_thread()?;
    Ok(())
}

// No in-process unit tests here deliberately: `harden()` (specifically
// RLIMIT_NPROC=0) is irreversible for the lifetime of the calling
// process, and `cargo test` runs every test in one shared process. A unit
// test that called the real `apply_rlimits`/`harden` would permanently
// poison that process for every test that runs after it on the same
// thread (any subsequent `std::thread::spawn` starts failing with
// `EAGAIN`) — caught the hard way once already, hence this comment.
// `tests/hardened_worker.rs` (an integration test, its own process) is
// where hardening gets exercised for real, by spawning the actual
// `coderunner-runner serve` subprocess and driving it over IPC.
