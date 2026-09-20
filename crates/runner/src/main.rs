use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use coderunner_proto::{RunOutcome, RunStats, WorkerMsg};
use coderunner_runner::{harden, ipc, vm};

/// `RLIMIT_CPU` is set generously above any single run's own timeout — a
/// worker handles many runs across its lifetime before being recycled, so
/// it has to cover the whole process lifetime, not one run.
/// `RLIMIT_AS` uses `coderunner_core::MAX_MEMORY_BYTES` — the *actual*
/// physical ceiling on any script's `memory_bytes`, not just an
/// independent local number the API layer's own validation could drift
/// away from (see that constant's doc comment).
const WORKER_CPU_SECONDS: u64 = 3600; // supervisor recycles well before this

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let insecure_dev = args.iter().any(|a| a == "--insecure-dev");
    let mode = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "serve".to_string());

    match mode.as_str() {
        "compile" => run_compile(insecure_dev),
        "serve" => run_serve(insecure_dev),
        other => {
            eprintln!("unknown mode {other:?}; expected \"serve\" or \"compile\"");
            std::process::exit(2);
        }
    }
}

/// Landlock filesystem-deny support requires a 5.13+ kernel. On a node
/// pool where it's unavailable, the process refuses to start rather than
/// silently running one layer thinner (matches the deploy plan's
/// Kubernetes section: "refuse to start in prod mode unless
/// `--insecure-dev` is passed"). This is the one check that isn't a hard
/// `Result::Err` from `harden()` — Landlock absence is a policy decision
/// for the deployer, not a bug.
fn require_landlock_or_exit(report: &harden::HardenReport, insecure_dev: bool) {
    if !report.landlock_applied && !insecure_dev {
        eprintln!(
            "Landlock is unavailable on this kernel (needs 5.13+) and --insecure-dev was not \
             passed; refusing to start without filesystem sandboxing. See the Kubernetes \
             deployment notes for how to check/require a compatible node kernel."
        );
        std::process::exit(1);
    }
    if !report.landlock_applied {
        tracing::warn!(
            "running with --insecure-dev: Landlock is unavailable, filesystem is NOT sandboxed"
        );
    }
}

/// `coderunner-runner compile`: read Luau source on stdin, write compiled
/// bytecode to stdout, exit 0. Exit 1 with the error on stderr for a
/// syntax error.
///
/// This is deliberately its own hardened, short-lived process rather than
/// something the server binary links `mlua` in-process to do. The plan
/// originally described bytecode compilation as happening "server-side";
/// this refines that — the *server* orchestrates it (spawns this process
/// per compile request), but the actual Luau compiler/parser — which is a
/// lot of C++ running on fully attacker-controlled bytes — never runs
/// inside the API process. It runs here, behind the same rlimits/Landlock/
/// seccomp as script execution. That also keeps `mlua` out of the server
/// binary entirely, matching the repo layout's "mlua lives only in
/// runner" rule literally, not just in spirit.
fn run_compile(insecure_dev: bool) {
    let report = match harden::harden(harden::HardenLimits {
        address_space_bytes: coderunner_core::MAX_MEMORY_BYTES as u64,
        cpu_seconds: 60,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hardening failed: {e}");
            std::process::exit(1);
        }
    };
    require_landlock_or_exit(&report, insecure_dev);

    let mut source = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut source) {
        eprintln!("failed to read source from stdin: {e}");
        std::process::exit(1);
    }

    match mlua::chunk::Compiler::new().compile(&source) {
        Ok(bytecode) => {
            if std::io::stdout().write_all(&bytecode).is_err() {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// `coderunner-runner serve` (the default): apply hardening, then loop
/// handling `Start` messages from the supervisor over fd 3 until the
/// channel closes. One run at a time — the supervisor is responsible for
/// recycling this process periodically (see the plan's worker pool
/// section) and for the hard SIGKILL watchdog on top of the cooperative
/// deadline/cancel handled in `vm.rs`.
fn run_serve(insecure_dev: bool) {
    // SAFETY: fd 3 is a socketpair the supervisor set up before exec'ing
    // this binary — see ipc::take_fd3's doc comment for the invariant.
    //
    // This — and the try_clone right after — must happen *before*
    // harden(): try_clone goes through fcntl(F_DUPFD_CLOEXEC), which
    // isn't (deliberately) in the seccomp allowlist below. Duplicating
    // the fd we already legitimately hold is harmless and cheaper to do
    // up front than to carve out an fcntl grant for the rest of the
    // process's life just for this one startup step.
    let mut channel = unsafe { ipc::take_fd3() };
    let read_half = channel
        .try_clone()
        .expect("failed to clone IPC socket for reader thread");

    // The reader thread also has to be spawned *before* harden(): among
    // the rlimits harden() sets is RLIMIT_NPROC=0, which — unlike the
    // seccomp filter, which only controls whether a syscall is allowed at
    // all — is an independent kernel-enforced cap on how many
    // processes/threads this (real) uid may have, checked in addition to
    // (not instead of) whatever seccomp permits. Once it's 0, `clone()`
    // fails with EAGAIN even for an in-process `std::thread::spawn`,
    // seccomp allowlist or not. So: get the one thread we'll ever need
    // running first, then slam the door.
    let reader = ipc::spawn_reader(read_half);

    let report = match harden::harden(harden::HardenLimits {
        address_space_bytes: coderunner_core::MAX_MEMORY_BYTES as u64,
        cpu_seconds: WORKER_CPU_SECONDS,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hardening failed: {e}");
            std::process::exit(1);
        }
    };
    require_landlock_or_exit(&report, insecure_dev);

    if let Err(e) = ipc::send(&mut channel, &WorkerMsg::Ready) {
        eprintln!("failed to send Ready: {e}");
        std::process::exit(1);
    }

    // From here on, only `reader.join`'s thread ever calls `recv` on the
    // socket (see ipc::spawn_reader's doc comment) — this loop only
    // writes, and only receives via `reader.start_rx`/`reader.cap_resp_rx`.
    while let Ok(start_msg) = reader.start_rx.recv() {
        let ipc::StartMsg {
            run_id,
            bytecode,
            payload,
            limits,
        } = start_msg;

        let cancel: Arc<AtomicBool> = reader.cancel.clone();
        cancel.store(false, std::sync::atomic::Ordering::Relaxed);

        let mut broker = ipc::IpcBroker::new(&mut channel, &reader.cap_resp_rx, run_id);
        let start = Instant::now();
        let exec = vm::execute(&bytecode, &payload, limits, &mut broker, cancel);
        let mut stats = exec.stats;
        stats.duration_ms = start.elapsed().as_millis() as u64;

        let outcome: RunOutcome = exec.outcome;
        if ipc::send(
            &mut channel,
            &WorkerMsg::Finished {
                run_id,
                outcome,
                stats: RunStats { ..stats },
            },
        )
        .is_err()
        {
            break;
        }
    }

    let _ = reader.join.join();
}
