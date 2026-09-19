//! Spawns and drives sandboxed `coderunner-runner serve` worker
//! processes: a socketpair per worker (fd 3 in the child, same pattern
//! validated in `crates/runner/tests/hardened_worker.rs`), one run at a
//! time per worker, and a hard SIGKILL watchdog independent of the VM's
//! own cooperative deadline — the documented gap ("a long running host
//! call bypasses interrupt checks") is exactly what this backstops.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use coderunner_core::{RunId, RunLimits, ScriptId};
use coderunner_proto::{CapResult, HostMsg, LogLevel, RunOutcome, RunStats, WorkerMsg};

use crate::worker_ipc;

#[derive(Clone)]
pub struct SupervisorConfig {
    pub runner_bin: PathBuf,
    pub insecure_dev: bool,
    pub pool_size: usize,
    /// Extra time past `RunLimits::timeout_ms` the watchdog waits before
    /// SIGKILLing a worker — covers IPC/scheduling overhead so a run that
    /// finished right at its deadline doesn't get killed for the crime of
    /// being slightly slow to report back.
    pub watchdog_grace: Duration,
}

pub struct RunRequest {
    pub run_id: RunId,
    pub script_id: ScriptId,
    pub bytecode: Vec<u8>,
    pub payload: Vec<u8>,
    pub limits: RunLimits,
}

/// What the caller does with events a run produces as they happen, so the
/// supervisor doesn't need to know about storage or the broker directly.
pub trait RunObserver: Send {
    fn on_log(&mut self, level: LogLevel, message: &str);
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("failed to spawn worker: {0}")]
    Spawn(std::io::Error),
    #[error("IPC with worker failed: {0}")]
    Ipc(#[from] worker_ipc::IpcError),
    #[error("worker did not become ready")]
    NotReady,
}

struct Worker {
    child: Child,
    stream: tokio::net::UnixStream,
}

pub struct Supervisor {
    config: SupervisorConfig,
    idle: Mutex<Vec<Worker>>,
    spawned: AtomicU64,
    /// Bounds concurrent `run()` calls to `config.pool_size` — without
    /// this, nothing stops `take_or_spawn_worker` from spawning an
    /// unbounded number of worker processes if more runs arrive
    /// concurrently than there are idle workers (which is now the normal
    /// case: `dispatcher_tick` runs a whole leased batch concurrently).
    /// `pool_size` used to be present in config but never actually
    /// referenced anywhere — caught while adding the batch concurrency
    /// this exists to bound in the first place.
    slots: tokio::sync::Semaphore,
}

impl Supervisor {
    pub fn new(config: SupervisorConfig) -> Arc<Self> {
        let slots = tokio::sync::Semaphore::new(config.pool_size);
        Arc::new(Supervisor {
            config,
            idle: Mutex::new(Vec::new()),
            spawned: AtomicU64::new(0),
            slots,
        })
    }

    pub fn workers_spawned(&self) -> u64 {
        self.spawned.load(Ordering::Relaxed)
    }

    async fn take_or_spawn_worker(&self) -> Result<Worker, RunError> {
        if let Some(w) = self.idle.lock().await.pop() {
            return Ok(w);
        }
        self.spawn_worker().await
    }

    async fn spawn_worker(&self) -> Result<Worker, RunError> {
        let (parent_fd, child_fd) = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|e| RunError::Spawn(std::io::Error::from_raw_os_error(e as i32)))?;

        let child_raw = child_fd.as_raw_fd();
        let mut cmd = Command::new(&self.config.runner_bin);
        cmd.arg("serve");
        if self.config.insecure_dev {
            cmd.arg("--insecure-dev");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: dup2/close are async-signal-safe; child_fd is kept
        // alive (not dropped) until after spawn() so it's still valid
        // when this runs in the forked child.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(child_raw, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(RunError::Spawn)?;
        drop(child_fd); // parent doesn't need its copy of the child's end
        self.spawned.fetch_add(1, Ordering::Relaxed);

        // Forward the worker's stderr to our own logs rather than
        // silently dropping it — it's where hardening failures land.
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, BufReader};
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::warn!(target: "worker_stderr", "{line}");
                }
            });
        }
        drop(child.stdout.take());

        let std_stream = StdUnixStream::from(parent_fd);
        std_stream.set_nonblocking(true).map_err(RunError::Spawn)?;
        let mut stream = tokio::net::UnixStream::from_std(std_stream).map_err(RunError::Spawn)?;

        match worker_ipc::recv(&mut stream).await? {
            WorkerMsg::Ready => {}
            _ => return Err(RunError::NotReady),
        }

        Ok(Worker { child, stream })
    }

    /// Run one script on a worker from the pool (or a freshly spawned
    /// one), enforcing the hard watchdog, and route `CapReq`s through
    /// `handle_cap`. The worker goes back to the idle pool on a clean
    /// `Finished`; any other outcome (watchdog kill, IPC error, process
    /// death) drops it — a fresh one is spawned next time it's needed,
    /// which is also how misbehaving workers get recycled for free.
    pub async fn run<F, Fut>(
        &self,
        req: RunRequest,
        mut observer: impl RunObserver,
        handle_cap: F,
    ) -> Result<(RunOutcome, RunStats), RunError>
    where
        F: Fn(ScriptId, coderunner_proto::CapReq) -> Fut,
        Fut: std::future::Future<Output = CapResult>,
    {
        let RunRequest {
            run_id,
            script_id,
            bytecode,
            payload,
            limits,
        } = req;
        // Held for the whole call (including the watchdog wait below) so
        // at most `pool_size` runs are ever mid-flight at once — this is
        // what actually turns `pool_size` into an enforced cap rather
        // than a number nothing looks at.
        let _permit = self
            .slots
            .acquire()
            .await
            .expect("semaphore is never closed");
        let mut worker = self.take_or_spawn_worker().await?;

        worker_ipc::send(
            &mut worker.stream,
            &HostMsg::Start {
                run_id,
                bytecode,
                payload,
                limits,
            },
        )
        .await?;

        let deadline = Duration::from_millis(limits.timeout_ms) + self.config.watchdog_grace;
        let result = tokio::time::timeout(
            deadline,
            drive(&mut worker.stream, script_id, &mut observer, handle_cap),
        )
        .await;

        match result {
            Ok(Ok((outcome, stats))) => {
                self.idle.lock().await.push(worker);
                Ok((outcome, stats))
            }
            Ok(Err(e)) => {
                // IPC-level failure (worker crashed mid-run, protocol
                // error). Let `worker` drop — kill_on_drop tears down the
                // process.
                metrics::counter!("worker_restarts_total", "reason" => "ipc_error").increment(1);
                Err(e.into())
            }
            Err(_elapsed) => {
                // The hard backstop: SIGKILL, don't wait for the VM's own
                // cooperative deadline (which may never fire — this is
                // exactly the "stuck in a host call" case).
                metrics::counter!("worker_restarts_total", "reason" => "watchdog_timeout")
                    .increment(1);
                let _ = worker.child.kill().await;
                Ok((
                    RunOutcome::Failed {
                        error: "watchdog: worker exceeded timeout + grace and was killed"
                            .to_string(),
                    },
                    RunStats::default(),
                ))
            }
        }
    }
}

async fn drive<F, Fut>(
    stream: &mut tokio::net::UnixStream,
    script_id: ScriptId,
    observer: &mut impl RunObserver,
    handle_cap: F,
) -> Result<(RunOutcome, RunStats), worker_ipc::IpcError>
where
    F: Fn(ScriptId, coderunner_proto::CapReq) -> Fut,
    Fut: std::future::Future<Output = CapResult>,
{
    loop {
        match worker_ipc::recv(stream).await? {
            WorkerMsg::Log { level, message, .. } => observer.on_log(level, &message),
            WorkerMsg::CapReq { id, req, .. } => {
                let result = handle_cap(script_id, req).await;
                worker_ipc::send(stream, &HostMsg::CapResp { id, result }).await?;
            }
            WorkerMsg::Finished { outcome, stats, .. } => return Ok((outcome, stats)),
            WorkerMsg::Ready => {} // stray; ignore
        }
    }
}

/// A no-op observer for callers that don't need per-log-line handling
/// (e.g. tests) — production call sites persist logs via `storage.rs`.
pub struct NullObserver;
impl RunObserver for NullObserver {
    fn on_log(&mut self, _level: LogLevel, _message: &str) {}
}
