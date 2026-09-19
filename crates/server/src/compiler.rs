//! Compiles Luau source to bytecode by spawning `coderunner-runner
//! compile` — never by linking `mlua` into this process. See that
//! binary's `run_compile` doc comment for why: the Luau compiler/parser is
//! a lot of C++ running on fully attacker-controlled bytes, so it runs
//! behind the same rlimits/Landlock/seccomp as script execution, in its
//! own short-lived hardened process, even though the *decision* to
//! compile is made here.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("syntax error: {0}")]
    Syntax(String),
    #[error("compiler process failed to start: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("compiler process timed out")]
    Timeout,
    #[error("compiler process exited abnormally: {0}")]
    AbnormalExit(String),
}

#[derive(Clone)]
pub struct Compiler {
    runner_bin: PathBuf,
    /// Passed straight through as an extra arg to `coderunner-runner
    /// compile` (i.e. `--insecure-dev`, dev/CI only — see the Kubernetes
    /// deployment notes on why prod must never set this).
    insecure_dev: bool,
}

impl Compiler {
    pub fn new(runner_bin: PathBuf, insecure_dev: bool) -> Self {
        Compiler {
            runner_bin,
            insecure_dev,
        }
    }

    pub async fn compile(&self, source: &str) -> Result<Vec<u8>, CompileError> {
        let mut cmd = Command::new(&self.runner_bin);
        cmd.arg("compile");
        if self.insecure_dev {
            cmd.arg("--insecure-dev");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let source = source.to_string();
        let write_task = tokio::spawn(async move {
            let _ = stdin.write_all(source.as_bytes()).await;
            // Drop closes the pipe, signaling EOF to the child's stdin read.
        });

        let output = match timeout(Duration::from_secs(10), child.wait_with_output()).await {
            Ok(res) => res?,
            Err(_) => return Err(CompileError::Timeout),
        };
        let _ = write_task.await;

        if output.status.success() {
            Ok(output.stdout)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // The runner's compile mode exits 1 for both a genuine Luau
            // syntax error and a hardening failure; a syntax error is the
            // overwhelmingly common case in practice; the message text
            // (from mlua's Compiler) is what distinguishes them.
            if stderr.is_empty() {
                Err(CompileError::AbnormalExit(format!(
                    "exit status {}",
                    output.status
                )))
            } else {
                Err(CompileError::Syntax(stderr))
            }
        }
    }
}
