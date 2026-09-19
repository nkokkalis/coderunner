//! Exercises `compiler.rs` against the real `coderunner-runner compile`
//! subprocess.
//!
//! `CARGO_BIN_EXE_<name>` only works for binaries of the *same* package —
//! it does not reach across a workspace dependency edge to a sibling
//! package's `[[bin]]` (confirmed against cargo's own behavior; the docs'
//! "within your package" is meant literally). So this locates
//! `coderunner-runner` the way cargo itself does internally: workspace
//! binaries and this test's own executable land in the same
//! `target/<profile>/` directory, just under `deps/` for the latter.
//! Requires `cargo build --workspace` (or a prior `cargo test
//! --workspace`) to have produced the binary — plain `cargo test -p
//! coderunner-server` alone does not build a dependency's bin target.

use std::path::PathBuf;

use coderunner_server::compiler::{CompileError, Compiler};

fn runner_bin_path() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop(); // .../target/<profile>/deps/compiler-<hash>
    path.pop(); // .../target/<profile>/
    path.push("coderunner-runner");
    assert!(
        path.exists(),
        "{path:?} not found — run `cargo build --workspace` first so coderunner-runner is compiled"
    );
    path
}

fn compiler() -> Compiler {
    // --insecure-dev: this test environment's kernel/container doesn't
    // have Landlock available (see crates/runner/tests/hardened_worker.rs
    // for the full story) — same rationale applies here.
    Compiler::new(runner_bin_path(), true)
}

#[tokio::test]
async fn compiles_valid_source() {
    let bytecode = compiler().compile("return 1 + 1").await.unwrap();
    assert!(!bytecode.is_empty());
}

#[tokio::test]
async fn rejects_syntax_errors_with_a_message() {
    let err = compiler()
        .compile("this is not luau {{{")
        .await
        .unwrap_err();
    match err {
        CompileError::Syntax(msg) => assert!(!msg.is_empty()),
        other => panic!("expected Syntax error, got {other:?}"),
    }
}

#[tokio::test]
async fn compiled_bytecode_is_stable_across_identical_source() {
    // Round-tripping through the real vm.rs execute() entry point isn't
    // reachable from the server crate (mlua lives only in runner), so
    // this just confirms the bytes are non-trivial and deterministic — a
    // cheap sanity check that we're getting real bytecode, not e.g. an
    // empty/garbage buffer that happened to exit 0.
    let a = compiler().compile("return 'hello'").await.unwrap();
    let b = compiler().compile("return 'hello'").await.unwrap();
    assert_eq!(a, b);
    assert!(a.len() > 4);
}
