//! The sandboxed worker, as a library: `main.rs` is a thin binary wrapper
//! around this. Split out (rather than everything living in `main.rs`)
//! so `coderunner-server`'s integration tests can depend on this crate
//! purely to get `CARGO_BIN_EXE_coderunner-runner` set — cargo won't wire
//! up that env var for a dependency that has no lib target at all, even
//! if all you actually want is its binary. Nothing in `coderunner-server`
//! ever calls into these modules directly; the whole point of the
//! process boundary is that it doesn't.

pub mod harden;
pub mod ipc;
pub mod vm;
