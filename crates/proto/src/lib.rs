//! IPC wire format between the `server` supervisor and a sandboxed
//! `runner` worker process. Framed with `tokio_util::codec::LengthDelimitedCodec`
//! (4-byte big-endian length prefix) and encoded with `postcard` — compact,
//! `no_std`-friendly, and doesn't pull in any of `serde_json`'s dynamic
//! typing (which would give a hostile worker more surface to confuse).
//!
//! This crate is intentionally tiny: it depends only on `coderunner-core`
//! (for `RunLimits`) and `serde`/`uuid`. Neither `mlua` nor `sqlx` may ever
//! appear here — that would defeat the point of keeping the VM out of the
//! server binary and the DB driver out of the sandboxed one.

use coderunner_core::{RunId, RunLimits};
use serde::{Deserialize, Serialize};

/// Dynamic JSON on the wire travels as raw UTF-8 bytes, not `serde_json::Value`.
/// postcard's deserializer doesn't implement `deserialize_any` (it trades that
/// self-describing flexibility for a compact, non-allocating format — that's
/// the whole reason it was chosen over e.g. bincode+serde_json::Value), and
/// `Value`'s `Deserialize` impl requires exactly that. Callers
/// `serde_json::to_vec`/`from_slice` at the boundary instead.
pub type JsonBytes = Vec<u8>;

/// Host (supervisor) -> worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostMsg {
    /// Execute a run. The worker must have sent `WorkerMsg::Ready` first,
    /// and handles exactly one `Start` before it's recycled.
    Start {
        run_id: RunId,
        /// Compiled Luau bytecode (`mlua::Compiler` output), never source —
        /// the worker never sees raw source, keeping compilation (which
        /// runs untrusted-but-not-executing parser code) on the host side.
        bytecode: Vec<u8>,
        /// JSON payload handed to the script as its single argument.
        payload: JsonBytes,
        limits: RunLimits,
    },
    /// Reply to a `WorkerMsg::CapReq` with the same `id`.
    CapResp { id: u64, result: CapResult },
    /// Best-effort cooperative cancel; the supervisor's hard watchdog
    /// (SIGKILL on `timeout_ms + grace`) is the real backstop.
    Cancel { run_id: RunId },
}

/// Worker -> host (supervisor).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerMsg {
    /// Sent once at startup after hardening (rlimits/seccomp/Landlock) is
    /// applied and the worker is ready to accept exactly one `Start`.
    Ready,
    Log {
        run_id: RunId,
        level: LogLevel,
        message: String,
    },
    /// A capability call (http.fetch, kv.*, emit). The host is the only
    /// thing in the system with network/DB access; the worker is pure
    /// compute plus IPC.
    CapReq { id: u64, run_id: RunId, req: CapReq },
    Finished {
        run_id: RunId,
        outcome: RunOutcome,
        stats: RunStats,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RunOutcome {
    Succeeded {
        result: JsonBytes,
    },
    /// Script raised a Lua error, hit its memory limit, or the interrupt
    /// deadline fired (VM-level failure, worker survives).
    Failed {
        error: String,
    },
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RunStats {
    pub duration_ms: u64,
    pub mem_peak_bytes: usize,
    pub http_calls: u32,
    pub kv_ops: u32,
    pub emits: u32,
    pub log_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CapReq {
    HttpFetch {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    },
    KvGet {
        key: String,
    },
    KvSet {
        key: String,
        value: JsonBytes,
        ttl_ms: Option<u64>,
    },
    KvDelete {
        key: String,
    },
    KvList {
        prefix: String,
    },
    Emit {
        topic: String,
        payload: JsonBytes,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CapResult {
    HttpFetch {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    KvGet {
        value: Option<JsonBytes>,
    },
    KvSet,
    KvDelete,
    KvList {
        keys: Vec<String>,
    },
    Emit,
    /// Denied by policy (budget exhausted, SSRF-blocked, chain-depth
    /// exceeded, ...) or failed at the transport layer. Carries a message
    /// safe to surface back into the script's error.
    Error {
        message: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("postcard encode/decode failed: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("frame exceeds max size {max} bytes (got {got})")]
    FrameTooLarge { max: usize, got: usize },
}

/// Max single-frame size on the IPC channel. Generous enough for an
/// `http.fetch` response body capped at 5 MiB by the broker, small enough
/// that a misbehaving peer can't force unbounded buffering.
pub const MAX_FRAME_BYTES: usize = 8 << 20;

pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    Ok(postcard::to_allocvec(msg)?)
}

pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, CodecError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            max: MAX_FRAME_BYTES,
            got: bytes.len(),
        });
    }
    Ok(postcard::from_bytes(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_msg_start_round_trips() {
        let msg = HostMsg::Start {
            run_id: RunId::nil(),
            bytecode: vec![1, 2, 3],
            payload: serde_json::to_vec(&serde_json::json!({"a": 1})).unwrap(),
            limits: RunLimits::default(),
        };
        let bytes = encode(&msg).unwrap();
        let back: HostMsg = decode(&bytes).unwrap();
        match back {
            HostMsg::Start {
                bytecode, payload, ..
            } => {
                assert_eq!(bytecode, vec![1, 2, 3]);
                let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(v, serde_json::json!({"a": 1}));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn worker_msg_cap_req_round_trips() {
        let msg = WorkerMsg::CapReq {
            id: 42,
            run_id: RunId::nil(),
            req: CapReq::HttpFetch {
                method: "GET".into(),
                url: "https://example.com".into(),
                headers: vec![("x-test".into(), "1".into())],
                body: None,
                timeout_ms: 1000,
            },
        };
        let bytes = encode(&msg).unwrap();
        let back: WorkerMsg = decode(&bytes).unwrap();
        match back {
            WorkerMsg::CapReq {
                id,
                req: CapReq::HttpFetch { url, .. },
                ..
            } => {
                assert_eq!(id, 42);
                assert_eq!(url, "https://example.com");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn decode_rejects_oversized_frame() {
        let huge = vec![0u8; MAX_FRAME_BYTES + 1];
        let err = decode::<WorkerMsg>(&huge).unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge { .. }));
    }

    #[test]
    fn decode_rejects_garbage() {
        let err = decode::<WorkerMsg>(&[0xff, 0xff, 0xff]).unwrap_err();
        assert!(matches!(err, CodecError::Postcard(_)));
    }
}
