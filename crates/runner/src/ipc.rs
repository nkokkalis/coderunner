//! Framed IPC over the inherited fd 3 (a `socketpair()` the supervisor
//! created before `exec`). Deliberately synchronous, not tokio: a worker
//! handles exactly one run at a time (see the top-level plan — "one run
//! at a time per worker" so a timeout kill has no collateral damage), so
//! there's never more than one thing to wait on except the boundary case
//! of a `Cancel` racing a `CapReq`/`CapResp` — handled by a small reader
//! thread feeding an mpsc channel, rather than pulling in an async
//! runtime for one worker process.
//!
//! Wire format: 4-byte big-endian length prefix, then a `postcard`-encoded
//! `coderunner_proto` message. Capped at `MAX_FRAME_BYTES`.

use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;

use coderunner_core::RunId;
use coderunner_proto::{CapReq, CapResult, HostMsg, LogLevel, WorkerMsg, MAX_FRAME_BYTES};

use crate::vm::Broker;

/// The IPC socket, as inherited on fd 3. Constructing this takes ownership
/// of fd 3 for the lifetime of the process.
///
/// # Safety
/// Fd 3 must actually be a connected `SOCK_STREAM` socket set up by the
/// supervisor before `exec`. That's an invariant of how the supervisor
/// spawns workers, not something this process can verify.
pub unsafe fn take_fd3() -> UnixStream {
    UnixStream::from(OwnedFd::from_raw_fd(3))
}

fn write_frame(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn read_frame(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn send(stream: &mut impl Write, msg: &WorkerMsg) -> io::Result<()> {
    let bytes =
        coderunner_proto::encode(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_frame(stream, &bytes)
}

pub fn recv(stream: &mut impl Read) -> io::Result<HostMsg> {
    let bytes = read_frame(stream)?;
    coderunner_proto::decode(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The `HostMsg::Start` payload, relayed to the main thread by the reader
/// thread rather than a raw `HostMsg` so the main loop can't accidentally
/// try to read the socket itself (see below).
pub struct StartMsg {
    pub run_id: RunId,
    pub bytecode: Vec<u8>,
    pub payload: Vec<u8>,
    pub limits: coderunner_core::RunLimits,
}

/// Spawns the background reader thread and hands back the pieces the main
/// thread needs. Must be called *before* `harden.rs`'s `harden()` — see
/// that module's doc comment on why `RLIMIT_NPROC=0` means this is the
/// only thread the process will ever be able to spawn.
///
/// A Unix `SOCK_STREAM` socket is full-duplex over one fd: `try_clone`
/// gives two handles to the *same* underlying socket, not independent
/// read/write directions. The discipline that makes that safe here is
/// that after this call, **only** the reader thread ever calls `recv` on
/// the socket — the main thread only ever writes (via its own original
/// handle, kept separately). If both sides ever read, they'd race for
/// whichever bytes arrive next on the shared stream. `Start` messages
/// therefore have to be relayed to the main thread through `start_rx`
/// rather than the main thread reading them off the socket itself.
pub struct ReaderHandle {
    pub start_rx: mpsc::Receiver<StartMsg>,
    pub cap_resp_rx: mpsc::Receiver<CapResult>,
    pub cancel: Arc<AtomicBool>,
    pub join: std::thread::JoinHandle<()>,
}

pub fn spawn_reader(mut read_half: UnixStream) -> ReaderHandle {
    let (start_tx, start_rx) = mpsc::channel();
    let (cap_tx, cap_resp_rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_writer = cancel.clone();
    let join = std::thread::spawn(move || loop {
        match recv(&mut read_half) {
            Ok(HostMsg::CapResp { result, .. }) => {
                if cap_tx.send(result).is_err() {
                    return; // main thread gone
                }
            }
            Ok(HostMsg::Cancel { .. }) => cancel_writer.store(true, Ordering::Relaxed),
            Ok(HostMsg::Start {
                run_id,
                bytecode,
                payload,
                limits,
            }) => {
                if start_tx
                    .send(StartMsg {
                        run_id,
                        bytecode,
                        payload,
                        limits,
                    })
                    .is_err()
                {
                    return; // main thread gone
                }
            }
            Err(_) => return, // host gone or frame error; stop reading
        }
    });
    ReaderHandle {
        start_rx,
        cap_resp_rx,
        cancel,
        join,
    }
}

/// `vm::Broker` backed by the real IPC channel: `log` is fire-and-forget,
/// `call` sends a `CapReq` and blocks on the reader thread's channel for
/// the matching `CapResp`. Since a worker only ever runs one script at a
/// time, there's at most one outstanding `CapReq`, so the id in the
/// protocol exists for host-side bookkeeping (it juggles many workers,
/// each of which might be mid-call) rather than anything the worker needs
/// to disambiguate on its own end.
pub struct IpcBroker<'a> {
    write_half: &'a mut UnixStream,
    cap_resp_rx: &'a mpsc::Receiver<CapResult>,
    run_id: RunId,
    next_id: u64,
}

impl<'a> IpcBroker<'a> {
    pub fn new(
        write_half: &'a mut UnixStream,
        cap_resp_rx: &'a mpsc::Receiver<CapResult>,
        run_id: RunId,
    ) -> Self {
        IpcBroker {
            write_half,
            cap_resp_rx,
            run_id,
            next_id: 0,
        }
    }
}

impl Broker for IpcBroker<'_> {
    fn log(&mut self, level: LogLevel, message: String) {
        let _ = send(
            self.write_half,
            &WorkerMsg::Log {
                run_id: self.run_id,
                level,
                message,
            },
        );
    }

    fn call(&mut self, req: CapReq) -> CapResult {
        let id = self.next_id;
        self.next_id += 1;
        if send(
            self.write_half,
            &WorkerMsg::CapReq {
                id,
                run_id: self.run_id,
                req,
            },
        )
        .is_err()
        {
            return CapResult::Error {
                message: "ipc send failed".to_string(),
            };
        }
        match self.cap_resp_rx.recv() {
            Ok(result) => result,
            // Host process died or closed the channel mid-call. The
            // supervisor's watchdog will SIGKILL this worker shortly;
            // returning an error here just lets the script's own error
            // handling (if any) see something sane in the meantime.
            Err(_) => CapResult::Error {
                message: "host disconnected".to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_msg_round_trips_over_a_socketpair() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        send(
            &mut a,
            &WorkerMsg::Log {
                run_id: RunId::nil(),
                level: coderunner_proto::LogLevel::Info,
                message: "hi".into(),
            },
        )
        .unwrap();
        let bytes = read_frame(&mut b).unwrap();
        let msg: WorkerMsg = coderunner_proto::decode(&bytes).unwrap();
        match msg {
            WorkerMsg::Log { message, .. } => assert_eq!(message, "hi"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn host_msg_round_trips_via_recv() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let bytes = coderunner_proto::encode(&HostMsg::Cancel {
            run_id: RunId::nil(),
        })
        .unwrap();
        write_frame(&mut a, &bytes).unwrap();
        let msg = recv(&mut b).unwrap();
        assert!(matches!(msg, HostMsg::Cancel { .. }));
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocating() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let huge_len = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        a.write_all(&huge_len).unwrap();
        let err = recv(&mut b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn reader_thread_dispatches_cap_resp_and_cancel() {
        let (mut host, worker) = UnixStream::pair().unwrap();
        let handle = spawn_reader(worker);

        host.write_all(&frame(&HostMsg::Cancel {
            run_id: RunId::nil(),
        }))
        .unwrap();
        // Give the reader a moment; then send a CapResp and confirm it arrives.
        host.write_all(&frame(&HostMsg::CapResp {
            id: 7,
            result: CapResult::KvSet,
        }))
        .unwrap();

        let result = handle
            .cap_resp_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(matches!(result, CapResult::KvSet));
        assert!(handle.cancel.load(Ordering::Relaxed));
    }

    fn frame(msg: &HostMsg) -> Vec<u8> {
        let bytes = coderunner_proto::encode(msg).unwrap();
        let len = (bytes.len() as u32).to_be_bytes();
        [len.to_vec(), bytes].concat()
    }
}
