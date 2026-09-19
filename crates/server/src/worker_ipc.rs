//! Async counterpart to `coderunner-runner`'s `ipc.rs`, for the
//! supervisor side of the same fd-3 socketpair protocol. The worker is
//! synchronous (one run at a time, no runtime needed there); the server
//! is inherently concurrent (many workers, many runs), so this side uses
//! tokio directly rather than a background reader thread.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use coderunner_proto::{HostMsg, WorkerMsg, MAX_FRAME_BYTES};

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("frame exceeds MAX_FRAME_BYTES")]
    FrameTooLarge,
    #[error(transparent)]
    Codec(#[from] coderunner_proto::CodecError),
}

pub async fn send(stream: &mut UnixStream, msg: &HostMsg) -> Result<(), IpcError> {
    let bytes = coderunner_proto::encode(msg)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub async fn recv(stream: &mut UnixStream) -> Result<WorkerMsg, IpcError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(coderunner_proto::decode(&buf)?)
}
