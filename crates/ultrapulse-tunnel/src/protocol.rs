use crate::error::TunnelError;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Hard maximum payload size per multiplexed frame (256 KiB) to prevent memory exhaustion.
pub const MAX_FRAME_SIZE: usize = 256 * 1024;
/// Bounded per-stream channel capacity for clean backpressure.
pub const DEFAULT_STREAM_CHANNEL_CAP: usize = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// Raw TCP pass-through (zero HTTP parsing — ideal for Minecraft 25565 & game servers).
    RawTcp,
    /// HTTP/1.1 mode with live traffic inspector, header redaction, Basic Auth, & Replay.
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthHelloPayload {
    pub token: String,
    pub tunnel_id: String,
    pub mode: TunnelMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    AuthHello(AuthHelloPayload),
    AuthOk,
    AuthErr(String),
    OpenStream { stream_id: u32, peer_addr: String },
    Data { stream_id: u32, payload: Vec<u8> },
    CloseStream { stream_id: u32 },
    Ping,
    Pong,
}

impl Frame {
    fn tag(&self) -> u8 {
        match self {
            Self::AuthHello(_) => 1,
            Self::AuthOk => 2,
            Self::AuthErr(_) => 3,
            Self::OpenStream { .. } => 4,
            Self::Data { .. } => 5,
            Self::CloseStream { .. } => 6,
            Self::Ping => 7,
            Self::Pong => 8,
        }
    }

    /// Encodes a frame to `[u32 len][u8 tag][u32 stream_id][payload]`, enforcing `MAX_FRAME_SIZE`.
    pub fn encode(&self) -> Result<Vec<u8>, TunnelError> {
        let (stream_id, body): (u32, Vec<u8>) = match self {
            Self::AuthHello(p) => (0, serde_json::to_vec(p)?),
            Self::AuthOk => (0, Vec::new()),
            Self::AuthErr(msg) => (0, msg.as_bytes().to_vec()),
            Self::OpenStream {
                stream_id,
                peer_addr,
            } => (*stream_id, peer_addr.as_bytes().to_vec()),
            Self::Data { stream_id, payload } => (*stream_id, payload.clone()),
            Self::CloseStream { stream_id } => (*stream_id, Vec::new()),
            Self::Ping | Self::Pong => (0, Vec::new()),
        };

        if body.len() > MAX_FRAME_SIZE {
            return Err(TunnelError::FrameTooLarge {
                size: body.len(),
                max: MAX_FRAME_SIZE,
            });
        }

        let total_len = 1 + 4 + body.len();
        let mut buf = Vec::with_capacity(4 + total_len);
        buf.extend_from_slice(&(total_len as u32).to_be_bytes());
        buf.push(self.tag());
        buf.extend_from_slice(&stream_id.to_be_bytes());
        buf.extend_from_slice(&body);
        Ok(buf)
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<(), TunnelError> {
        let encoded = self.encode()?;
        w.write_all(&encoded).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self, TunnelError> {
        let mut len_buf = [0u8; 4];
        match r.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(TunnelError::UnexpectedEof);
            }
            Err(e) => return Err(TunnelError::Io(e)),
        }

        let total_len = u32::from_be_bytes(len_buf) as usize;
        if total_len < 5 {
            return Err(TunnelError::InvalidFrameType(0));
        }
        let payload_len = total_len - 5;
        if payload_len > MAX_FRAME_SIZE {
            return Err(TunnelError::FrameTooLarge {
                size: payload_len,
                max: MAX_FRAME_SIZE,
            });
        }

        let mut hdr = [0u8; 5];
        r.read_exact(&mut hdr).await?;
        let tag = hdr[0];
        let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            r.read_exact(&mut payload).await?;
        }

        match tag {
            1 => {
                let hello: AuthHelloPayload = serde_json::from_slice(&payload)?;
                Ok(Self::AuthHello(hello))
            }
            2 => Ok(Self::AuthOk),
            3 => Ok(Self::AuthErr(
                String::from_utf8_lossy(&payload).into_owned(),
            )),
            4 => Ok(Self::OpenStream {
                stream_id,
                peer_addr: String::from_utf8_lossy(&payload).into_owned(),
            }),
            5 => Ok(Self::Data { stream_id, payload }),
            6 => Ok(Self::CloseStream { stream_id }),
            7 => Ok(Self::Ping),
            8 => Ok(Self::Pong),
            other => Err(TunnelError::InvalidFrameType(other)),
        }
    }
}

/// Constant-time byte slice comparison to prevent timing side-channels on relay tokens / Basic Auth.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Deterministic exponential reconnection backoff with upper cap.
#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base_ms: u64,
    max_ms: u64,
    attempt: u32,
}

impl ReconnectBackoff {
    pub fn new(base_ms: u64, max_ms: u64) -> Self {
        Self {
            base_ms: base_ms.max(50),
            max_ms: max_ms.max(base_ms.max(50)),
            attempt: 0,
        }
    }

    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempt.min(20);
        let scaled = self.base_ms.saturating_mul(1u64 << shift);
        let clamped = scaled.min(self.max_ms);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(clamped)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}
