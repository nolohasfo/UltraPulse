use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("frame size {size} exceeds hard limit {max}")]
    FrameTooLarge { size: usize, max: usize },

    #[error("invalid frame type byte: {0}")]
    InvalidFrameType(u8),

    #[error("unexpected EOF while reading tunnel frame")]
    UnexpectedEof,

    #[error("relay authentication failed: {0}")]
    AuthRejected(String),

    #[error("invalid CIDR notation '{0}'")]
    InvalidCidr(String),

    #[error("access denied for IP {0}")]
    IpNotAllowed(String),

    #[error("rate limit exceeded for IP {0}")]
    RateLimited(String),

    #[error("basic authentication required or invalid")]
    Unauthorized,

    #[error("captured request '{0}' not found for replay")]
    CaptureNotFound(String),

    #[error("tunnel I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
