use crate::error::TunnelError;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use ultrapulse_core::REDACTED_PLACEHOLDER;

pub const DEFAULT_INSPECTOR_CAPACITY: usize = 200;
const MAX_BODY_PREVIEW_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCapture {
    pub id: String,
    pub timestamp: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub request_headers_redacted: BTreeMap<String, String>,
    pub request_body_preview: String,
    pub response_headers_redacted: BTreeMap<String, String>,
    pub response_body_preview: String,
    /// Kept in memory (not serialized) to support 1-click Replay Request during debugging.
    #[serde(skip)]
    pub raw_request_bytes: Vec<u8>,
}

/// Bounded ring-buffer HTTP traffic inspector with automatic sensitive header redaction
/// and 1-click local Replay Request support.
pub struct TrafficInspector {
    capacity: usize,
    entries: VecDeque<HttpCapture>,
}

impl TrafficInspector {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::with_capacity(capacity.min(256)),
        }
    }

    pub fn record(&mut self, capture: HttpCapture) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_back();
        }
        self.entries.push_front(capture);
    }

    pub fn entries(&self) -> &VecDeque<HttpCapture> {
        &self.entries
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn find(&self, id: &str) -> Option<&HttpCapture> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Replays a previously captured HTTP request against `local_target` (e.g. `127.0.0.1:3000`).
    pub async fn replay_request(
        &self,
        capture_id: &str,
        local_target: &str,
    ) -> Result<String, TunnelError> {
        let cap = self
            .find(capture_id)
            .ok_or_else(|| TunnelError::CaptureNotFound(capture_id.to_string()))?;

        let mut stream = TcpStream::connect(local_target).await?;
        stream.write_all(&cap.raw_request_bytes).await?;
        stream.flush().await?;

        let mut resp = vec![0u8; MAX_BODY_PREVIEW_BYTES];
        let n = stream.read(&mut resp).await?;
        Ok(String::from_utf8_lossy(&resp[..n]).into_owned())
    }
}

/// Parses raw HTTP/1.1 request bytes and redacts sensitive headers (`Authorization`, `Cookie`,
/// `X-Api-Key`, `*token*`, `*secret*`) before storing in the inspector ring buffer.
pub fn parse_http_exchange(
    client_ip: String,
    raw_req: &[u8],
    raw_resp: &[u8],
    duration_ms: u64,
) -> HttpCapture {
    let req_text = String::from_utf8_lossy(raw_req);
    let (req_head, req_body) = split_http_head_body(&req_text);
    let mut req_lines = req_head.lines();
    let req_line = req_lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let request_headers_redacted = parse_redacted_headers(req_lines);

    let resp_text = String::from_utf8_lossy(raw_resp);
    let (resp_head, resp_body) = split_http_head_body(&resp_text);
    let mut resp_lines = resp_head.lines();
    let status_line = resp_lines.next().unwrap_or("HTTP/1.1 200 OK");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let response_headers_redacted = parse_redacted_headers(resp_lines);

    HttpCapture {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%H:%M:%S").to_string(),
        client_ip,
        method,
        path,
        status,
        duration_ms,
        request_headers_redacted,
        request_body_preview: req_body.chars().take(MAX_BODY_PREVIEW_BYTES).collect(),
        response_headers_redacted,
        response_body_preview: resp_body.chars().take(MAX_BODY_PREVIEW_BYTES).collect(),
        raw_request_bytes: raw_req.to_vec(),
    }
}

fn split_http_head_body(text: &str) -> (&str, &str) {
    if let Some((h, b)) = text.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = text.split_once("\n\n") {
        (h, b)
    } else {
        (text, "")
    }
}

fn parse_redacted_headers<'a, I: Iterator<Item = &'a str>>(lines: I) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = if is_sensitive_header(&key) {
                REDACTED_PLACEHOLDER.to_string()
            } else {
                v.trim().to_string()
            };
            map.insert(key, val);
        }
    }
    map
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key" | "api-key"
    ) || lower.contains("token")
        || lower.contains("secret")
}
