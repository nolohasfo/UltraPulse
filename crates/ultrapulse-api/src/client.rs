use crate::collection::{ApiRequestSpec, RequestBody};
use crate::error::ApiError;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiResponse {
    pub status: u16,
    pub http_version: String,
    pub duration_ms: f64,
    pub size_bytes: usize,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// Dedicated single-request inspection & debugging client (isolated from the LoadTest worker pool).
pub struct ApiInspectorClient {
    http: reqwest::Client,
}

impl ApiInspectorClient {
    pub fn new() -> Result<Self, ApiError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .pool_max_idle_per_host(8)
            .user_agent("UltraPulse-API/0.1")
            .build()?;
        Ok(Self { http })
    }

    pub async fn send(&self, spec: &ApiRequestSpec) -> Result<ApiResponse, ApiError> {
        let start = Instant::now();
        let req = build_reqwest(&self.http, spec)?;
        let resp = req.send().await?;

        let status = resp.status().as_u16();
        let http_version = format!("{:?}", resp.version());
        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            headers.insert(
                k.as_str().to_string(),
                v.to_str().unwrap_or("<binary>").to_string(),
            );
        }

        let bytes = resp.bytes().await?;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        let size_bytes = bytes.len();
        let body = String::from_utf8_lossy(&bytes).into_owned();

        Ok(ApiResponse {
            status,
            http_version,
            duration_ms,
            size_bytes,
            headers,
            body,
        })
    }
}

pub(crate) fn build_reqwest(
    client: &reqwest::Client,
    spec: &ApiRequestSpec,
) -> Result<reqwest::RequestBuilder, ApiError> {
    let mut builder = client
        .request(spec.method.to_reqwest(), &spec.url)
        .timeout(Duration::from_millis(spec.timeout_ms.max(100)));

    for (k, v) in &spec.headers {
        builder = builder.header(k, v);
    }

    match &spec.body {
        RequestBody::None => {}
        RequestBody::Raw {
            content_type,
            content,
        } => {
            builder = builder
                .header("Content-Type", content_type)
                .body(content.clone());
        }
        RequestBody::GraphQl {
            query,
            variables_json,
        } => {
            let vars: serde_json::Value = match variables_json {
                Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
                    .unwrap_or(serde_json::Value::Object(serde_json::Map::new())),
                _ => serde_json::Value::Object(serde_json::Map::new()),
            };
            let payload = serde_json::json!({
                "query": query,
                "variables": vars
            });
            builder = builder.json(&payload);
        }
    }

    Ok(builder)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEvent {
    pub direction: String, // "IN" | "OUT" | "SYS"
    pub payload: String,
}

/// Non-blocking WebSocket session handle for interactive inspection.
pub struct WsSession {
    tx: mpsc::Sender<String>,
}

impl WsSession {
    pub async fn connect(url: &str) -> Result<(Self, mpsc::Receiver<WsEvent>), ApiError> {
        let (ws_stream, _resp) = connect_async(url)
            .await
            .map_err(|e| ApiError::WebSocket(e.to_string()))?;

        let (mut write, mut read) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(128);
        let (ev_tx, ev_rx) = mpsc::channel::<WsEvent>(256);

        let ev_tx_write = ev_tx.clone();
        tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                if write.send(Message::Text(msg.clone().into())).await.is_err() {
                    let _ = ev_tx_write
                        .send(WsEvent {
                            direction: "SYS".into(),
                            payload: "WebSocket send closed".into(),
                        })
                        .await;
                    break;
                }
                let _ = ev_tx_write
                    .send(WsEvent {
                        direction: "OUT".into(),
                        payload: msg,
                    })
                    .await;
            }
        });

        tokio::spawn(async move {
            while let Some(item) = read.next().await {
                match item {
                    Ok(Message::Text(t)) => {
                        let _ = ev_tx
                            .send(WsEvent {
                                direction: "IN".into(),
                                payload: t.to_string(),
                            })
                            .await;
                    }
                    Ok(Message::Binary(b)) => {
                        let _ = ev_tx
                            .send(WsEvent {
                                direction: "IN".into(),
                                payload: format!("<binary {} bytes>", b.len()),
                            })
                            .await;
                    }
                    Ok(Message::Close(_)) => {
                        let _ = ev_tx
                            .send(WsEvent {
                                direction: "SYS".into(),
                                payload: "Connection closed by peer".into(),
                            })
                            .await;
                        break;
                    }
                    Err(e) => {
                        let _ = ev_tx
                            .send(WsEvent {
                                direction: "SYS".into(),
                                payload: format!("WebSocket error: {}", e),
                            })
                            .await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        Ok((Self { tx: out_tx }, ev_rx))
    }

    pub async fn send_text(&self, text: impl Into<String>) -> Result<(), ApiError> {
        self.tx
            .send(text.into())
            .await
            .map_err(|_| ApiError::WebSocket("WebSocket session closed".into()))
    }
}
