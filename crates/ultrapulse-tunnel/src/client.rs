use crate::error::TunnelError;
use crate::guardrails::{
    resolve_client_ip, BasicAuthRule, CidrBlock, IpAllowlist, TokenBucketRateLimiter,
};
use crate::inspector::{parse_http_exchange, TrafficInspector};
use crate::protocol::{
    AuthHelloPayload, Frame, ReconnectBackoff, TunnelMode, DEFAULT_STREAM_CHANNEL_CAP,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelProfile {
    pub id: String,
    pub name: String,
    pub relay_addr: String,
    pub local_target: String, // e.g. "127.0.0.1:25565" or "127.0.0.1:3000"
    pub mode: TunnelMode,
    pub allowlist_cidrs: Vec<String>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub basic_auth: Option<BasicAuthRule>,
    pub rate_limit_rps: Option<f64>,
}

/// Manages a persistent reverse tunnel connection to a self-hosted `ultrapulse-relay`
/// with mandatory token auth, exponential reconnection backoff, and strict separation
/// between `TunnelMode::RawTcp` (e.g. Minecraft 25565) and `TunnelMode::Http` (inspector + guardrails).
pub async fn run_tunnel_client(
    profile: TunnelProfile,
    auth_token: String,
    inspector: Arc<Mutex<TrafficInspector>>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(), TunnelError> {
    let allowlist = IpAllowlist::from_cidrs(&profile.allowlist_cidrs)?;
    let trusted_proxies: Vec<CidrBlock> = profile
        .trusted_proxy_cidrs
        .iter()
        .map(|s| CidrBlock::parse(s))
        .collect::<Result<_, _>>()?;
    let rate_limiter = profile
        .rate_limit_rps
        .map(|rps| Arc::new(Mutex::new(TokenBucketRateLimiter::new(rps * 2.0, rps))));

    let mut backoff = ReconnectBackoff::new(500, 30_000);

    loop {
        if *stop_rx.borrow() {
            break;
        }

        let res = connect_and_serve(
            &profile,
            &auth_token,
            &allowlist,
            &trusted_proxies,
            &rate_limiter,
            &inspector,
            &mut stop_rx,
        )
        .await;

        match res {
            Ok(()) => {
                backoff.reset();
                if *stop_rx.borrow() {
                    break;
                }
            }
            Err(TunnelError::AuthRejected(msg)) => {
                // Do not endlessly retry on invalid token
                return Err(TunnelError::AuthRejected(msg));
            }
            Err(_) => {}
        }

        let delay = backoff.next_delay();
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }

    Ok(())
}

async fn connect_and_serve(
    profile: &TunnelProfile,
    auth_token: &str,
    allowlist: &IpAllowlist,
    trusted_proxies: &[CidrBlock],
    rate_limiter: &Option<Arc<Mutex<TokenBucketRateLimiter>>>,
    inspector: &Arc<Mutex<TrafficInspector>>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<(), TunnelError> {
    let stream = TcpStream::connect(&profile.relay_addr).await?;
    let (mut reader, mut writer) = stream.into_split();

    // 1. Mandatory Handshake Token Auth
    Frame::AuthHello(AuthHelloPayload {
        token: auth_token.to_string(),
        tunnel_id: profile.id.clone(),
        mode: profile.mode,
    })
    .write_to(&mut writer)
    .await?;

    match Frame::read_from(&mut reader).await? {
        Frame::AuthOk => {}
        Frame::AuthErr(msg) => return Err(TunnelError::AuthRejected(msg)),
        _ => return Err(TunnelError::AuthRejected("unexpected handshake reply".into())),
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(DEFAULT_STREAM_CHANNEL_CAP * 2);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if frame.write_to(&mut writer).await.is_err() {
                break;
            }
        }
    });

    let mut active_streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            frame_res = Frame::read_from(&mut reader) => {
                let frame = frame_res?;
                match frame {
                    Frame::Ping => {
                        let _ = out_tx.send(Frame::Pong).await;
                    }
                    Frame::OpenStream { stream_id, peer_addr } => {
                        let peer_ip = parse_peer_ip(&peer_addr);

                        // Raw TCP mode checks allowlist & rate limit at connection open
                        if profile.mode == TunnelMode::RawTcp {
                            if allowlist.check(peer_ip).is_err() {
                                let _ = out_tx.send(Frame::CloseStream { stream_id }).await;
                                continue;
                            }
                            if let Some(rl) = rate_limiter {
                                let limited = rl
                                    .lock()
                                    .map(|mut g| g.allow(peer_ip, Instant::now()).is_err())
                                    .unwrap_or(false);
                                if limited {
                                    let _ = out_tx.send(Frame::CloseStream { stream_id }).await;
                                    continue;
                                }
                            }
                        }

                        let (st_tx, st_rx) = mpsc::channel::<Vec<u8>>(DEFAULT_STREAM_CHANNEL_CAP);
                        active_streams.insert(stream_id, st_tx);

                        let local_target = profile.local_target.clone();
                        let mode = profile.mode;
                        let out_tx_c = out_tx.clone();
                        let allowlist_c = allowlist.clone();
                        let trusted_c = trusted_proxies.to_vec();
                        let basic_auth_c = profile.basic_auth.clone();
                        let rl_c = rate_limiter.clone();
                        let inspector_c = inspector.clone();

                        tokio::spawn(async move {
                            match mode {
                                TunnelMode::RawTcp => {
                                    handle_raw_tcp_stream(stream_id, local_target, st_rx, out_tx_c).await;
                                }
                                TunnelMode::Http => {
                                    handle_http_stream(
                                        stream_id,
                                        peer_ip,
                                        local_target,
                                        st_rx,
                                        out_tx_c,
                                        allowlist_c,
                                        trusted_c,
                                        basic_auth_c,
                                        rl_c,
                                        inspector_c,
                                    ).await;
                                }
                            }
                        });
                    }
                    Frame::Data { stream_id, payload } => {
                        if let Some(tx) = active_streams.get(&stream_id) {
                            // Backpressure: awaits bounded channel slot
                            if tx.send(payload).await.is_err() {
                                active_streams.remove(&stream_id);
                            }
                        }
                    }
                    Frame::CloseStream { stream_id } => {
                        active_streams.remove(&stream_id);
                    }
                    _ => {}
                }
            }
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

async fn handle_raw_tcp_stream(
    stream_id: u32,
    local_target: String,
    mut from_relay: mpsc::Receiver<Vec<u8>>,
    to_relay: mpsc::Sender<Frame>,
) {
    let Ok(local) = TcpStream::connect(&local_target).await else {
        let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
        return;
    };
    let (mut local_r, mut local_w) = local.into_split();

    let to_local = tokio::spawn(async move {
        while let Some(chunk) = from_relay.recv().await {
            if local_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match local_r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to_relay
                    .send(Frame::Data {
                        stream_id,
                        payload: buf[..n].to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
    to_local.abort();
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_stream(
    stream_id: u32,
    peer_ip: IpAddr,
    local_target: String,
    mut from_relay: mpsc::Receiver<Vec<u8>>,
    to_relay: mpsc::Sender<Frame>,
    allowlist: IpAllowlist,
    trusted_proxies: Vec<CidrBlock>,
    basic_auth: Option<BasicAuthRule>,
    rate_limiter: Option<Arc<Mutex<TokenBucketRateLimiter>>>,
    inspector: Arc<Mutex<TrafficInspector>>,
) {
    let start = Instant::now();
    let Some(first_chunk) = from_relay.recv().await else {
        return;
    };

    let req_str = String::from_utf8_lossy(&first_chunk);
    let xff = extract_header(&req_str, "x-forwarded-for");
    let auth_hdr = extract_header(&req_str, "authorization");

    let client_ip = resolve_client_ip(peer_ip, xff.as_deref(), &trusted_proxies);

    // 1. Allowlist check
    if allowlist.check(client_ip).is_err() {
        let _ = send_http_error(stream_id, &to_relay, "403 Forbidden", "IP not allowed").await;
        return;
    }

    // 2. Rate limit check
    if let Some(rl) = rate_limiter {
        let allowed = rl
            .lock()
            .map(|mut g| g.allow(client_ip, Instant::now()).is_ok())
            .unwrap_or(true);
        if !allowed {
            let _ = send_http_error(stream_id, &to_relay, "429 Too Many Requests", "Rate limit exceeded").await;
            return;
        }
    }

    // 3. Basic Auth check
    if let Some(rule) = basic_auth {
        if rule.verify_header(auth_hdr.as_deref()).is_err() {
            let resp = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"UltraPulse\"\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
            let _ = to_relay
                .send(Frame::Data {
                    stream_id,
                    payload: resp.to_vec(),
                })
                .await;
            let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
            return;
        }
    }

    // 4. Forward to local HTTP server & capture redacted exchange
    let Ok(mut local) = TcpStream::connect(&local_target).await else {
        let _ = send_http_error(stream_id, &to_relay, "502 Bad Gateway", "Local target offline").await;
        return;
    };

    if local.write_all(&first_chunk).await.is_err() {
        let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
        return;
    }

    let mut resp_capture = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match local.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if resp_capture.len() < 16 * 1024 {
                    resp_capture.extend_from_slice(&buf[..n]);
                }
                if to_relay
                    .send(Frame::Data {
                        stream_id,
                        payload: buf[..n].to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    let capture = parse_http_exchange(
        client_ip.to_string(),
        &first_chunk,
        &resp_capture,
        start.elapsed().as_millis() as u64,
    );
    if let Ok(mut guard) = inspector.lock() {
        guard.record(capture);
    }

    let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
}

async fn send_http_error(
    stream_id: u32,
    to_relay: &mpsc::Sender<Frame>,
    status: &str,
    body: &str,
) -> Result<(), ()> {
    let payload = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = to_relay
        .send(Frame::Data {
            stream_id,
            payload: payload.into_bytes(),
        })
        .await;
    let _ = to_relay.send(Frame::CloseStream { stream_id }).await;
    Ok(())
}

fn extract_header(raw_http: &str, target_lower: &str) -> Option<String> {
    for line in raw_http.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(target_lower) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn parse_peer_ip(peer_addr: &str) -> IpAddr {
    if let Ok(sock) = std::net::SocketAddr::from_str(peer_addr) {
        return sock.ip();
    }
    IpAddr::from_str(peer_addr).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}
