use std::collections::HashMap;
use std::env;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use ultrapulse_tunnel::protocol::{constant_time_eq, Frame, DEFAULT_STREAM_CHANNEL_CAP};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let control_addr = arg_val(&args, "--control").unwrap_or_else(|| "0.0.0.0:7000".into());
    let public_addr = arg_val(&args, "--public").unwrap_or_else(|| "0.0.0.0:8080".into());
    let expected_token = arg_val(&args, "--token")
        .or_else(|| env::var("ULTRAPULSE_RELAY_TOKEN").ok())
        .unwrap_or_default();

    if expected_token.trim().is_empty() {
        eprintln!("ERROR: --token <SECRET> or ULTRAPULSE_RELAY_TOKEN env var is required.");
        std::process::exit(1);
    }

    println!(
        "[ultrapulse-relay] control={} public={} (token auth enabled)",
        control_addr, public_addr
    );

    let control_listener = TcpListener::bind(&control_addr).await?;
    let public_listener = TcpListener::bind(&public_addr).await?;

    let active_client_tx: Arc<Mutex<Option<mpsc::Sender<Frame>>>> = Arc::new(Mutex::new(None));
    let stream_map: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let next_stream_id = Arc::new(AtomicU32::new(1));

    // Public ingress listener
    let client_tx_pub = active_client_tx.clone();
    let streams_pub = stream_map.clone();
    let id_gen = next_stream_id.clone();
    tokio::spawn(async move {
        loop {
            let Ok((pub_stream, peer_addr)) = public_listener.accept().await else {
                continue;
            };
            let maybe_tx = client_tx_pub.lock().await.clone();
            let Some(ctrl_tx) = maybe_tx else {
                drop(pub_stream);
                continue;
            };

            let stream_id = id_gen.fetch_add(1, Ordering::Relaxed);
            let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(DEFAULT_STREAM_CHANNEL_CAP);
            streams_pub.lock().await.insert(stream_id, in_tx);

            if ctrl_tx
                .send(Frame::OpenStream {
                    stream_id,
                    peer_addr: peer_addr.to_string(),
                })
                .await
                .is_err()
            {
                streams_pub.lock().await.remove(&stream_id);
                continue;
            }

            let streams_cleanup = streams_pub.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = pub_stream.into_split();
                let write_task = tokio::spawn(async move {
                    while let Some(chunk) = in_rx.recv().await {
                        if w.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                });

                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if ctrl_tx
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

                let _ = ctrl_tx.send(Frame::CloseStream { stream_id }).await;
                streams_cleanup.lock().await.remove(&stream_id);
                write_task.abort();
            });
        }
    });

    // Control plane listener
    loop {
        let (stream, addr) = control_listener.accept().await?;
        let token_ref = expected_token.clone();
        let client_slot = active_client_tx.clone();
        let streams = stream_map.clone();

        tokio::spawn(async move {
            let (mut r, mut w) = stream.into_split();
            match Frame::read_from(&mut r).await {
                Ok(Frame::AuthHello(hello))
                    if constant_time_eq(hello.token.as_bytes(), token_ref.as_bytes()) =>
                {
                    if Frame::AuthOk.write_to(&mut w).await.is_err() {
                        return;
                    }
                    println!(
                        "[ultrapulse-relay] client connected: {} (tunnel={}, mode={:?})",
                        addr, hello.tunnel_id, hello.mode
                    );
                }
                _ => {
                    let _ = Frame::AuthErr("invalid token".into()).write_to(&mut w).await;
                    return;
                }
            }

            let (tx, mut rx) = mpsc::channel::<Frame>(DEFAULT_STREAM_CHANNEL_CAP * 2);
            *client_slot.lock().await = Some(tx);

            let writer = tokio::spawn(async move {
                while let Some(frame) = rx.recv().await {
                    if frame.write_to(&mut w).await.is_err() {
                        break;
                    }
                }
            });

            while let Ok(frame) = Frame::read_from(&mut r).await {
                match frame {
                    Frame::Data { stream_id, payload } => {
                        let target = streams.lock().await.get(&stream_id).cloned();
                        if let Some(st) = target {
                            let _ = st.send(payload).await;
                        }
                    }
                    Frame::CloseStream { stream_id } => {
                        streams.lock().await.remove(&stream_id);
                    }
                    _ => {}
                }
            }

            *client_slot.lock().await = None;
            streams.lock().await.clear();
            writer.abort();
            println!("[ultrapulse-relay] client disconnected: {}", addr);
        });
    }
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
