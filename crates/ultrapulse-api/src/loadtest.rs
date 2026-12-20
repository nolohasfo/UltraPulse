use crate::client::build_reqwest;
use crate::collection::ApiRequestSpec;
use crate::error::ApiError;
use crate::histogram::{BoundedLatencyHistogram, LatencyPercentiles};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

/// Hard upper bound on concurrent in-flight workers to protect OS sockets & laptop RAM.
pub const MAX_CONCURRENCY_CAP: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadTestConfig {
    pub concurrency: usize,
    pub duration_secs: u64,
    pub max_requests: Option<u64>,
}

impl LoadTestConfig {
    pub fn validated(&self) -> Result<Self, ApiError> {
        if self.concurrency == 0 {
            return Err(ApiError::InvalidLoadConfig(
                "concurrency must be at least 1".into(),
            ));
        }
        if self.duration_secs == 0 && self.max_requests.is_none() {
            return Err(ApiError::InvalidLoadConfig(
                "either duration_secs > 0 or max_requests must be set".into(),
            ));
        }
        Ok(Self {
            concurrency: self.concurrency.min(MAX_CONCURRENCY_CAP),
            duration_secs: self.duration_secs,
            max_requests: self.max_requests,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadTestSnapshot {
    pub elapsed_secs: f64,
    pub total_requests: u64,
    pub success_requests: u64,
    pub failed_requests: u64,
    pub rps: f64,
    pub error_rate_percent: f64,
    pub throughput_bytes_per_sec: f64,
    pub total_bytes: u64,
    pub latency: LatencyPercentiles,
    pub status_codes: BTreeMap<u16, u64>,
    pub finished: bool,
}

/// High-throughput load test runner with a dedicated keep-alive HTTP client,
/// hard concurrency cap (`MAX_CONCURRENCY_CAP`), and bounded O(1)-memory latency histogram.
pub struct LoadTestEngine {
    http: reqwest::Client,
}

impl LoadTestEngine {
    pub fn new(concurrency: usize) -> Result<Self, ApiError> {
        let capped = concurrency.clamp(1, MAX_CONCURRENCY_CAP);
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .pool_max_idle_per_host(capped)
            .tcp_nodelay(true)
            .user_agent("UltraPulse-LoadTester/0.1")
            .build()?;
        Ok(Self { http })
    }

    pub async fn run(
        &self,
        spec: ApiRequestSpec,
        config: LoadTestConfig,
        cancel_rx: watch::Receiver<bool>,
        on_progress: Option<Arc<dyn Fn(LoadTestSnapshot) + Send + Sync>>,
    ) -> Result<LoadTestSnapshot, ApiError> {
        let cfg = config.validated()?;
        let start = Instant::now();
        let deadline = if cfg.duration_secs > 0 {
            Some(start + Duration::from_secs(cfg.duration_secs))
        } else {
            None
        };

        let total_started = Arc::new(AtomicU64::new(0));
        let total_done = Arc::new(AtomicU64::new(0));
        let success_count = Arc::new(AtomicU64::new(0));
        let failed_count = Arc::new(AtomicU64::new(0));
        let total_bytes = Arc::new(AtomicU64::new(0));
        let shared_hist = Arc::new(Mutex::new(BoundedLatencyHistogram::new()));
        let status_map = Arc::new(Mutex::new(BTreeMap::<u16, u64>::new()));
        let semaphore = Arc::new(Semaphore::new(cfg.concurrency));

        let mut handles = Vec::with_capacity(cfg.concurrency);

        for _ in 0..cfg.concurrency {
            let client = self.http.clone();
            let req_spec = spec.clone();
            let sem = semaphore.clone();
            let started_c = total_started.clone();
            let done_c = total_done.clone();
            let ok_c = success_count.clone();
            let err_c = failed_count.clone();
            let bytes_c = total_bytes.clone();
            let hist_c = shared_hist.clone();
            let statuses_c = status_map.clone();
            let max_reqs = cfg.max_requests;
            let cancel_worker = cancel_rx.clone();

            handles.push(tokio::spawn(async move {
                let mut local_hist = BoundedLatencyHistogram::new();
                let mut local_statuses = BTreeMap::<u16, u64>::new();
                let mut batch_count = 0u32;

                loop {
                    if *cancel_worker.borrow() {
                        break;
                    }
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            break;
                        }
                    }
                    if let Some(limit) = max_reqs {
                        let prev = started_c.fetch_add(1, Ordering::Relaxed);
                        if prev >= limit {
                            break;
                        }
                    } else {
                        started_c.fetch_add(1, Ordering::Relaxed);
                    }

                    let Ok(_permit) = sem.acquire().await else {
                        break;
                    };

                    let t0 = Instant::now();
                    let outcome = match build_reqwest(&client, &req_spec) {
                        Ok(rb) => rb.send().await,
                        Err(_) => {
                            err_c.fetch_add(1, Ordering::Relaxed);
                            done_c.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };

                    match outcome {
                        Ok(resp) => {
                            let code = resp.status().as_u16();
                            let body_len = resp.bytes().await.map(|b| b.len()).unwrap_or(0);
                            let lat_us = t0.elapsed().as_micros() as u64;
                            local_hist.record_us(lat_us);
                            *local_statuses.entry(code).or_insert(0) += 1;
                            bytes_c.fetch_add(body_len as u64, Ordering::Relaxed);
                            if (200..400).contains(&code) {
                                ok_c.fetch_add(1, Ordering::Relaxed);
                            } else {
                                err_c.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            let lat_us = t0.elapsed().as_micros() as u64;
                            local_hist.record_us(lat_us);
                            err_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    done_c.fetch_add(1, Ordering::Relaxed);
                    batch_count += 1;

                    // Periodically flush worker-local bounded histogram to shared state
                    if batch_count >= 32 {
                        if let Ok(mut g) = hist_c.lock() {
                            g.merge(&local_hist);
                            local_hist = BoundedLatencyHistogram::new();
                        }
                        if let Ok(mut s) = statuses_c.lock() {
                            for (k, v) in local_statuses.iter() {
                                *s.entry(*k).or_insert(0) += v;
                            }
                            local_statuses.clear();
                        }
                        batch_count = 0;
                    }
                }

                // Final flush on worker exit
                if let Ok(mut g) = hist_c.lock() {
                    g.merge(&local_hist);
                }
                if let Ok(mut s) = statuses_c.lock() {
                    for (k, v) in local_statuses {
                        *s.entry(k).or_insert(0) += v;
                    }
                }
            }));
        }

        // Optional live progress reporter (every 250ms, non-blocking)
        let reporter_stop = Arc::new(AtomicU64::new(0));
        let reporter_handle = on_progress.map(|cb| {
            let done_c = total_done.clone();
            let ok_c = success_count.clone();
            let err_c = failed_count.clone();
            let bytes_c = total_bytes.clone();
            let hist_c = shared_hist.clone();
            let statuses_c = status_map.clone();
            let stop_flag = reporter_stop.clone();

            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(250));
                loop {
                    tick.tick().await;
                    if stop_flag.load(Ordering::Relaxed) != 0 {
                        break;
                    }
                    let snap = build_snapshot(
                        start.elapsed().as_secs_f64(),
                        done_c.load(Ordering::Relaxed),
                        ok_c.load(Ordering::Relaxed),
                        err_c.load(Ordering::Relaxed),
                        bytes_c.load(Ordering::Relaxed),
                        &hist_c,
                        &statuses_c,
                        false,
                    );
                    cb(snap);
                }
            })
        });

        for h in handles {
            let _ = h.await;
        }

        reporter_stop.store(1, Ordering::Relaxed);
        if let Some(rh) = reporter_handle {
            let _ = rh.await;
        }
        let _ = cancel_rx.has_changed();

        Ok(build_snapshot(
            start.elapsed().as_secs_f64(),
            total_done.load(Ordering::Relaxed),
            success_count.load(Ordering::Relaxed),
            failed_count.load(Ordering::Relaxed),
            total_bytes.load(Ordering::Relaxed),
            &shared_hist,
            &status_map,
            true,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    elapsed_secs: f64,
    total: u64,
    ok: u64,
    failed: u64,
    bytes: u64,
    hist: &Arc<Mutex<BoundedLatencyHistogram>>,
    statuses: &Arc<Mutex<BTreeMap<u16, u64>>>,
    finished: bool,
) -> LoadTestSnapshot {
    let secs = elapsed_secs.max(0.001);
    let latency = hist
        .lock()
        .map(|h| h.summary())
        .unwrap_or(LatencyPercentiles {
            count: 0,
            min_ms: 0.0,
            mean_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            max_ms: 0.0,
        });
    let status_codes = statuses.lock().map(|s| s.clone()).unwrap_or_default();
    let error_rate_percent = if total > 0 {
        (failed as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    LoadTestSnapshot {
        elapsed_secs,
        total_requests: total,
        success_requests: ok,
        failed_requests: failed,
        rps: total as f64 / secs,
        error_rate_percent,
        throughput_bytes_per_sec: bytes as f64 / secs,
        total_bytes: bytes,
        latency,
        status_codes,
        finished,
    }
}
