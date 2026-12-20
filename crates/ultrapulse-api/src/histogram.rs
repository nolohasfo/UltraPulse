use serde::{Deserialize, Serialize};

/// Fixed-memory, bounded log-linear latency histogram (in microseconds).
///
/// Uses a constant 340 buckets (~2.7 KB RAM) regardless of whether 100 or 100,000,000
/// requests are recorded — guaranteeing O(1) memory and O(1) record time for load tests.
///
/// Bucket resolution:
/// - `[0..100)`     : 0 ms .. 100 ms   (1 ms step)
/// - `[100..280)`   : 100 ms .. 1,000 ms (5 ms step)
/// - `[280..325)`   : 1,000 ms .. 10,000 ms (200 ms step)
/// - `[325..339)`   : 10,000 ms .. 66,000 ms (4,000 ms step)
/// - `[339]`        : overflow (> 66,000 ms)
const BUCKET_COUNT: usize = 340;

#[derive(Debug, Clone)]
pub struct BoundedLatencyHistogram {
    buckets: [u64; BUCKET_COUNT],
    total_count: u64,
    sum_us: u128,
    min_us: u64,
    max_us: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct LatencyPercentiles {
    pub count: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

impl Default for BoundedLatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundedLatencyHistogram {
    pub fn new() -> Self {
        Self {
            buckets: [0u64; BUCKET_COUNT],
            total_count: 0,
            sum_us: 0,
            min_us: u64::MAX,
            max_us: 0,
        }
    }

    /// Records a single latency observation in microseconds. O(1), zero heap allocations.
    pub fn record_us(&mut self, latency_us: u64) {
        let idx = Self::us_to_bucket(latency_us);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total_count = self.total_count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(latency_us as u128);
        if latency_us < self.min_us {
            self.min_us = latency_us;
        }
        if latency_us > self.max_us {
            self.max_us = latency_us;
        }
    }

    pub fn record_ms(&mut self, latency_ms: u64) {
        self.record_us(latency_ms.saturating_mul(1_000));
    }

    /// Merges another histogram into `self` (useful for lock-free per-worker aggregation).
    pub fn merge(&mut self, other: &Self) {
        if other.total_count == 0 {
            return;
        }
        for i in 0..BUCKET_COUNT {
            self.buckets[i] = self.buckets[i].saturating_add(other.buckets[i]);
        }
        self.total_count = self.total_count.saturating_add(other.total_count);
        self.sum_us = self.sum_us.saturating_add(other.sum_us);
        if other.min_us < self.min_us {
            self.min_us = other.min_us;
        }
        if other.max_us > self.max_us {
            self.max_us = other.max_us;
        }
    }

    /// Returns the estimated percentile (`q` in `0.0..=1.0`) in milliseconds.
    pub fn percentile_ms(&self, q: f64) -> f64 {
        if self.total_count == 0 {
            return 0.0;
        }
        let clamped_q = q.clamp(0.0, 1.0);
        let target_rank = ((self.total_count as f64) * clamped_q).ceil().max(1.0) as u64;
        let mut cumulative = 0u64;
        for (idx, &count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(count);
            if cumulative >= target_rank {
                return Self::bucket_upper_ms(idx).min(self.max_us as f64 / 1000.0);
            }
        }
        self.max_us as f64 / 1000.0
    }

    pub fn summary(&self) -> LatencyPercentiles {
        if self.total_count == 0 {
            return LatencyPercentiles {
                count: 0,
                min_ms: 0.0,
                mean_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                p99_ms: 0.0,
                max_ms: 0.0,
            };
        }
        LatencyPercentiles {
            count: self.total_count,
            min_ms: self.min_us as f64 / 1000.0,
            mean_ms: (self.sum_us as f64 / self.total_count as f64) / 1000.0,
            p50_ms: self.percentile_ms(0.50),
            p95_ms: self.percentile_ms(0.95),
            p99_ms: self.percentile_ms(0.99),
            max_ms: self.max_us as f64 / 1000.0,
        }
    }

    fn us_to_bucket(us: u64) -> usize {
        let ms = us / 1_000;
        if ms < 100 {
            ms as usize
        } else if ms < 1_000 {
            100 + ((ms - 100) / 5) as usize
        } else if ms < 10_000 {
            280 + ((ms - 1_000) / 200) as usize
        } else if ms < 66_000 {
            325 + ((ms - 10_000) / 4_000) as usize
        } else {
            BUCKET_COUNT - 1
        }
    }

    fn bucket_upper_ms(idx: usize) -> f64 {
        if idx < 100 {
            (idx + 1) as f64
        } else if idx < 280 {
            100.0 + ((idx - 100 + 1) * 5) as f64
        } else if idx < 325 {
            1_000.0 + ((idx - 280 + 1) * 200) as f64
        } else if idx < BUCKET_COUNT - 1 {
            10_000.0 + ((idx - 325 + 1) * 4_000) as f64
        } else {
            66_000.0
        }
    }
}
