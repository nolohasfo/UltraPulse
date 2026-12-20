use crate::error::McError;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use sysinfo::System;

pub const MIN_JVM_HEAP_MB: u64 = 512;
pub const MIN_OS_HEADROOM_MB: u64 = 2048;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JvmPreset {
    Standard,
    AikarG1Gc,
    Zgc,
}

impl Default for JvmPreset {
    fn default() -> Self {
        Self::AikarG1Gc
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JvmProfile {
    pub java_executable: PathBuf,
    pub xms_mb: u64,
    pub xmx_mb: u64,
    #[serde(default)]
    pub preset: JvmPreset,
    #[serde(default)]
    pub extra_args: Vec<String>,
}

impl JvmProfile {
    /// Computes the maximum safe `-Xmx` heap for a machine with `total_system_ram_mb`
    /// by reserving at least `max(2048 MB, 25% of total RAM)` for Windows + other apps.
    pub fn max_safe_xmx_mb(total_system_ram_mb: u64) -> u64 {
        let reserve = (total_system_ram_mb / 4).max(MIN_OS_HEADROOM_MB);
        total_system_ram_mb.saturating_sub(reserve)
    }

    /// Detects total physical RAM on the current host in MiB.
    pub fn detect_host_ram_mb() -> u64 {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.total_memory() / (1024 * 1024)
    }

    /// Validates `-Xms`/`-Xmx` bounds and laptop RAM headroom to prevent OS OOM freezes.
    pub fn validate(&self, total_system_ram_mb: u64) -> Result<(), McError> {
        if self.xms_mb < MIN_JVM_HEAP_MB {
            return Err(McError::InvalidJvmMemory(format!(
                "-Xms ({} MB) must be at least {} MB",
                self.xms_mb, MIN_JVM_HEAP_MB
            )));
        }
        if self.xmx_mb < self.xms_mb {
            return Err(McError::InvalidJvmMemory(format!(
                "-Xmx ({} MB) cannot be smaller than -Xms ({} MB)",
                self.xmx_mb, self.xms_mb
            )));
        }
        let max_safe = Self::max_safe_xmx_mb(total_system_ram_mb);
        if max_safe < MIN_JVM_HEAP_MB {
            return Err(McError::InvalidJvmMemory(format!(
                "host RAM ({} MB) is too low to safely host a Minecraft Java server",
                total_system_ram_mb
            )));
        }
        if self.xmx_mb > max_safe {
            return Err(McError::InvalidJvmMemory(format!(
                "-Xmx ({} MB) exceeds safe laptop headroom limit ({} MB of {} MB total RAM)",
                self.xmx_mb, max_safe, total_system_ram_mb
            )));
        }
        Ok(())
    }

    /// Builds the full JVM argument list including selected GC preset flags and `-jar <jar> nogui`.
    pub fn build_args(&self, server_jar: &str, total_system_ram_mb: u64) -> Result<Vec<String>, McError> {
        self.validate(total_system_ram_mb)?;

        let mut args = vec![
            format!("-Xms{}M", self.xms_mb),
            format!("-Xmx{}M", self.xmx_mb),
        ];

        match self.preset {
            JvmPreset::Standard => {}
            JvmPreset::AikarG1Gc => {
                args.extend(
                    [
                        "-XX:+UseG1GC",
                        "-XX:+ParallelRefProcEnabled",
                        "-XX:MaxGCPauseMillis=200",
                        "-XX:+UnlockExperimentalVMOptions",
                        "-XX:+DisableExplicitGC",
                        "-XX:+AlwaysPreTouch",
                        "-XX:G1NewSizePercent=30",
                        "-XX:G1MaxNewSizePercent=40",
                        "-XX:G1HeapRegionSize=8M",
                        "-XX:G1ReservePercent=20",
                        "-XX:InitiatingHeapOccupancyPercent=15",
                        "-XX:SurvivorRatio=32",
                    ]
                    .into_iter()
                    .map(String::from),
                );
            }
            JvmPreset::Zgc => {
                args.extend(
                    ["-XX:+UseZGC", "-XX:+ZGenerational", "-XX:+AlwaysPreTouch"]
                        .into_iter()
                        .map(String::from),
                );
            }
        }

        args.extend(self.extra_args.clone());
        args.push("-jar".into());
        args.push(server_jar.into());
        args.push("nogui".into());
        Ok(args)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartDecision {
    RestartAfter(Duration),
    TrippedCircuitBreaker { crashes_in_window: usize },
}

/// Prevents infinite crash loops by capping restarts within a sliding time window
/// and applying exponential backoff between restart attempts.
#[derive(Debug, Clone)]
pub struct RestartGuard {
    max_restarts: usize,
    window: Duration,
    base_delay_secs: u64,
    max_delay_secs: u64,
    recent_crashes: VecDeque<Instant>,
}

impl RestartGuard {
    pub fn new(max_restarts: usize, window_secs: u64, base_delay_secs: u64, max_delay_secs: u64) -> Self {
        Self {
            max_restarts: max_restarts.max(1),
            window: Duration::from_secs(window_secs.max(10)),
            base_delay_secs: base_delay_secs.max(1),
            max_delay_secs: max_delay_secs.max(base_delay_secs.max(1)),
            recent_crashes: VecDeque::new(),
        }
    }

    pub fn record_crash(&mut self, now: Instant) -> RestartDecision {
        // Drop crashes older than sliding window
        while let Some(&front) = self.recent_crashes.front() {
            if now.duration_since(front) > self.window {
                self.recent_crashes.pop_front();
            } else {
                break;
            }
        }

        self.recent_crashes.push_back(now);
        let count = self.recent_crashes.len();

        if count > self.max_restarts {
            return RestartDecision::TrippedCircuitBreaker {
                crashes_in_window: count,
            };
        }

        let shift = (count.saturating_sub(1)).min(10) as u32;
        let delay = self
            .base_delay_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_secs);
        RestartDecision::RestartAfter(Duration::from_secs(delay))
    }

    pub fn reset(&mut self) {
        self.recent_crashes.clear();
    }
}
