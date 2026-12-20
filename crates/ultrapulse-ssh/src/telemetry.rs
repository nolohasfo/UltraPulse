use crate::error::SshError;
use serde::{Deserialize, Serialize};

/// Single compound POSIX command executed over SSH to gather CPU, RAM, Disk, and Network I/O
/// without installing any agent on the VPS.
pub const TELEMETRY_PROBE_CMD: &str = r#"
echo "===CPU==="; head -n 1 /proc/stat;
echo "===MEM==="; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo;
echo "===DISK==="; df -B1 / | tail -n 1;
echo "===NET==="; cat /proc/net/dev;
echo "===LOAD==="; cat /proc/loadavg
"#;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CpuJiffies {
    pub total: u64,
    pub idle: u64,
}

impl CpuJiffies {
    /// Computes CPU usage percentage (0.0..=100.0) between a previous and current `/proc/stat` sample.
    pub fn delta_percent(prev: CpuJiffies, curr: CpuJiffies) -> f64 {
        let total_diff = curr.total.saturating_sub(prev.total);
        let idle_diff = curr.idle.saturating_sub(prev.idle);
        if total_diff == 0 {
            return 0.0;
        }
        let busy = total_diff.saturating_sub(idle_diff);
        ((busy as f64) / (total_diff as f64)) * 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerTelemetry {
    pub cpu_jiffies: CpuJiffies,
    pub cpu_percent: f64,
    pub ram_total_bytes: u64,
    pub ram_used_bytes: u64,
    pub ram_percent: f64,
    pub disk_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_percent: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub load_1m: f64,
}

/// Parses the output of `TELEMETRY_PROBE_CMD`. Pass `prev_cpu` from the prior sample
/// to calculate accurate delta CPU usage.
pub fn parse_telemetry_output(
    raw: &str,
    prev_cpu: Option<CpuJiffies>,
) -> Result<ServerTelemetry, SshError> {
    let mut section = "";
    let mut cpu_jiffies = CpuJiffies::default();
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = 0u64;
    let mut disk_total = 0u64;
    let mut disk_used = 0u64;
    let mut net_rx = 0u64;
    let mut net_tx = 0u64;
    let mut load_1m = 0.0f64;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("===") && trimmed.ends_with("===") {
            section = trimmed;
            continue;
        }

        match section {
            "===CPU===" => {
                if trimmed.starts_with("cpu ") {
                    let nums: Vec<u64> = trimmed
                        .split_whitespace()
                        .skip(1)
                        .filter_map(|v| v.parse::<u64>().ok())
                        .collect();
                    if nums.len() >= 4 {
                        let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
                        let total: u64 = nums.iter().copied().sum();
                        cpu_jiffies = CpuJiffies { total, idle };
                    }
                }
            }
            "===MEM===" => {
                if let Some(rest) = trimmed.strip_prefix("MemTotal:") {
                    mem_total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = trimmed.strip_prefix("MemAvailable:") {
                    mem_avail_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                }
            }
            "===DISK===" => {
                // Format: Filesystem 1B-blocks Used Available Use% Mounted
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if cols.len() >= 4 {
                    disk_total = cols[1].parse::<u64>().unwrap_or(0);
                    disk_used = cols[2].parse::<u64>().unwrap_or(0);
                }
            }
            "===NET===" => {
                // Skip header lines; format: "eth0: rx_bytes ... (col 0) ... tx_bytes (col 8)"
                if let Some((iface, rest)) = trimmed.split_once(':') {
                    let iface_name = iface.trim();
                    if iface_name == "lo" {
                        continue;
                    }
                    let cols: Vec<u64> = rest
                        .split_whitespace()
                        .filter_map(|v| v.parse::<u64>().ok())
                        .collect();
                    if cols.len() >= 9 {
                        net_rx = net_rx.saturating_add(cols[0]);
                        net_tx = net_tx.saturating_add(cols[8]);
                    }
                }
            }
            "===LOAD===" => {
                load_1m = trimmed
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(0.0);
            }
            _ => {}
        }
    }

    if mem_total_kb == 0 && cpu_jiffies.total == 0 {
        return Err(SshError::TelemetryParse(
            "no valid /proc/stat or /proc/meminfo fields found".into(),
        ));
    }

    let ram_total_bytes = mem_total_kb.saturating_mul(1024);
    let ram_avail_bytes = mem_avail_kb.saturating_mul(1024);
    let ram_used_bytes = ram_total_bytes.saturating_sub(ram_avail_bytes);
    let ram_percent = if ram_total_bytes > 0 {
        (ram_used_bytes as f64 / ram_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let disk_percent = if disk_total > 0 {
        (disk_used as f64 / disk_total as f64) * 100.0
    } else {
        0.0
    };
    let cpu_percent = prev_cpu
        .map(|p| CpuJiffies::delta_percent(p, cpu_jiffies))
        .unwrap_or(0.0);

    Ok(ServerTelemetry {
        cpu_jiffies,
        cpu_percent,
        ram_total_bytes,
        ram_used_bytes,
        ram_percent,
        disk_total_bytes: disk_total,
        disk_used_bytes: disk_used,
        disk_percent,
        net_rx_bytes: net_rx,
        net_tx_bytes: net_tx,
        load_1m,
    })
}
