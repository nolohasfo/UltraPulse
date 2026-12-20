use crate::error::TunnelError;
use crate::protocol::constant_time_eq;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Instant;

/// Parsed IPv4 or IPv6 CIDR block (e.g., `192.168.1.0/24`, `10.0.0.5/32`, `::1/128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrBlock {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrBlock {
    pub fn parse(raw: &str) -> Result<Self, TunnelError> {
        let s = raw.trim();
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip = IpAddr::from_str(ip_part.trim())
                .map_err(|_| TunnelError::InvalidCidr(raw.to_string()))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| TunnelError::InvalidCidr(raw.to_string()))?;
            let max_bits = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_bits {
                return Err(TunnelError::InvalidCidr(raw.to_string()));
            }
            Ok(Self {
                network: ip,
                prefix_len: prefix,
            })
        } else {
            let ip = IpAddr::from_str(s).map_err(|_| TunnelError::InvalidCidr(raw.to_string()))?;
            let max_bits = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                network: ip,
                prefix_len: max_bits,
            })
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(target) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(target) & mask)
            }
            _ => false,
        }
    }
}

/// Resolves the effective client IP with trusted-proxy awareness.
///
/// Only parses `X-Forwarded-For` if `peer_ip` belongs to `trusted_proxies`.
/// If `peer_ip` is NOT a trusted proxy, any client-supplied `X-Forwarded-For` is ignored
/// to prevent IP allowlist / rate-limit spoofing.
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    x_forwarded_for: Option<&str>,
    trusted_proxies: &[CidrBlock],
) -> IpAddr {
    let peer_is_trusted = trusted_proxies.iter().any(|cidr| cidr.contains(peer_ip));
    if !peer_is_trusted {
        return peer_ip;
    }

    if let Some(xff) = x_forwarded_for {
        // Walk XFF right-to-left skipping trusted hops to find the real untrusted client IP
        let hops: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|part| IpAddr::from_str(part.trim()).ok())
            .collect();
        for hop in hops.into_iter().rev() {
            if !trusted_proxies.iter().any(|c| c.contains(hop)) {
                return hop;
            }
        }
    }
    peer_ip
}

#[derive(Debug, Clone, Default)]
pub struct IpAllowlist {
    allowed: Vec<CidrBlock>,
}

impl IpAllowlist {
    pub fn from_cidrs(cidrs: &[String]) -> Result<Self, TunnelError> {
        let mut allowed = Vec::with_capacity(cidrs.len());
        for c in cidrs {
            allowed.push(CidrBlock::parse(c)?);
        }
        Ok(Self { allowed })
    }

    pub fn check(&self, client_ip: IpAddr) -> Result<(), TunnelError> {
        if self.allowed.is_empty() {
            return Ok(());
        }
        if self.allowed.iter().any(|c| c.contains(client_ip)) {
            Ok(())
        } else {
            Err(TunnelError::IpNotAllowed(client_ip.to_string()))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuthRule {
    pub username: String,
    pub password: String,
}

impl BasicAuthRule {
    /// Verifies an HTTP `Authorization` header value (`Basic <base64(user:pass)>`) in constant time.
    pub fn verify_header(&self, auth_header: Option<&str>) -> Result<(), TunnelError> {
        let Some(hdr) = auth_header else {
            return Err(TunnelError::Unauthorized);
        };
        let Some(b64_part) = hdr.trim().strip_prefix("Basic ") else {
            return Err(TunnelError::Unauthorized);
        };
        let expected = B64.encode(format!("{}:{}", self.username, self.password));
        if constant_time_eq(b64_part.trim().as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(TunnelError::Unauthorized)
        }
    }
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Bounded per-IP token bucket rate limiter.
pub struct TokenBucketRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_tracked_ips: usize,
    buckets: HashMap<IpAddr, Bucket>,
}

impl TokenBucketRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity: capacity.max(1.0),
            refill_per_sec: refill_per_sec.max(0.1),
            max_tracked_ips: 4096,
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> Result<(), TunnelError> {
        if self.buckets.len() >= self.max_tracked_ips && !self.buckets.contains_key(&ip) {
            // Evict stale full buckets to keep memory bounded
            self.buckets
                .retain(|_, b| now.duration_since(b.last_refill).as_secs() < 120);
            if self.buckets.len() >= self.max_tracked_ips {
                self.buckets.clear();
            }
        }

        let entry = self.buckets.entry(ip).or_insert(Bucket {
            tokens: self.capacity,
            last_refill: now,
        });

        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        entry.last_refill = now;

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            Err(TunnelError::RateLimited(ip.to_string()))
        }
    }
}

#[allow(dead_code)]
fn _assert_ip_types(_v4: Ipv4Addr, _v6: Ipv6Addr) {}
