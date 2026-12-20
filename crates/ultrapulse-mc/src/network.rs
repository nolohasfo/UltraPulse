use crate::config::ServerProperties;
use serde::{Deserialize, Serialize};
use ultrapulse_tunnel::{TunnelMode, TunnelProfile};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureAdvisory {
    pub severity: String, // "HIGH" | "WARN" | "INFO"
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinecraftTunnelBinding {
    pub profile: TunnelProfile,
    pub advisories: Vec<ExposureAdvisory>,
}

/// Creates a 1-click `TunnelMode::RawTcp` binding for a local Minecraft Java server
/// (default port `25565`) along with mandatory security, NAT/CGNAT, and fair-use advisories.
pub fn build_minecraft_tunnel_binding(
    server_id: &str,
    server_name: &str,
    props: &ServerProperties,
    relay_addr: String,
    allowlist_cidrs: Vec<String>,
) -> MinecraftTunnelBinding {
    let port = props.server_port();
    let mut advisories = Vec::new();

    advisories.push(ExposureAdvisory {
        severity: "WARN".into(),
        title: format!("Public TCP Exposure (Port {})", port),
        detail: "Exposing your local Minecraft port through a relay makes it reachable outside your LAN. Share the join address only with trusted friends.".into(),
    });

    if !props.is_whitelist_enabled() {
        advisories.push(ExposureAdvisory {
            severity: "HIGH".into(),
            title: "Whitelist Is Disabled (white-list=false)".into(),
            detail: "Enable white-list=true in server.properties and add your friends to whitelist.json to block random griefers/scanners.".into(),
        });
    }

    if !props.is_online_mode() {
        advisories.push(ExposureAdvisory {
            severity: "HIGH".into(),
            title: "Offline Mode Detected (online-mode=false)".into(),
            detail: "Account verification is off; anyone can impersonate an operator username. Strongly recommend IP allowlist or auth plugin.".into(),
        });
    }

    advisories.push(ExposureAdvisory {
        severity: "INFO".into(),
        title: "Latency, NAT/CGNAT & Laptop Fair Use".into(),
        detail: "Relay tunneling bypasses CGNAT without router port-forwarding, but adds RTT to your relay VPS. For same-home LAN, direct LAN/UPnP has lower latency. Monitor laptop thermals & comply with Minecraft EULA.".into(),
    });

    let profile = TunnelProfile {
        id: format!("mc-{}", server_id),
        name: format!("Minecraft: {}", server_name),
        relay_addr,
        local_target: format!("127.0.0.1:{}", port),
        mode: TunnelMode::RawTcp,
        allowlist_cidrs,
        trusted_proxy_cidrs: vec![],
        basic_auth: None,
        rate_limit_rps: Some(15.0),
    };

    MinecraftTunnelBinding {
        profile,
        advisories,
    }
}
