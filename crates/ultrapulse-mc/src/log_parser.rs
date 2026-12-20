use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};

pub const DEFAULT_MAX_LOG_LINES: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum McLogEvent {
    ServerReady { startup_secs: String },
    PlayerJoined(String),
    PlayerLeft(String),
    CrashReport(String),
    Stopping,
    Normal,
}

/// Parses a single Minecraft Java server stdout/stderr line for lifecycle & player events.
pub fn parse_mc_log_line(line: &str) -> McLogEvent {
    // Strip standard prefix like "[21:30:12] [Server thread/INFO]: "
    let msg = line
        .split_once("]: ")
        .map(|(_, rest)| rest.trim())
        .unwrap_or_else(|| line.trim());

    if let Some(rest) = msg.strip_prefix("Done (") {
        if let Some((secs, _)) = rest.split_once("s)!") {
            return McLogEvent::ServerReady {
                startup_secs: secs.to_string(),
            };
        }
    }

    if let Some(player) = msg.strip_suffix(" joined the game") {
        let name = player.trim();
        if !name.is_empty() && !name.contains(' ') {
            return McLogEvent::PlayerJoined(name.to_string());
        }
    }

    if let Some(player) = msg.strip_suffix(" left the game") {
        let name = player.trim();
        if !name.is_empty() && !name.contains(' ') {
            return McLogEvent::PlayerLeft(name.to_string());
        }
    }

    if let Some(path) = msg.strip_prefix("This crash report has been saved to:") {
        return McLogEvent::CrashReport(path.trim().to_string());
    }

    if msg == "Stopping the server" || msg == "Stopping server" {
        return McLogEvent::Stopping;
    }

    McLogEvent::Normal
}

#[derive(Debug, Clone)]
pub struct McConsoleState {
    max_lines: usize,
    pub lines: VecDeque<String>,
    pub online_players: BTreeSet<String>,
    pub is_ready: bool,
    pub last_crash_report: Option<String>,
}

impl McConsoleState {
    pub fn new(max_lines: usize) -> Self {
        Self {
            max_lines: max_lines.max(10),
            lines: VecDeque::with_capacity(max_lines.min(512)),
            online_players: BTreeSet::new(),
            is_ready: false,
            last_crash_report: None,
        }
    }

    pub fn ingest_line(&mut self, line: String) -> McLogEvent {
        let ev = parse_mc_log_line(&line);
        match &ev {
            McLogEvent::ServerReady { .. } => self.is_ready = true,
            McLogEvent::PlayerJoined(p) => {
                self.online_players.insert(p.clone());
            }
            McLogEvent::PlayerLeft(p) => {
                self.online_players.remove(p);
            }
            McLogEvent::CrashReport(path) => {
                self.last_crash_report = Some(path.clone());
            }
            McLogEvent::Stopping => {
                self.is_ready = false;
                self.online_players.clear();
            }
            McLogEvent::Normal => {}
        }

        if self.lines.len() >= self.max_lines {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        ev
    }
}
