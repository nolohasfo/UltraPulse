<div align="center">

# ⚡ UltraPulse

### Ultra-Lightweight Native Rust All-in-One Developer Super App

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-E11D48?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/nolohasfo/UltraPulse/releases)
[![Engine](https://img.shields.io/badge/100%25%20Native-Rust%20%2B%20egui-0E1117?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tests](https://img.shields.io/badge/Workspace%20Tests-23%2F23%20Passing-10B981?style=for-the-badge)](#architecture)
[![Release](https://img.shields.io/github/v/release/nolohasfo/UltraPulse?style=for-the-badge&color=E11D48)](https://github.com/nolohasfo/UltraPulse/releases/latest)

*Zero Electron. Zero WebView bloat. Instant startup and low idle memory — uniting an **API Client & Load Tester**, **SSH/SFTP & VPS Telemetry**, **Multi-Engine Database Studio**, **Self-Hosted Web/TCP Tunnel**, and **Minecraft Java Server Manager** in one Tactical Slate & Crimson native desktop binary.*

[Download Latest Release](https://github.com/nolohasfo/UltraPulse/releases/latest) · [Modules](#-5-core-modules) · [Security Guardrails](#-security--safety-guardrails) · [Build from Source](#-build-from-source)

</div>

---

## 🔥 5 Core Modules

| # | Module | Capabilities |
| :-: | :--- | :--- |
| **1** | **🚀 Offline API Client & Load Tester** | HTTP/1.1, HTTP/2, REST, GraphQL & WebSocket inspector separated from a high-throughput Tokio worker pool (`MAX_CONCURRENCY_CAP = 2048`). Real-time RPS plotting, O(1)-memory **Bounded Latency Histogram** (`p50`, `p95`, `p99`), cycle-safe `{{var}}` & `{{secret://}}` interpolation, and **Redacted YAML Export**. |
| **2** | **🖥️ SSH, SFTP & Multi-VPS Panel** | Pure-Rust async SSH/SFTP (`russh 0.49` + `russh-sftp 2.1` + `vte 0.15`) — zero OpenSSL headaches on Windows. Verified `known_hosts.toml` (**TOFU / Strict** MITM protection), bounded ANSI scrollback, agentless Linux VPS telemetry (`/proc/stat`, `/proc/meminfo`, `df`, `/proc/net/dev`), and parallel multi-server command broadcast. |
| **3** | **🗄️ Ultra-Fast Database Studio** | Async multi-engine support for **PostgreSQL, MySQL/MariaDB, SQLite, and Redis** (`sqlx` + `redis`). Native Windows `OPEN FILE` / `OPEN .SQL` dialogs, virtualized `TableBuilder` grid with row inspector drawer, built-in pagination, query timeout/cancellation, **parameterized inline `UPDATE`** (blocked on tables without a Primary Key), Redis `SCAN` (never `KEYS *`), and streaming CSV/JSON/SQL `BufWriter` exports. |
| **4** | **🌐 Self-Hosted Web & TCP Tunnel** | Zero vendor lock-in ngrok-style reverse tunnel with a standalone **`ultrapulse-relay`** edge binary (~852 KB). Mandatory constant-time token handshake, 256 KiB frame cap, exponential reconnect backoff, strict separation of **`RawTcp`** pass-through vs **`Http`** inspector (auto-redacting `Authorization`/`Cookie`/`X-Api-Key`), 1-click **Replay Request**, CIDR IP allowlist with trusted-proxy `X-Forwarded-For` protection, Basic Auth, and per-IP token-bucket rate limiting. |
| **5** | **⛏️ Local Minecraft Java Manager** | Local JVM lifecycle supervisor with **Aikar's G1GC** & **Generational ZGC** presets, laptop RAM headroom guardrails (`-Xmx` cap), crash-loop **Circuit Breaker** with backoff, strictly separated **Graceful `stop`** vs **Force Kill** (chunk corruption protection), path-traversal-proof `server.properties`/`whitelist.json`/`ops.json` editor, atomic world ZIP backups, live player/log parser, and 1-click **`RawTcp` (25565)** tunnel binding with automatic **Exposure Advisories**. |

---

## 🛡️ Security & Safety Guardrails

- **Local-First & Git-Friendly:** Collections, server lists, and DB profiles are stored in human-readable YAML/TOML/JSON using atomic `temp file + sync_all + rename` writes so crashes never corrupt configs.
- **Encrypted Local Vault:** Secrets are referenced via `secret://<key>` and encrypted at rest using **Argon2id** + **ChaCha20-Poly1305 AEAD** in `.ultrapulse.vault.json` (auto-gitignored). UI inputs for passwords/tokens are transient and immediately zeroized (`zeroize`).
- **Non-Blocking Architecture:** Dedicated multi-threaded Tokio worker pool communicates with the `egui` render loop via bounded `mpsc` channels and `Arc<RwLock<AppSnapshot>>` — keeping the UI smooth even under heavy load tests or large queries.

---

## 🚀 Quick Start

1. Download **`UltraPulse.exe`** from the [**Latest Release**](https://github.com/nolohasfo/UltraPulse/releases/latest).
2. Run **`UltraPulse.exe`** directly — zero external runtime or installer required.
3. *(Optional — Self-Hosted Tunnel Relay)* Deploy **`ultrapulse-relay.exe`** (or compile for Linux) on your own VPS:
   ```bash
   ultrapulse-relay --control 0.0.0.0:7000 --public 0.0.0.0:8080 --token YOUR_SECRET_TOKEN
   ```

---

## 📁 Architecture

```text
UltraPulse/
├── Cargo.toml                  # 7-crate Rust Cargo Workspace
└── crates/
    ├── ultrapulse-core/        # Atomic YAML/TOML/JSON store, Argon2id+ChaCha20 vault, SecretRef redaction
    ├── ultrapulse-api/         # HTTP/WS inspector, LoadTestEngine & O(1) BoundedLatencyHistogram
    ├── ultrapulse-ssh/         # russh + russh-sftp, TOFU/Strict known_hosts, vte terminal, VPS telemetry
    ├── ultrapulse-db/          # sqlx (PG/MySQL/SQLite), Redis SCAN, safe inline UPDATE, streaming export
    ├── ultrapulse-tunnel/      # Framed relay protocol, CIDR/rate-limit guardrails, HTTP inspector + relay bin
    ├── ultrapulse-mc/          # JVM headroom guardrails, RestartGuard, atomic ZIP backup, RawTcp binding
    └── ultrapulse-ui/          # Native eframe/egui Tactical Slate & Crimson desktop shell
```

---

## 🛠️ Build from Source

### Prerequisites
- [Rust Toolchain (`rustup`)](https://rustup.rs/) + MSVC C++ Build Tools (on Windows)

### Run Tests & Build Release Binaries
```powershell
git clone https://github.com/nolohasfo/UltraPulse.git
cd UltraPulse
cargo test --workspace
cargo build --release --bin ultrapulse --bin ultrapulse-relay
```

Binaries are output to `target/release/ultrapulse.exe` and `target/release/ultrapulse-relay.exe`.

---

## ⚠️ Fair Use & Licensing

- **Load Tester:** Only target APIs and infrastructure you own or have explicit authorization to test.
- **Minecraft Server Manager:** UltraPulse does not bundle any Mojang/Microsoft server binaries; you must supply your own server JAR and accept the [Minecraft EULA](https://aka.ms/MinecraftEULA).
