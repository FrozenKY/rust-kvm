# RustKVM

**English** | [简体中文](README.zh-CN.md)

[![Rust Edition 2024](https://img.shields.io/badge/Rust-Edition_2024-orange?logo=rust)](https://www.rust-lang.org/)
[![Zero Dependencies](https://img.shields.io/badge/External_Crates-0-brightgreen)](#engineering-highlights)
[![Platform](https://img.shields.io/badge/Platform-Windows_x64_%7C_Android_ARM64-0078D6?logo=windows)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/FrozenKY/rust-kvm?label=Release)](https://github.com/FrozenKY/rust-kvm/releases)

> **Zero-dependency, ultra-low-latency native Windows Software KVM, hardware-accelerated remote display, multi-device WAN hub, and Android companion — written from scratch in pure Rust.**

RustKVM turns one desktop keyboard and mouse into a unified control plane across Windows desktops, multiple laptops, and Android phones/tablets — over LAN, WireGuard VPN, or encrypted public WAN — packaged as a **single statically linked Windows executable** with **zero third-party Rust crates**.

---

## Engineering Highlights

| Metric | Value |
| :--- | :--- |
| **Pure Rust Codebase** | **90,100+ lines** across 37 `.rs` modules (Windows Host/Client + ARM64 Android JNI core) |
| **Third-Party Rust Crates** | **`0`** (`[dependencies]` is completely empty in both `Cargo.toml` manifests) |
| **Android Companion & ADB Agent** | **7,700+ lines** of zero-bloat Java + compiled ARM64 Rust crypto core (`cdylib`) |
| **Video Pipeline** | Direct DXGI Desktop Duplication → HLSL Compute Shader (`BGRA → NV12`) → NVENC / Media Foundation H.264 |
| **Automated Test Suite** | **203+ unit tests passing** (201 desktop + 2 Android core, including GPU 1080p/4K H.264 encode/decode & security policy tests) |
| **Distribution** | Single self-contained `rust-kvm.exe` (`+crt-static`, no VC++ redistributable required) |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Host["Windows Host (Desktop Hub)"]
        UI["Native Win32 / WebView2 / Direct2D Console"]
        INPUT["Low-Level Mouse/Keyboard Hooks + Edge Barrier"]
        CAPTURE["DXGI Desktop Duplication + HLSL BGRA→NV12"]
        ENC["NVENC / Media Foundation H.264 + WASAPI Audio"]
        HUB["Multi-Device Session Hub + TLS/WSS + DDNS + WoL"]
    end

    subgraph Transport["Encrypted Multi-Path Transport"]
        UDP["UDP Fast-Path (21-Byte MAC Input Frames)"]
        TCP["TCP Control + Clipboard + File Transfer"]
        WAN["TLS + WSS Tunnel (LAN / WireGuard / Public WAN)"]
    end

    subgraph Peers["Connected Devices"]
        LAPTOP["Windows Laptop Clients (Multi-Laptop & Reverse Control)"]
        ANDROID["Android Companion App (ARM64 RustCore JNI)"]
        PHONE["Android Phone Mirroring & Control (App / Wi-Fi ADB)"]
    end

    INPUT --> UDP --> LAPTOP
    HUB <--> TCP <--> LAPTOP
    CAPTURE --> ENC --> WAN
    HUB <--> WAN <--> ANDROID
    HUB <--> WAN <--> PHONE
    UI --- HUB
```

---

## Core Capabilities

### 1. Seamless Software KVM (Host ↔ Laptops)
- **Dual-Channel Low-Latency Input**: High-frequency mouse movement travels over compact 21-byte MAC-authenticated UDP datagrams with burst coalescing, while state transitions, keyboard events, clipboard sync, and file transfers use reliable encrypted TCP.
- **Irregular Multi-Monitor Edge Geometry**: Accurate outer-edge detection for L-shaped and mixed-DPI multi-monitor setups, with optional `--primary` mode to trigger only on the primary display edge.
- **Relative Mouse Mode**: Supports raw relative mouse deltas for 3D applications and games.
- **Fail-Safe Recovery**: Automatically releases all pressed modifier/key states and returns control to the host on disconnect or emergency hotkey.
- **Bidirectional Clipboard & Drag-and-Drop Files**: Synchronizes clipboard text and stages file payloads directly across connected machines.

### 2. Hardware-Accelerated Remote Display & Audio
- **Zero-Copy GPU Capture & Conversion**: Captures frames via DXGI Desktop Duplication and runs a custom compiled HLSL compute shader (`cs_bgra_to_nv12.hlsl`) to convert BGRA directly to NV12 on the GPU.
- **Hardware H.264 Encoding & Decoding**: Integrates directly with NVIDIA NVENC (`nvenc.rs`), NVML telemetry (`nvml.rs`), and Windows Media Foundation MFT (`hw_enc.rs`, `hw_dec.rs`, `mf.rs`) via raw COM/Win32 FFI — zero external bindings crates.
- **Low-Latency Audio**: Streams desktop audio via native WASAPI loopback (`audio.rs`).
- **Privacy Curtain**: Hardware/software privacy blackout (`privacy.rs`) hides the remote physical display during remote sessions.

### 3. Multi-Device WAN Hub, DDNS & Wake-on-LAN
- **LAN Auto-Discovery & Smart Route Racing**: Discovers peers automatically on LAN and races configured LAN / WireGuard VPN / Public WAN endpoints seamlessly.
- **Built-in DDNS Updater**: Native HTTPS client (`ddns.rs`) supporting DuckDNS (`*.duckdns.org`) and dynv6 (`*.dynv6.net`) with HTTPS-only direct IPv4 probing and strict public IPv4 validation (rejecting RFC 1918 private ranges, CGNAT, IETF special-purpose ranges, RFC 5737 test ranges, and Clash/Mihomo Fake-IP `198.18.0.0/15`).
- **Wake-on-LAN / WoWLAN**: Auto-learns peer MAC addresses locally into `rust-kvm.ini` and wakes sleeping laptops from the GUI or CLI.

### 4. Native Android Companion & Wireless Phone Control
- **Control PC from Android**: Native Android client (`android/app`) backed by an ARM64 Rust JNI core (`android/rust-core`) providing HMAC-SHA256 authentication, hardware MediaCodec decoding, touch/trackpad control, and Windows shortcut strips.
- **Mirror & Control Android on Desktop**: Built-in phone viewer (`phone.rs`, `phone_viewer.rs`, `android/adb-agent`) mirrors and controls Android phones over Wi-Fi/ADB — including an app-free wireless debugging fallback.
- **Native Desktop Shell**: Live English/Chinese UI switching (`i18n.rs`), custom titlebar, system tray service, screenshot snipping (`snip.rs`), optional local ASR voice helper (`asr.rs`), and one-click Windows Firewall setup.

---

## Security & Privacy Defaults

RustKVM is designed to ship **clean with zero embedded private endpoints, real hardware MACs, or pre-shared secrets**:

- **No Default Private Endpoints**: LAN, WireGuard, and WAN fields ship completely empty; users configure their own addresses at runtime.
- **Fail-Closed Mobile Portal & Secret Rotation**: The remote Mobile HTTPS/WSS portal ships **disabled by default** (`mobile_enabled = false`) and **refuses to bind or authenticate** if the pairing secret is blank or left at a public placeholder (`change-me-before-use`). Configure a strong custom shared secret before enabling remote access.
- **Mutual Challenge-Response Authentication & Encryption**: Hand-rolled pure-Rust SHA-256, mutual HMAC-SHA256 challenge-response authentication (`auth.rs` + Android ARM64 `RustCore` verifying the server's `server_mac`), AES-256-GCM / TLS transport (`crypto.rs`, `tls.rs`), and bounded pre-auth concurrency. *(Note: self-signed TLS mode relies on the mutual HMAC-SHA256 shared-secret proof; explicit certificate fingerprint pinning is on the roadmap.)*
- **Credential & Runtime Storage**:
  - Windows settings, learned LAN MACs, and local runtime state are stored next to the executable in `rust-kvm.ini` (gitignored); TLS self-signed certs stay in the local certificate directory (`*.pfx`/`*.cer`/`*.key`/`*.pem` are gitignored).
  - Android preferences default to **not** saving the secret (`Save Secret` unchecked by default); when opted in, it is stored in app-private `SharedPreferences`.
  - Android APK release signing uses your own local `.keystore` (gitignored) with password supplied via `$env:RUSTKVM_KEYSTORE_PASS` (never passed on subprocess command lines).

---

## Quick Start

### Option A: Pre-built Windows Binary (Recommended)
1. Download `RustKVM-v0.41.0-windows-x64.exe` from the [Releases](https://github.com/FrozenKY/rust-kvm/releases) page (verify its checksum against `SHA256SUMS.txt`, and optionally rename it to `rust-kvm.exe`).
2. Copy the single `.exe` to both your **Host (Desktop)** and **Client (Laptop)** — no installer or runtime dependencies needed.
3. **On the Host (Desktop)**:
   - Double-click the executable and choose **Host / Server**.
   - Set a strong **Pairing Secret** (replace `change-me-before-use`).
   - Select the screen edge where your laptop sits (`Left / Right / Top / Bottom`).
   - Optionally click **Allow Firewall** once, then click **Start Service**.
4. **On the Client (Laptop)**:
   - Double-click the executable and choose **Client**.
   - Enter the Host LAN IP (or leave blank for LAN auto-discovery) and enter the exact same **Pairing Secret**.
   - Click **Start Service** — once connected, slide your cursor across the configured screen edge to seamlessly control the laptop.

### Host Hotkeys
| Shortcut | Action |
| :--- | :--- |
| `ScrollLock` or `Ctrl + Alt + F12` | Toggle keyboard/mouse focus between Host and Client |
| `Ctrl + Alt + Q` | Emergency force-return control to Host |

### Headless CLI Mode
```powershell
# Host (Desktop sharing input; omits --secret to reuse saved rust-kvm.ini secret)
.\rust-kvm.exe server --edge right --port 24810 --secret "your-strong-secret"

# Client (Laptop receiving input; omit --server for LAN discovery)
.\rust-kvm.exe client --server 192.168.1.100 --port 24810 --secret "your-strong-secret"

# Standalone Mobile HTTPS/WSS Portal (requires a non-placeholder strong secret)
.\rust-kvm.exe mobile --port 24812 --secret "your-strong-secret"

# Wake a sleeping client (or omit MAC/IP to use locally saved values in rust-kvm.ini)
.\rust-kvm.exe wake 02-00-5E-10-00-01 --ip 192.168.1.101
```

---

## Building from Source

### Prerequisites
- Windows 10/11 x64
- Rust toolchain (**Edition 2024 / `rustc 1.88+`**, `x86_64-pc-windows-msvc`)

### Build & Test Windows Binary
```powershell
# Run desktop unit tests (201+ tests, including GPU H.264 pipeline checks where supported)
cargo test

# Build optimized single-file static release binary
cargo build --release
# Output: target\release\rust-kvm.exe
```

### Build Android JNI Core & Companion APK (Optional)
Prerequisites: JDK 11+ (`JAVA_HOME`), Android SDK Platform 35 + Build-Tools 35.0.0 (`ANDROID_HOME`), and `rustup target add aarch64-linux-android`.

```powershell
# Run ARM64 Rust JNI core unit tests
cargo test --manifest-path android\rust-core\Cargo.toml

# Build signed Android APK (pass -InitKeystore once on first setup to create a local keystore)
$env:JAVA_HOME = "C:\Path\To\Jdk"
$env:ANDROID_HOME = "C:\Path\To\Android\Sdk"
$env:RUSTKVM_KEYSTORE_PASS = "your-keystore-password"
.\android\build-apk.ps1 -OutDir .\dist -InitKeystore
```

> **CI Note**: A ready-to-use GitHub Actions Windows build & test workflow is provided in [`docs/ci-workflow-template.yml`](docs/ci-workflow-template.yml).

---

## Repository Structure

```text
rust-kvm/
├── Cargo.toml                  # Zero-dependency Windows binary manifest
├── build.rs                    # Windows icon/manifest resource embedding
├── src/
│   ├── main.rs                 # Entry point (native GUI & headless CLI)
│   ├── server.rs / client.rs   # Multi-device KVM host, client & reverse-control engines
│   ├── desktop_hub.rs          # Multi-device WAN hub & session routing
│   ├── protocol.rs / events.rs # Wire protocol, UDP fast-path & input event framing
│   ├── auth.rs / crypto.rs / tls.rs # Zero-dep SHA-256, HMAC, AES-GCM & TLS
│   ├── dxgi.rs / nvenc.rs / nvml.rs / hw_enc.rs / hw_dec.rs / mf.rs # GPU capture & H.264
│   ├── cs_bgra_to_nv12.hlsl    # GPU compute shader for NV12 color conversion
│   ├── audio.rs / privacy.rs / snip.rs / transfer.rs / wol.rs / ddns.rs / asr.rs
│   ├── mobile.rs / phone.rs / phone_viewer.rs # Android companion & wireless phone mirroring
│   ├── gui.rs / viewer.rs / d2d.rs / webview2.rs / titlebar.rs / win32.rs / screen.rs
│   └── ui_bright.html / mobile_ui.html # Embedded responsive web consoles
├── android/
│   ├── rust-core/              # Zero-dependency ARM64 Rust JNI crypto/protocol core
│   ├── app/                    # Native Android companion client
│   ├── adb-agent/              # On-device ADB screen/input relay agent
│   └── build-apk.ps1           # Parameterized Android build script (env-based signing)
├── deploy.ps1                  # Optional parameterized local/SSH deployment helper
└── docs/
    └── ci-workflow-template.yml
```

---

## Roadmap: Grok & AI-Assisted Cross-Device Workflows

RustKVM's unified, zero-dependency control plane across Windows desktops, laptops, and Android devices is a natural foundation for AI-assisted cross-device workflows:

- **Grok Vision Screen Context**: Feed privacy-filtered viewport snapshots (`snip.rs` / DXGI frames) into Grok multimodal APIs to summarize or act across desktop and phone screens.
- **Natural-Language Cross-Device Commands**: Translate voice/text intents (via built-in `asr.rs` + Grok tool-calling) into safe KVM focus switches, clipboard transforms, and Wake-on-LAN routines.
- **AI Clipboard & Snipping Pipelines**: Instant translation, code refactoring, and OCR extraction when copying text or snipping regions between Windows and Android.

---

## License

Licensed under the [MIT License](LICENSE).
