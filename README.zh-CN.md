# RustKVM

[English](README.md) | **简体中文**

[![Rust Edition 2024](https://img.shields.io/badge/Rust-Edition_2024-orange?logo=rust)](https://www.rust-lang.org/)
[![零第三方依赖](https://img.shields.io/badge/第三方_Crate-0-brightgreen)](#工程亮点)
[![支持平台](https://img.shields.io/badge/Platform-Windows_x64_%7C_Android_ARM64-0078D6?logo=windows)](#快速上手)
[![开源协议: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![最新版本](https://img.shields.io/github/v/release/FrozenKY/rust-kvm?label=Release)](https://github.com/FrozenKY/rust-kvm/releases)

> **零第三方 Crate 依赖、纯 Rust 原生手写的超低延迟 Windows 软件 KVM、硬件加速远程画面串流、多机广域网中枢与 Android 伴侣端。**

RustKVM 让你用一套台式机键盘鼠标，无缝掌控多台 Windows 笔记本与 Android 手机/平板——支持局域网直连、WireGuard VPN 与加密公网穿透，桌面端全部静态编译为**单个独立 EXE**，不依赖任何第三方 Rust Crate 或 VC++ 运行库。

---

## 工程亮点

| 维度 | 指标 |
| :--- | :--- |
| **纯 Rust 源码规模** | **90,100+ 行**（37 个 `.rs` 模块，涵盖 Windows 端与 Android ARM64 JNI 核心） |
| **外部 Rust Crate 依赖** | **`0` 个**（主程序与 Android JNI 核心的 `[dependencies]` 均完全为空） |
| **Android 客户端与 ADB 代理** | **7,700+ 行**原生精简 Java + ARM64 Rust 加密核心（`cdylib`） |
| **硬件视频管线** | DXGI 桌面抓取 → HLSL 计算着色器（`BGRA → NV12`）→ NVENC / Media Foundation H.264 硬件编解码 |
| **自动化单元测试** | **203+ 项单元测试全绿通过**（桌面端 201 项 + Android 核心 2 项，含实机 1080p/4K GPU 编解码与安全边界校验） |
| **成品交付形态** | 单个独立静态 `rust-kvm.exe`（`+crt-static`，绿色免安装） |

---

## 系统架构概览

```mermaid
flowchart LR
    subgraph Host["Windows 主控端（桌面中枢）"]
        UI["原生 Win32 / WebView2 / Direct2D 控制台"]
        INPUT["底层键鼠钩子 + 多屏边缘防误触"]
        CAPTURE["DXGI 桌面抓取 + HLSL BGRA→NV12"]
        ENC["NVENC / Media Foundation H.264 + WASAPI 音频"]
        HUB["多机连接中枢 + TLS/WSS + DDNS + WoL"]
    end

    subgraph Transport["加密多路径传输"]
        UDP["UDP 快通道（21 字节 MAC 认证鼠标包）"]
        TCP["TCP 控制通道 + 双向剪贴板 + 文件传输"]
        WAN["TLS + WSS 加密隧道（LAN / WireGuard / 公网 WAN）"]
    end

    subgraph Peers["互联设备"]
        LAPTOP["Windows 笔记本端（支持多本接入与反向控制）"]
        ANDROID["Android 伴侣 App（ARM64 RustCore JNI）"]
        PHONE["手机无线投屏与桌面反控（App / 免装无线 ADB）"]
    end

    INPUT --> UDP --> LAPTOP
    HUB <--> TCP <--> LAPTOP
    CAPTURE --> ENC --> WAN
    HUB <--> WAN <--> ANDROID
    HUB <--> WAN <--> PHONE
    UI --- HUB
```

---

## 核心功能

### 1. 无界软件 KVM（台式机 ↔ 多台笔记本）
- **双通道极速低延迟**：高频鼠标移动走 21 字节 MAC 认证的 UDP 快通道并内置突发合并；状态切换、按键、双向剪贴板与文件传输走可靠的加密 TCP 通道。
- **不规则多显示器外边缘识别**：精准支持 L 型排布与混合 DPI 多屏外边缘触边，支持「仅主屏幕边缘触发」选项。
- **相对鼠标模式**：支持 3D 游戏与专业软件所需的原始相对位移增量。
- **防卡死安全机制**：断连或触发紧急快捷键时自动归还主控权并释放被控端全部按下按键。
- **双向剪贴板与文件拖拽传输**：无缝同步文本剪贴板，支持跨机拖拽暂存传输文件。

### 2. 硬件加速远程串流与音频回环
- **全 GPU 零拷贝管线**：通过 DXGI Desktop Duplication 抓屏，使用自研 HLSL 计算着色器（`cs_bgra_to_nv12.hlsl`）直接在显卡端完成 BGRA → NV12 转换。
- **原生 NVENC & Media Foundation H.264**：纯 Rust 手写 COM / Win32 FFI 直调 NVIDIA NVENC（`nvenc.rs`）、NVML（`nvml.rs`）与 Windows Media Foundation 硬件编解码器（`hw_enc.rs`、`hw_dec.rs`、`mf.rs`）。
- **低延迟系统音频**：原生 WASAPI 回环抓取与实时传输（`audio.rs`）。
- **远程隐私黑屏**：支持硬件/软件隐私幕布（`privacy.rs`），远程控屏时隐藏本地物理屏幕画面。

### 3. 多设备广域网中枢、DDNS 与远程唤醒
- **局域网自动发现与多线路竞速**：局域网内免填 IP 自动发现，公网环境下自动并行竞速 LAN / WireGuard VPN / 公网 DDNS 线路。
- **内置 DDNS 更新器**：支持 DuckDNS（`*.duckdns.org`）与 dynv6（`*.dynv6.net`），全链路强制经由 HTTPS 探测公网 IPv4 并严格过滤私网、CGNAT、IETF 特殊保留段、RFC 5737 文档段及 Clash/Mihomo Fake-IP（`198.18.0.0/15`）。
- **网络唤醒（WoL / WoWLAN）**：本地自动学习并保存被控端 MAC 地址至 `rust-kvm.ini`，支持界面与命令行一键远程开机。

### 4. Android 原生伴侣端 & 桌面无线控手机
- **手机/平板远程操控电脑**：原生 Android 客户端（`android/app`）内嵌 ARM64 RustCore（`android/rust-core`）负责 HMAC-SHA256 认证与协议解析，配合硬件 MediaCodec 解码与 Windows 快捷栏实现顺滑远控。
- **电脑大屏投屏并反控手机**：内置手机视窗（`phone.rs`、`phone_viewer.rs`、`android/adb-agent`），支持通过配套 App 或「免装 App 无线调试 ADB」直接投屏与键鼠操控 Android 手机。
- **精致原生体验**：中英文一键实时切换（`i18n.rs`）、系统托盘后台驻留、内置截屏（`snip.rs`）、可选本地离线语音输入助手（`asr.rs`）及一键放行 Windows 防火墙。

---

## 安全与隐私默认策略

本项目公开发布版本已彻底剥离所有个人地址、真实设备 MAC 与硬编码凭据，并采用默认拒绝（Fail-Closed）安全策略：

- **零内置默认地址**：LAN / WireGuard / WAN 地址默认全部留空，由用户在运行期自行配置。
- **移动门户默认关闭 + 强制拒绝弱密钥**：远程移动 HTTPS/WSS 门户首次默认关闭（`mobile_enabled = false`），且当配对密钥为空或仍为公开占位值（`change-me-before-use`）时，门户会直接**拒绝绑定端口与鉴权**，直到用户配置自定义强密钥。
- **双向 HMAC-SHA256 挑战认证与加密**：纯 Rust 手写 SHA-256、双向 HMAC-SHA256 质询认证（服务端与 Android ARM64 `RustCore` 双向互验密钥证明）、AES-256-GCM / TLS 加密传输及认证前并发连接上限保护。*（注：自签证书模式下通过双向 HMAC-SHA256 共享强密钥防冒充，显式证书指纹固定列入后续安全增强路线图。）*
- **凭据与运行期配置位置说明**：
  - Windows 端配置、学习到的 MAC 与运行状态保存在程序同目录 `rust-kvm.ini`（已在 `.gitignore` 忽略），自签证书文件（`*.pfx`/`*.cer`/`*.key`/`*.pem`）保存在本地证书目录且同样被忽略；
  - Android 端默认**不勾选**「记住密钥」与「打开自动连接」，仅在用户手动勾选后保存在应用私有 `SharedPreferences`；
  - Android APK 签名使用本地 `.keystore`（已忽略），构建脚本通过环境变量 `$env:RUSTKVM_KEYSTORE_PASS` 传递密码，不出现在子进程命令行中。

---

## 快速上手

### 方式一：直接下载预编译单文件（推荐）
1. 前往 [Releases](https://github.com/FrozenKY/rust-kvm/releases) 页面下载 `RustKVM-v0.41.0-windows-x64.exe`（可对照 `SHA256SUMS.txt` 校验哈希，并按需重命名为 `rust-kvm.exe`）。
2. 将这一个 `.exe` 复制到**台式机（主控端）**与**笔记本（被控端）**，绿色免安装。
3. **台式机双击运行**：
   - 选择 **主控端（Host / Server）**；
   - 将配对密钥修改为自定义强密钥（替换 `change-me-before-use`）；
   - 选择笔记本所在的屏幕触边方向（左 / 右 / 上 / 下），首次运行可点击 **一键放行防火墙**，然后点击 **启动服务**。
4. **笔记本双击运行**：
   - 选择 **被控端（Client）**；
   - 填写台式机局域网 IP（或留空启用局域网自动发现），填入完全一致的**配对密钥**；
   - 点击 **启动服务**，认证通过后将台式机鼠标滑出设定屏幕边缘即可无缝操控笔记本！

### 主控端全局快捷键
| 快捷键 | 功能 |
| :--- | :--- |
| `ScrollLock` 或 `Ctrl + Alt + F12` | 一键在主控端与被控端之间切换焦控权 |
| `Ctrl + Alt + Q` | 紧急强制将键鼠焦点切回台式机 |

### 无界面命令行模式（CLI）
```powershell
# 主控端（台式机共享键鼠；省略 --secret 时自动读取 rust-kvm.ini 已保存密钥）
.\rust-kvm.exe server --edge right --port 24810 --secret "your-strong-secret"

# 被控端（笔记本接收控制；省略 --server 即启用局域网自动发现）
.\rust-kvm.exe client --server 192.168.1.100 --port 24810 --secret "your-strong-secret"

# 独立启动手机 HTTPS/WSS 远控门户（必须使用非占位的自定义强密钥）
.\rust-kvm.exe mobile --port 24812 --secret "your-strong-secret"

# 远程唤醒笔记本（省略参数时自动读取本地 rust-kvm.ini 保存的 MAC/IP）
.\rust-kvm.exe wake 02-00-5E-10-00-01 --ip 192.168.1.101
```

---

## 从源码编译

### 环境要求
- Windows 10/11 x64
- Rust 工具链（**Edition 2024 / `rustc 1.88+`**，`x86_64-pc-windows-msvc`）

### 编译与测试 Windows 桌面端
```powershell
# 运行全部 201+ 项桌面端单元测试（支持 NVIDIA/MF 的设备会同步执行 1080p/4K 硬件编解码验证）
cargo test

# 编译静态单文件 Release 版本
cargo build --release
# 产物位置：target\release\rust-kvm.exe
```

### 编译 Android JNI 核心与伴侣 APK（可选）
前置条件：JDK 11+（`JAVA_HOME`）、Android SDK Platform 35 与 Build-Tools 35.0.0（`ANDROID_HOME`），以及已安装目标 `rustup target add aarch64-linux-android`。

```powershell
# 运行 Android ARM64 RustCore 单元测试
cargo test --manifest-path android\rust-core\Cargo.toml

# 构建签名 APK（首次初始化本地签名密钥库需附加 -InitKeystore）
$env:JAVA_HOME = "C:\Path\To\Jdk"
$env:ANDROID_HOME = "C:\Path\To\Android\Sdk"
$env:RUSTKVM_KEYSTORE_PASS = "your-keystore-password"
.\android\build-apk.ps1 -OutDir .\dist -InitKeystore
```

> **CI 工作流说明**：仓库已在 [`docs/ci-workflow-template.yml`](docs/ci-workflow-template.yml) 中附带开箱即用的 GitHub Actions Windows 构建测试模板，可按需复制到 `.github/workflows/ci.yml` 启用自动构建。

---

## 演进路线：Grok 与 AI 跨设备协同

RustKVM 打通了 Windows 桌面、多台笔记本与 Android 手机的原生底层输入输出与画面管线，天然适合作为 AI 跨设备智能协同的底座：

- **Grok Vision 跨屏视觉理解**：结合内置截屏与 DXGI 画面管线，经隐私过滤后调用 Grok 多模态接口完成跨电脑/手机界面的智能分析与问答。
- **自然语言跨设备编排**：结合本地语音助手（`asr.rs`）与 Grok 工具调用，用一句话完成焦点切换、远程唤醒、剪贴板改写与跨端文件投送。
- **智能剪贴板流水线**：在 Windows 与 Android 间复制文本或截图时，自动触发翻译、代码重构或 OCR 摘要。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
