<img width="1672" height="941" alt="image" src="https://github.com/user-attachments/assets/518845ac-8299-4bc2-8bbb-c27c7dbe6341" />


# 🚀 SIDESCROLL v4.0.0 — YOUR SYSTEM. AT A GLANCE.

### ⚡ A New Perspective on Desktop Monitoring.

Meet **SideScroll** — a futuristic, ultra-lightweight, hardware-accelerated Windows desktop HUD, engineered with **🦀 Rust** to bring your entire system and network intelligence into one beautifully designed interface.

Forget opening multiple monitoring applications. Forget cluttered dashboards. Forget unnecessary windows.

**One glance. Complete awareness. Zero distractions.**

> 🖥️ **Your Desktop. Your Network. Your System. All in One Place.**

---

## 🌌 ✨ WHAT IS SIDESCROLL?

SideScroll is not just another system monitor.

It's an interactive desktop overlay that sits elegantly along the **right or left center edge of your screen**, giving you instant access to live system and network telemetry.

### 🎯 Two States. One Seamless Experience.

**🔹 IDLE MODE — Minimal. Elegant. Informative.**

- 🪟 Sleek frosted-glass horizontal information panel.
- 📊 Live gradient-filled performance graph.
- 🌐 Selected network and system metrics.
- 🔴 Real-time status indicators.
- 🛡️ Optional privacy indicators.
- ✨ Whisper-thin glowing edge mode.

**🔹 HOVER MODE — Your System Comes Alive.**

- 🎛️ Futuristic half-round radial monitoring wheel.
- 📡 Animated radar sweep and rotating bezel.
- 🌊 Curved real-time RX/TX waveform ribbon.
- 🌐 Pinned LAN IP & Public IP information.
- 📈 Interactive Hero Card with live graphs.
- 🔊 Synthesized tactile interface sound effects.

🖱️ **Smart Click-Through:** Mouse interactions pass through to the applications underneath, keeping your workflow uninterrupted.

🚫 No unnecessary system tray icon. Just an elegant interface and five global keyboard shortcuts.

---

# 🌐 20 POWERFUL MONITORING MODULES

Your entire desktop telemetry ecosystem, organized into 20 independently configurable modules.

| 🔧 Module | ⚡ What It Monitors |
|---|---|
| 🌐 LAN IP | IPv4, IPv6, CIDR & Adapter |
| 🌍 Public IP | External IP, ASN & History |
| 📍 GEO / ASN | City, Country, ISP & Organization |
| 🛡️ VPN / TUN | VPN & Tunnel Detection |
| 🚪 Gateway | Default Gateway & RTT |
| 📡 DNS | Active DNS & Provider |
| 📊 Traffic | Live RX/TX & Dual Graphs |
| ⚡ Latency | RTT, Jitter & Packet Loss |
| 🔌 Listen Ports | TCP Ports, PID & Process |
| 🔗 Sockets | TCP States & Remote Peers |
| 💻 NIC / MAC | Adapter, Link Speed & MAC |
| 🧠 Sys Load | CPU, RAM & Uptime |
| 🆔 Subnet / ID | Hostname, CIDR & Architecture |
| 📶 Wi-Fi | Signal, Band, Channel & SSID |
| 🕒 UTC / Local | Live Clock & Unix Timestamp |
| 🔋 Power | Battery, Charging & Power Plan |
| 🔐 Sec Posture | Firewall & Security Indicators |
| 📦 Data Meter | Session RX/TX Consumption |
| 🎮 GPU / Temp | NVIDIA GPU, VRAM & Temperature |
| 💾 Disk Space | Storage Across Connected Drives |

**20 modules. One interface. Complete visibility.**

---

# 🎨 CUSTOMIZATION WITHOUT LIMITS

Make SideScroll look and behave exactly how you want.

### 🎛️ Five Dedicated Settings & Toolkit Tabs

**01. 🧩 MOD — Your Monitoring, Your Rules**
- Enable or disable individual modules.
- All / Net / Min configuration presets.
- Per-NIC selection.
- Default module selection.

**02. 🎨 STYLE — Make It Yours**
- 4 visual profiles: Full, Debug, Stream & Min.
- 5 built-in themes:
  - 🔵 Cyber Cyan
  - 🟢 Matrix Emerald
  - 🔴 Crimson Ops
  - 🟠 Amber Grid
  - 🟣 Frost Violet
- Custom HEX accent colors.
- Left / Right docking.
- Multi-monitor support.
- Adjustable scale, position and glass opacity.
- Fullscreen auto-hide.
- OBS / Zoom / Teams privacy masking.
- Ghost Lock and Whisper-thin edge mode.

**03. 🚨 ALERTS — Stay Informed**
- IP / VPN / DNS change detection.
- New TCP listening-port alerts.
- USB and drive attachment notifications.
- Startup registry entry monitoring.
- Bandwidth spike alerts.
- Expected Egress IP / ASN / Country guard.
- Process-finish watcher.
- ERROR / WARN log watcher.
- Persistent event logging.
- Custom ping targets.

**04. 🧰 TOOLS — Your Analyst Toolkit**
- 15 built-in offline analyst and developer utilities.
- Optional in-memory clipboard ring.
- Local data processing.

**05. ⚙️ OPS — Advanced Operations**
- Service Watchlist.
- TLS certificate expiry monitoring.
- DNS speed benchmark.
- On-demand hop tracing.
- Listening Port Explorer.
- Download speed testing.
- DNS cache flushing.
- HTTP security header inspection.
- ARP cache inspection.
- Developer / Agent process monitoring.
- Top 5 RAM processes.
- UTC evidence logging.
- Diagnostic report export.
- Quick Scratchpad.

---

# 🧰 BUILT-IN ANALYST & DEVELOPER TOOLKIT

Why install multiple small utilities when you can have them in one desktop application?

### 🔐 Cryptography & Encoding
- SHA-256
- SHA-512
- Base64 / Base64URL
- Hexadecimal
- Binary
- Decimal
- Unicode Escape
- ROT13
- URL Encoding / Decoding

### 🌐 Network & Security Utilities
- CIDR Subnet Calculator.
- DNS A / PTR Lookup.
- Defang / Refang.
- Offline JWT Inspector.

### 📄 Developer Utilities
- Epoch ↔ UTC / Local Converter.
- JSON Beautifier / Minifier.

🔒 **Privacy First:** Offline codec and analysis operations run locally. JWT inspection does not transmit tokens to external services.

---

# ⌨️ FIVE GLOBAL HOTKEYS. INSTANT CONTROL.

Control your HUD without interrupting your workflow.

| ⌨️ Keyboard Shortcut | 🚀 Action |
|---|---|
| `CTRL + ALT + M` | 🛡️ Toggle Privacy Mask |
| `CTRL + ALT + H` | 👁️ Hide / Show HUD |
| `CTRL + ALT + P` | 📌 Pin / Unpin Wheel |
| `CTRL + ALT + T` | 🎨 Cycle Color Theme |
| `CTRL + ALT + L` | 👻 Toggle Ghost Lock |

Powered by native Windows `RegisterHotKey` integration.

---

# 🦀 POWERED BY RUST. BUILT FOR PERFORMANCE.

SideScroll is engineered using **Rust 1.100.1 (Edition 2021)** with a deliberately minimal dependency footprint.

### ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| 🦀 Rust | Core application |
| 🎨 eframe 0.31 | Desktop framework |
| 🖌️ egui / glow | GPU-accelerated UI |
| 📦 serde | Serialization |
| 📄 serde_json | JSON processing |
| 🪟 Native Win32 APIs | System integration |
| 📀 Inno Setup 6 | Windows installer |

### 🚫 No Heavy Runtime Frameworks

- ❌ No Electron.
- ❌ No Chromium.
- ❌ No embedded Python interpreter.
- ❌ No .NET runtime.
- ❌ No OpenSSL dependency.

Instead, SideScroll communicates directly with native Windows system libraries through minimal Rust FFI bindings.

**Lightweight architecture. Native integration. Performance-focused engineering.**

---

# ⚡ PERFORMANCE THAT SPEAKS FOR ITSELF

We didn't just focus on the appearance. We engineered the internals too.

📊 **Measured on Windows 11 x64 — 1920 × 1080 @ 144 Hz, 12 logical CPU cores.**

| 📈 Performance Metric | 🏆 v4.0 |
|---|---:|
| 📦 Executable Size | **4.88 MB** |
| 📀 Installer Size | **3.84 MB** |
| 🧠 Private RAM | **46.0 MB** |
| 💻 Working Set | **94.7–102.7 MB** |
| ⚡ Idle CPU | **~0.033%** |
| 🧵 Application Threads | **23** |
| 🔄 Continuous Child Processes | **0** |

### 🚀 Adaptive Rendering Engine

| Operating State | Frame Rate |
|---|---:|
| 💤 Collapsed & Idle | ~4 FPS |
| 🌙 Expanded & Resting | ~30 FPS |
| ⚡ Active Animation | Up to 144 FPS |

Additional engineering highlights:

- 🎯 Cursor-edge wakeup targeting less than 16 ms.
- 🧠 Versioned `Arc<TelemetrySnapshot>`.
- 📡 Event-driven network monitoring.
- 🖥️ Dynamic DPI scaling.
- 🖥️ Multi-monitor discovery.
- 🎨 Vector-based rendering.
- 🌊 Spring-based animation physics.
- 🔋 Adaptive idle rendering.

**Performance isn't an afterthought. It's part of the architecture.**

---

# 🔊 A TOUCH OF PERSONALITY — SYNTHESIZED AUDIO

SideScroll includes its own lightweight audio engine.

No external WAV or MP3 assets required.

🎵 Five synthesized interface sounds:

- ⚡ Cyber Tick
- ⚙️ Mech Ratchet
- 🖱️ Soft Click
- ✨ Pop Open
- ✅ Copy OK

Generated directly in memory using 44.1 kHz, 16-bit mono PCM and played asynchronously through the native Windows audio API.

---

# 🛡️ RELIABILITY, PRIVACY & CONTROL

Designed to provide system visibility while keeping the user in control.

- 🔒 Optional IP / MAC / SSID privacy masking.
- 📁 Local configuration storage.
- 📝 Optional persistent event logging.
- 🧯 Crash logging and panic recovery.
- 🔄 Optional watchdog-based restart.
- 🚀 Optional startup integration.
- 🔧 Configuration migration from older NetDialHUD installations.
- 🧹 Clean uninstallation support.

Most system telemetry is collected locally through Windows APIs. Network-dependent functions perform their respective network operations when needed.

---

# 💻 SYSTEM REQUIREMENTS

| Requirement | Specification |
|---|---|
| 🪟 OS | Windows 10 / Windows 11 |
| 🏗️ Architecture | x86-64 |
| 🎮 Platform | Windows Desktop |
| 📦 Installer | Inno Setup |
| 🦀 Language | Rust |

### 📥 DOWNLOAD & INSTALL

**Installer:** `SideScroll-Setup-v4.0.0.exe`

**Size:** 3.84 MB

1. Download the installer from the release assets.
2. Launch the installer.
3. Select your installation preferences.
4. Install SideScroll.
5. Move your cursor to the configured screen edge.
6. Enjoy your new desktop monitoring experience!

✨ Supports per-user installation without requiring administrator privileges.

Optional installation components:
- 🖥️ Desktop Shortcut
- 🚀 Auto-start on Sign-in
- 🔄 Crash Watchdog

---

# 🔧 BUILD FROM SOURCE

Want to explore the internals or contribute?

### Prerequisites
- Rust toolchain.
- `x86_64-pc-windows-gnu`.
- MinGW-W64 GCC and windres.
- Inno Setup 6 for installer packaging.

### Build the application

```powershell
cargo build --release
```

### Build the installer

```powershell
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" "installer\SideScroll.iss"
```

---

# ⚠️ IMPORTANT RELEASE INFORMATION

- The current executable and installer are unsigned. Windows SmartScreen may display a warning on first launch.
- NVIDIA GPU telemetry requires compatible NVIDIA drivers and `nvidia-smi`.
- GPU monitoring runs only while the wheel is expanded.
- Some features require network connectivity.
- This release targets 64-bit Windows 10 and Windows 11.

---

# 🌟 BUILT FOR PEOPLE WHO LOVE CONTROL.

Whether you're a:

👨‍💻 Developer  
🛡️ Cybersecurity Enthusiast  
🌐 Network Engineer  
🖥️ System Administrator  
⚙️ IT Professional  
🎮 Power User  

SideScroll gives you a new way to stay connected with your system.

No unnecessary clutter. No complicated dashboards. Just the information that matters, when it matters.

---

# ❤️ SUPPORT SIDESCROLL

Open-source projects grow with their communities.

If you like what we're building:

⭐ **STAR** the repository to support development.

🐛 **REPORT** bugs and unexpected behaviour.

💡 **SUGGEST** new features and improvements.

🤝 **CONTRIBUTE** code, ideas and documentation.

📢 **SHARE** SideScroll with your developer community.

Every star, issue, contribution and suggestion makes a difference.

---

<div align="center">

# 🩷 SIDESCROLL

### YOUR SYSTEM. AT A GLANCE.

**🦀 WRITTEN IN RUST • ⚡ ENGINEERED FOR PERFORMANCE • 🖥️ BUILT FOR YOUR DESKTOP**

### 🚀 MONITOR SMARTER. WORK FASTER.

**Developed by Nilangshu Majhi**

**ISOAH Data Securities Pvt. Ltd.**

*SideScroll v4.0.0 — The At-a-Glance Desktop Experience.*

</div>
