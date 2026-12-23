# SideScroll

> Ultra-smooth, lightweight Windows radial network & system HUD docked to your screen edge.

**Developed by:** Nilangshu Majhi  
**Company:** ISOAH Data Securities Pvt. Ltd.  
**Version:** `4.0.0`  
**Platform:** Windows 10 / Windows 11 (x64)

---

## Highlights

- **Ultra-lightweight native Rust** (`4.88 MB` binary, `46 MB` private RAM, **`0.033%` idle CPU**, `0` continuous child processes, only 3 Rust crates: `eframe`, `serde`, `serde_json`).
- **Smooth hover pop-out radial dial** with damped spring physics, rotating bezel ticks, radar sweep, curved RX/TX ribbon, live GPU-gradient area graphs, event marker ticks, and synthesized in-memory scroll sound effects.
- **No system tray icon** — clean taskbar/tray, dynamic click-through outside the HUD, multi-monitor & DPI-aware (`100%–200%`), survives reboot with optional crash-recovery watchdog.
- **20 toggleable read-only modules:** LAN IP (IPv4/IPv6), Public IP, Geo/ASN, VPN/TUN detector, Gateway, DNS, Traffic (RX/TX + per-NIC), Latency (multi-target + jitter + packet loss %), Listening Ports (`LAN` vs `LO` + PID/exe), Active Sockets, NIC/MAC (link speed + privacy mask), CPU/RAM, Subnet/ID, Wi-Fi Signal/Band/Channel, Dual UTC/Local Clock, Battery & Power Plan, Security Posture (Firewall + `hosts`), Session Data Meter, NVIDIA GPU/VRAM/Temp, and Disk Space.
- **5-Tab Settings & Offline Analyst Toolkit:** Leak Guard & Egress Guard alerts, searchable Port Explorer, ARP Neighbor Cache, DNS Speed Benchmark, On-Demand Hop Trace, 5 MB Speed Test, Flush DNS, HTTP Security Header Check, Dev/Agent Process Watcher (`opencode`, `node`, `bun`, `python`, `cargo`, `ollama`), Git Repo Status, UTC Evidence Logger, Diagnostic Report Export (`.md`/`.json`), plus **15 offline utilities** (CIDR, Epoch, SHA-256, SHA-512, Base64, Hex, Binary, Decimal, Unicode, ROT13, URL, Defang/Refang, DNS `A`/`PTR`, JWT, JSON).

---

## Download & Install

Grab the standalone installer from [`releases/SideScroll-Setup-v4.0.0.exe`](releases/SideScroll-Setup-v4.0.0.exe) (or attach it to a GitHub Release).

- Works **with or without Administrator rights**.
- Optional checkboxes: Desktop shortcut, Auto-start on sign-in, and Crash auto-restart watchdog (`SideScroll_Watchdog`).
- Uninstall anytime from **Windows Settings → Apps → Installed apps → SideScroll**.

### Silent Install
```powershell
.\SideScroll-Setup-v4.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS=desktopicon,autostart,watchdog
```

---

## Global Hotkeys

| Hotkey | Action |
|---|---|
| `Ctrl + Alt + M` | Toggle Privacy Mask (IPs, MACs, SSID) |
| `Ctrl + Alt + H` | Hide / Show overlay |
| `Ctrl + Alt + P` | Pin / Unpin radial wheel open |
| `Ctrl + Alt + T` | Cycle color theme |
| `Ctrl + Alt + L` | Toggle Ghost Lock (click-through) |

---

## Build From Source

Prerequisites:
- Rust (`x86_64-pc-windows-gnu`) with MinGW-W64 `gcc` & `windres`
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`ISCC.exe`) for building the installer

```powershell
# Build release binary (embeds icon & Windows VERSIONINFO via build.rs)
cargo build --release

# Build installer (outputs dist\SideScroll-Setup-v4.0.0.exe)
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" "installer\SideScroll.iss"
```

---

## Documentation

See [`DOCUMENTATION.md`](DOCUMENTATION.md) for the full architecture diagram, Win32 API table, DPI/performance design, benchmarks, module reference, and troubleshooting guide.

---

*Copyright © 2026 ISOAH Data Securities Pvt. Ltd. — Developed by Nilangshu Majhi.*
