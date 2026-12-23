# SideScroll v4.0.0 — Complete Technical Documentation

| Field | Details |
|---|---|
| **Software Name** | SideScroll |
| **Version** | `4.0.0.0` |
| **Developed By** | Nilangshu Majhi |
| **Company / Publisher** | ISOAH Data Securities Pvt. Ltd. |
| **Platform** | Windows 10 / Windows 11 (x64) |
| **Installer** | `SideScroll-Setup-v4.0.0.exe` (`3.84 MB`) |
| **Installed Binary** | `%LOCALAPPDATA%\Programs\SideScroll\SideScroll.exe` (`4.88 MB`) |
| **Config Directory** | `%APPDATA%\SideScroll\config.json` |
| **License / Scope** | Read-only local system & network diagnostics + offline utilities |

---

## 1. What Is SideScroll?

**SideScroll** is an ultra-smooth, hardware-accelerated, lightweight Windows desktop overlay (HUD) docked flush to the **right center** (or left center) edge of your monitor.

- **When idle (collapsed):** Displays a sleek frosted obsidian horizontal glass box showing your chosen live module(s) (e.g., `LAN IP`, `PUBLIC IP`, `LATENCY`, `TRAFFIC`, `GPU`, `NIC/MAC`, etc.) alongside a **real-time GPU gradient filled area graph**, live status LED, optional camera/mic privacy dots, and optional engagement scope banner. It can also shrink to a whisper-thin glowing edge strip.
- **On hover:** Smoothly slides/fades open into a **half-round radial scroll wheel** with rotating bezel ticks, radar sweep, curved RX/TX waveform ribbon, pinned `LAN IP` & `PUBLIC IP` hub, quick action icons, **Hero Card** with full-width live graph, and **synthesized tactile scroll sound effects**.
- **Outside the HUD:** All mouse clicks pass cleanly straight through to whatever app, browser, editor, or game sits underneath.
- **No tray icon:** Intentionally leaves your Windows taskbar/system tray clean — controlled via right-click/gear on the HUD or 5 zero-CPU global hotkeys.

---

## 2. Languages, Compilers & Technology Stack

SideScroll uses **zero heavy runtime frameworks** (no Electron, no Chromium, no .NET runtime, no Python interpreter, no OpenSSL) and **only 3 direct Rust crates**.

### Core Toolchain
| Component | Version / Tool | Purpose |
|---|---|---|
| **Language** | **Rust** (`1.100.1`, Edition 2021) | Memory-safe, zero-GC native machine code |
| **Target Triple** | `x86_64-pc-windows-gnu` | Standalone native 64-bit Windows executable |
| **C / Resource Toolchain** | MinGW-W64 `gcc` (`16.2.0`) & `windres` | Links native import libs + embeds `.ico` and `VERSIONINFO` |
| **GUI / Vector Renderer** | `eframe 0.31` / `egui` / `glow` | Hardware-accelerated OpenGL vector canvas, fonts & widgets |
| **Serialization** | `serde 1.0` + `serde_json 1.0` | Persistent JSON config, reports, offline JSON formatter & JWT parser |
| **Installer Compiler** | Inno Setup `6.7.3` | LZMA2-compressed x64 Windows installer & uninstaller |

### Direct Native Windows APIs (No Extra Crates!)
Instead of pulling in bloated wrappers or spawning external command-line loops, SideScroll calls Windows DLLs directly via minimal `extern "system"` FFI bindings in `src/win_native.rs`:

| Windows DLL | Key APIs Used | What It Powers |
|---|---|---|
| `user32.dll` | `GetCursorPos`, `FindWindowW`, `GetWindowLongPtrW`, `SetWindowLongPtrW`, `SetWindowPos`, `EnumDisplayMonitors`, `GetForegroundWindow`, `GetWindowRect`, `RegisterHotKey`, `GetMessageW`, `GetClipboardSequenceNumber`, `OpenClipboard`, `GetClipboardData` | Hover wakeup, dynamic click-through (`WS_EX_TRANSPARENT`), multi-monitor docking, fullscreen check, 0% CPU global hotkeys, opt-in in-RAM clipboard ring |
| `kernel32.dll` | `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `GetTimeZoneInformation`, `GetComputerNameW`, `GetTickCount64`, `GetLogicalDrives`, `GetDiskFreeSpaceExW`, `OpenProcess`, `QueryFullProcessImageNameW`, `CreateToolhelp32Snapshot`, `Process32FirstW/NextW` | Live CPU %, RAM, battery/charge rate, timezone offset, hostname, uptime, USB/drive attach detection, disk free space, PID → `.exe` name cache, Top 5 RAM & dev-agent watcher |
| `iphlpapi.dll` | `GetIfTable2`, `FreeMibTable`, `GetExtendedTcpTable`, `GetIpNetTable`, `NotifyAddrChange` | Exact 64-bit RX/TX bytes & link speed (Mbps), per-NIC filtering, local TCP listening ports (`LAN` vs `LO`) & socket states, read-only ARP neighbor table, **0% CPU kernel event** for instant IP/VPN/adapter changes |
| `winhttp.dll` | `WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpQueryHeaders`, `WinHttpQueryOption`, `WinHttpReadData` | Native Windows TLS/proxy HTTPS for Public IP, Geo/ASN, Watchlist (`https://` & local `http://`), HTTP security headers, and 5 MB download speed test |
| `crypt32.dll` | `CertFreeCertificateContext` | Reads server TLS certificate `NotAfter` expiry days on Watchlist endpoints |
| `advapi32.dll` | `RegOpenKeyExW`, `RegEnumKeyExW`, `RegEnumValueW`, `RegQueryValueExW` | Startup `HKCU`/`HKLM Run` watcher & Windows camera/microphone active indicator (`CapabilityAccessManager`) |
| `psapi.dll` | `GetProcessMemoryInfo` | Per-process working-set RAM MB for Top 5 RAM & dev-agent processes |
| `winmm.dll` | `PlaySoundW` (`SND_MEMORY \| SND_ASYNC`) | Instant zero-dependency playback of in-memory synthesized WAV sound effects |

### Optional On-Demand / Low-Frequency System Commands
Every command runs hidden (`CREATE_NO_WINDOW = 0x08000000`) so no black console window ever flashes:
- `ipconfig /all` — **event-driven only** (startup + `NotifyAddrChange` / routed IP change), never polled in a loop.
- `netsh wlan show interfaces` — every 15s when expanded (or on network change) for Wi-Fi signal %, band, channel & SSID.
- `netsh advfirewall show allprofiles state` — startup + every 120s for Firewall posture summary.
- `powercfg /getactivescheme` — startup + every 90s for active Windows power plan.
- `nvidia-smi` — every 3s **only when expanded** for NVIDIA GPU load %, VRAM & temperature.
- `git -C <repo> status --porcelain=v1 -b` — every 10s **only if** a `Git Dir` path is configured.
- `tracert -d -h 12 -w 400 <target>` — **only when** user clicks `Ops → Trace`.
- `ipconfig /flushdns` — **only when** user clicks `Ops → Flush DNS`.

---

## 3. System Architecture

```mermaid
flowchart LR
    subgraph OS["Windows Kernel & Hardware"]
        NET["NotifyAddrChange / GetIfTable2 / GetExtendedTcpTable / GetIpNetTable"]
        SYS["CPU / RAM / Battery / Disk / Registry / Toolhelp32"]
        HTTP["WinHTTP HTTPS/HTTP & TLS Certs"]
        HK["RegisterHotKey (Ctrl+Alt+M/H/P/T/L)"]
        CUR["GetCursorPos (60 Hz)"]
    end

    subgraph BG["Background Threads (Zero-Blocker Design)"]
        T1["Event Watcher (0% CPU idle)"]
        T2["Fast Telemetry Loop (500ms live / 2s idle)"]
        T3["Multi-Target RTT + Jitter + Loss"]
        T4["Public IP + Geo/ASN + Leak Guard"]
        T5["Watchlist Probe (30s / on-demand)"]
        T6["Hotkey Message Loop (0% CPU)"]
        T7["Cursor Edge Watcher (<0.005% CPU)"]
    end

    STORE["Versioned Arc<TelemetrySnapshot><br/>(Zero-clone UI reads)"]
    UI["eframe / egui / glow Render Loop<br/>(4 FPS idle -> 30 FPS rest -> 144 FPS anim)"]
    AUD["In-Memory WAV Synthesizer<br/>(PlaySoundW async)"]

    NET --> T1
    NET --> T2
    SYS --> T2
    NET --> T3
    HTTP --> T4
    HTTP --> T5
    T1 -->|Wake Condvar| T2
    T1 -->|Wake Condvar| T4
    T2 --> STORE
    T3 --> STORE
    T4 --> STORE
    T5 --> STORE
    STORE -->|1 integer compare/frame| UI
    HK --> UI
    CUR -->|Instant wake <16ms| UI
    UI --> AUD
```

---

## 4. How It Looks & Runs Great for Everyone

### A. Crisp on Any Monitor & DPI Scaling (`100%`, `125%`, `150%`, `200%`, Multi-Monitor)
1. **Logical-to-physical DPI awareness:** Every frame reads `ctx.pixels_per_point()` from `winit`/`egui` and multiplies logical HUD dimensions (`900 × 720`) cleanly into exact physical pixels when calling `SetWindowPos` and hit-testing global cursor coordinates.
2. **Dynamic multi-monitor discovery:** Calls `EnumDisplayMonitors` at startup and re-checks every `10 seconds`. If someone plugs in or unplugs a second display, changes resolution, or switches laptops/docks, SideScroll snaps cleanly onto a valid visible monitor edge without ever getting stranded offscreen.
3. **User Scale & Position sliders:** Works identically on 1080p, 1440p, 4K, ultrawide, and vertical monitors — drag the inner hub up/down or use `Scale (0.8×–1.22×)` + `V-Pos` + `Dock (Right / Left)` + `Display #N`.
4. **Vector rendering everywhere:** Every arc, tick mark, icon (gear, refresh, copy, eye, pin), pill, glow, and filled area graph is drawn mathematically via `egui::Painter` / `egui::Mesh` — razor-sharp at every DPI with zero blurry bitmaps.

### B. Ultra-Smooth Motion & Zero UI Overlap
- **Damped harmonic spring physics** (`stiffness = 290, damping = 26`) for hover pop-out and wheel rotation with momentum, friction, and magnetic detent snapping.
- **Mutually-exclusive crossfade:**
  - `expand <= 0.25` draws **only** the collapsed horizontal readout box.
  - `expand > 0.25` draws **only** the full-size radial wheel + Hero Card, sliding smoothly in from the screen edge with cubic easing (`ease_out_cubic`).
  - Result: **zero overlapping text, zero squashed pills, zero visual glitches** at any frame!
- **Real-time GPU vertex-gradient area graphs (`egui::Mesh`):** Vertical color fade, faint reference line, live peak label, glowing white endpoint dot, and **scrolling event marker ticks** (red = IP/VPN change, amber = new listening port, secondary = traffic spike).
- **Zero-clone versioned `Arc<TelemetrySnapshot>`:** UI checks a single `u64` version counter per frame instead of copying strings/vectors at 144 Hz.

### C. Why Idle Resource Usage Is Near Zero
1. **Adaptive frame pacing:**
   - **Collapsed idle:** sleeps at **`~4 FPS` (`250 ms`)** with an explicit hard anti-spin guard (so even if OpenGL/WGL skips vsync after monitor sleep or GPU driver reset, CPU stays tiny!).
   - **Hover wakeup:** a tiny `60 Hz` `GetCursorPos` watcher wakes the UI in **`<16 ms`** the instant your mouse touches the right-center box.
   - **Animating / Scrolling:** blasts straight to full **144 FPS** (VSync).
   - **Expanded resting:** calm **`~30 FPS` (`33 ms`)** for the radar sweep.
2. **No `ShowWindow(SW_HIDE)` bug:** Earlier builds called `ShowWindow(SW_HIDE)` during fullscreen auto-hide, which broke `winit`/WGL vsync and spun the UI thread at ~65% of 1 core (`33,335s` overnight!). SideScroll v4.0 **never hides the WGL surface via `SW_HIDE`** — when paused, it simply skips rendering, enforces `WS_EX_TRANSPARENT`, and sleeps cleanly. That single fix cut idle CPU from **~65% of 1 core down to `0.033%` (a ~2,000× reduction!)**.
3. **Reusable buffers & event-driven collectors:** `TcpScanner` reuses one pre-allocated `Vec<u8>` buffer + 15s PID-name cache; `NotifyAddrChange` blocks at `0.00%` CPU; `RegisterHotKey` blocks at `0.00%` CPU; `GetClipboardSequenceNumber` is a single integer call.

### D. Synthesized Audio Engine (`src/audio.rs`)
No `.wav`/`.mp3` asset files and no heavy audio library! At startup, SideScroll synthesizes 5 crisp 44.1 kHz 16-bit mono PCM WAV buffers directly in RAM and plays them asynchronously via Win32 `PlaySoundW`:
- **Cyber Tick** — shimmering descending harmonic detent tick
- **Mech Ratchet** — machined rotary click with LFSR micro-noise transient
- **Soft Click** — muted Apple-Watch-like tactile pip
- **Pop Open** — silky rising two-tone hover chime
- **Copy OK** — crisp double-harmonic confirmation chime

### E. Built-In Pure-Rust Offline Utilities (`src/tools.rs`)
100% local, zero network calls, zero external crates:
- **CIDR Subnet Calculator** (network, mask, first/last usable, broadcast, host count)
- **Epoch ↔ UTC / Local Converter** (auto-detects seconds vs milliseconds + delta vs now)
- **SHA-256 & SHA-512** (FIPS 180-4 implemented from scratch)
- **Base64 / Base64URL** encode & decode
- **Hex**, **Binary (8-bit)**, **Decimal**, **Unicode Escape (`\uXXXX`)**, **URL**, and **ROT13** encode/decode
- **Defang / Refang** (`https://example.com` ↔ `hxxps://example[.]com`, `1.2.3.4` ↔ `1[.]2[.]3[.]4`)
- **Offline JWT Inspector** (decodes header, pretty payload & `exp` countdown — never transmits tokens)
- **JSON Beautify / Minify**
- **On-Demand DNS / rDNS Lookup** (raw UDP RFC 1035 `A` / `PTR` query to `1.1.1.1:53`)

### F. Reliability, Auto-Restart & Reboot Persistence
- **Blocks accidental close:** `Alt+F4` and OS close requests are cancelled via `ViewportCommand::CancelClose`; only clicking the explicit **Quit** button exits cleanly.
- **Panic recovery hook (`src/main.rs`):** If an unexpected Rust panic ever occurs, it logs the UTC timestamp and message to `%APPDATA%\SideScroll\crash.log` and immediately relaunches itself.
- **Auto-start on login:** Registered in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SideScroll` (visible in **Task Manager → Startup apps**).
- **Crash watchdog:** Optional Windows Scheduled Task **`SideScroll_Watchdog`** (`AtLogOn` + `RestartCount = 999`, `1 min` retry interval).
- **Seamless config migration:** If an older `%APPDATA%\NetDialHUD\config.json` exists, SideScroll automatically copies it to `%APPDATA%\SideScroll\config.json` on first launch.

---

## 5. Complete Feature Reference

### 20 Toggleable Telemetry Modules
| Code | Module | What It Shows |
|---|---|---|
| `LAN` | **LAN IP** | Active local IPv4, CIDR, IPv6 status, adapter name |
| `PUB` | **Public IP** | External IPv4 via HTTPS, sync age, ASN, IP history count |
| `GEO` | **Geo / ASN** | City, country code, ISP/Org, ASN |
| `VPN` | **VPN / TUN** | Detects WireGuard, WinTUN, OpenVPN, Tailscale, ZeroTier, Proton, Mullvad, NordLynx, WARP, AnyConnect |
| `GW` | **Gateway** | Default IPv4 gateway (multi-line `ipconfig` safe) & RTT |
| `DNS` | **DNS** | IPv4-prioritized DNS resolvers & provider tag (`Cloudflare`, `Google`, `Quad9`, `OpenDNS`, `AdGuard`, `Router/LAN`, `ISP/Custom`) |
| `IO` | **Traffic** | Real-time 64-bit RX/TX rates, dual area graph, curved wheel ribbon, per-NIC filter |
| `RTT` | **Latency** | Multi-target RTT (`GW`, `1.1.1.1`, `8.8.8.8`, custom target), rolling **Jitter ms**, **Loss %**, min/avg/max |
| `PRT` | **Listen Ports** | Local TCP `LISTEN` ports with PID, exe name & **`LAN` (`0.0.0.0`) vs `LO` (`127.0.0.1`)** exposure flag |
| `TCP` | **Sockets** | `ESTABLISHED`, `TIME_WAIT`, `LISTEN`, unique remote peers & top talking local processes |
| `MAC` | **NIC / MAC** | Adapter name, live link speed (Mbps), hardware MAC (respects privacy mask) |
| `SYS` | **Sys Load** | Live CPU %, RAM used/total GB, dual graph, uptime |
| `NET` | **Subnet / ID** | Hostname, subnet mask, CIDR, OS arch |
| `WFI` | **Wi-Fi** | Signal %, band (2.4/5/6 GHz), channel, SSID (respects privacy mask) |
| `UTC` | **UTC / Local** | Dual live clock + Unix epoch timestamp |
| `PWR` | **Power** | Battery %, AC/charging state, time left, **drain/charge rate (`%/hr`)**, active Windows power plan |
| `SEC` | **Sec Posture** | Windows Firewall profile count (`FW X/3 ON`), `hosts` override count, alert count |
| `DAT` | **Data Meter** | Session RX/TX cumulative data meter with Reset button |
| `GPU` | **GPU / Temp** | NVIDIA GPU utilization %, VRAM used/total MB, temperature °C & live graph |
| `DSK` | **Disk Space** | Free/total GB across `C:` and attached drives (warns under 10%/20% free) |

### 5-Tab Settings & Toolkit Drawer (Right-Click Wheel or Click Gear)
1. **Mod:** Enable/disable any of the 20 modules, `[DEF]` active-default marker, `All` / `Net` / `Min` presets, and **Per-NIC Selector**.
2. **Style:** 4 one-click profiles (*Full*, *Debug*, *Stream*, *Min*), 5 themes (*Cyber Cyan*, *Matrix Emerald*, *Crimson Ops*, *Amber Grid*, *Frost Violet*), **Custom Accent Hex (`#RRGGBB`)**, Dock side (*Right* / *Left*), Multi-Monitor picker, **Whisper-thin edge strip**, **Dual-metric collapsed box**, **Fullscreen auto-hide**, **Auto-mask during OBS/Zoom/Teams**, **Ghost Lock**, Radar sweep, Wheel ribbon, Privacy Mask, Pin Open, **Glass Opacity**, Scale, V-Pos.
3. **Alerts:** IP/VPN/DNS change alerts, New `LISTEN` port alert, USB/drive attach toast, New `HKCU`/`HKLM Run` startup entry alert, **Persist to `events.log`**, Bandwidth spike Mbps slider, **Custom ping target**, **Engagement Scope banner**, **Expected Egress IP/ASN/Country guard**, **Git Repo path**, **Process-finish watcher**, **Log `ERROR`/`WARN` watcher**, Sound pack/volume/test, Poll rate (`1s`/`2s`/`5s`), Startup entries list & Recent events log.
4. **Tools:** All 15 offline analyst/dev tools (CIDR, Epoch, SHA-256, SHA-512, Base64, Hex, Binary, Decimal, Unicode, ROT13, URL, Defang/Refang, DNS `A`/`PTR`, JWT, JSON) + **Opt-in In-RAM Clipboard Ring** (10 max, wiped on Quit).
5. **Ops:** Copy format (`Raw` / `MD` / `JSON`), Session Data Meter reset, **Service Watchlist** (`https://` with TLS cert expiry days + local `http://localhost:...`), **DNS Speed Benchmark**, **On-Demand Hop Trace**, **Export Report (`MD` / `JSON` to Desktop)**, **Searchable Listening Port Explorer** (`LAN`/`LO` tags + Copy), **5 MB Download Speed Test**, **Flush DNS**, **Sanitized `Env Copy`**, **Single-URL HTTP Security Header Check**, **Dev/Agent Processes**, **Top 5 RAM Processes**, **ARP Cache**, **UTC Evidence Logger** (`evidence.md`), and **Pinned Quick Scratchpad** + bottom **Copy JSON / Sync IP / Quit** bar.

### 5 Global Hotkeys (0% CPU `RegisterHotKey`)
| Hotkey | Action |
|---|---|
| `Ctrl + Alt + M` | Toggle **Privacy Mask** (redacts IPs, MACs & SSID) |
| `Ctrl + Alt + H` | **Hide / Show** overlay |
| `Ctrl + Alt + P` | **Pin / Unpin** wheel open |
| `Ctrl + Alt + T` | **Cycle** color theme |
| `Ctrl + Alt + L` | Toggle **Ghost Lock** (full click-through) |

---

## 6. Verified Resource Usage Progression

Measured live on Windows 11 x64 (`1920×1080 @ 144 Hz`, 12 logical cores):

| Version | Binary Size | Private RAM | Working Set | Idle CPU (4s) | Threads | Continuous Child Procs |
|---|---|---|---|---|---|---|
| v1.0 | `4.41 MB` | `64.3 MB` | `140.0 MB` | ~2.3% (pre-fix) | 25 | `netstat`/`ipconfig` |
| v2.0 | `4.67 MB` | `46.7 MB` | `97.4 MB` | low | 24 | `0` |
| v3.0 | `4.77 MB` | `46.2 MB` | `97.0 MB` | low | 24 | `0` |
| **v4.0** | **`4.88 MB`** | **`46.0 MB`** | **`94.7–102.7 MB`** | **`0.033%`** (`15.6ms/4s`) | **23** | **`0`** |

*(Installer `SideScroll-Setup-v4.0.0.exe` compresses the `4.88 MB` binary down to **`3.84 MB`** with LZMA2.)*

---

## 7. Source Code Map

Project directory: `SideScroll/` (repository root)

```text
SideScroll/
├── Cargo.toml               # Package metadata (v4.0.0, author Nilangshu Majhi) & 3 deps
├── build.rs                 # Invokes MinGW windres to embed icon + VERSIONINFO
├── assets/
│   ├── app.rc               # Windows VERSIONINFO (SideScroll / ISOAH Data Securities Pvt. Ltd.)
│   └── sidescroll.ico       # Multi-resolution app icon (16, 32, 48, 64, 128, 256 px)
├── installer/
│   └── SideScroll.iss       # Inno Setup 6 installer & clean uninstaller script
├── dist/
│   └── SideScroll-Setup-v4.0.0.exe
└── src/
    ├── main.rs              # Window config, panic crash-recovery hook, eframe startup
    ├── config.rs            # HudConfig, 20 ModuleIds, 5 themes + hex accent, profiles, migration
    ├── audio.rs             # In-memory 44.1kHz PCM WAV synthesizer + PlaySoundW engine
    ├── icons.rs             # Procedural vector micro-icons drawn via egui::Painter
    ├── tools.rs             # Pure-Rust offline codecs, SHA-256/512, CIDR, Epoch, JWT, DNS A/PTR
    ├── win_native.rs        # Win32 FFI (GetIfTable2, TCP, ARP, Toolhelp32, WinHTTP, Cert, Reg, Hotkeys)
    ├── telemetry.rs         # Background event-driven collector threads & versioned Arc store
    └── hud.rs               # Spring physics, crossfade, area graphs, radial wheel & 5-tab drawer
```

---

## 8. Building From Source

Prerequisites:
- Rust toolchain (`x86_64-pc-windows-gnu` with MinGW-W64 `gcc` & `windres` in `PATH`)
- Inno Setup 6 (`ISCC.exe`) for packaging the installer

```powershell
cd SideScroll

# 1. Build optimized release binary (embeds icon + VERSIONINFO via build.rs)
cargo build --release

# 2. Build Windows installer (outputs dist\SideScroll-Setup-v4.0.0.exe)
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" "installer\SideScroll.iss"
```

---

## 9. Installation, Files & Uninstallation

### Sharing With Everyone
Send **`SideScroll-Setup-v4.0.0.exe`** to any 64-bit Windows 10/11 PC:
- Works **with or without Administrator rights** (`PrivilegesRequired=lowest`, offers per-user or all-users install).
- Optional checkboxes: **Desktop shortcut**, **Auto-start on sign-in**, **Crash watchdog Scheduled Task**.
- Silent install command:
  ```powershell
  .\SideScroll-Setup-v4.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS=desktopicon,autostart,watchdog
  ```

### Runtime File Paths
| File | Purpose |
|---|---|
| `%APPDATA%\SideScroll\config.json` | Saved preferences, selected default module, theme, modules, watchlist |
| `%APPDATA%\SideScroll\events.log` | Opt-in persistent alert log (only if enabled in `Alerts`) |
| `%APPDATA%\SideScroll\evidence.md` | Timestamped UTC evidence notes written via `Ops → Log` |
| `%APPDATA%\SideScroll\crash.log` | Created only if an unexpected Rust panic occurs |
| `%USERPROFILE%\Desktop\SideScroll_Report_*.{md,json}` | On-demand exported diagnostic reports |

### Uninstalling / Disabling Watchdog
- **Standard uninstall:** Windows **Settings → Apps → Installed apps → SideScroll → Uninstall** (stops running process, removes `SideScroll_Watchdog`, `HKCU Run` key, shortcuts, and program files).
- **Disable watchdog only:**
  ```powershell
  Unregister-ScheduledTask -TaskName "SideScroll_Watchdog" -Confirm:$false
  ```

---

## 10. Notes for Public / Commercial Distribution

1. **Windows SmartScreen:** Because the `.exe` and installer are currently unsigned, Windows SmartScreen may show *"Windows protected your PC"* on new PCs (users can click **More info → Run anyway**). Signing both `SideScroll.exe` and `SideScroll-Setup-v4.0.0.exe` with an EV/OV code-signing certificate removes that prompt.
2. **Inno Setup Licensing:** Inno Setup 6.7.3 displays *"Non-commercial use only"* for free builds. For commercial distribution under **ISOAH Data Securities Pvt. Ltd.**, purchase an Inno Setup commercial license or repackage with **NSIS** / **WiX**.
3. **Antivirus Note:** New unsigned Rust binaries with `RegisterHotKey` + auto-start occasionally trigger false-positive heuristics; code-signing and submitting a false-positive report to Microsoft Security Intelligence if flagged resolves this quickly.

---

## 11. Troubleshooting & FAQ

- **Why is there no System Tray icon?** Disabled intentionally for a minimal workspace. Right-click the wheel (or click the gear icon) to open Settings, or use the 5 global hotkeys.
- **I turned on Ghost Lock and can't hover the HUD!** Press **`Ctrl + Alt + L`** to toggle Ghost Lock back off.
- **I hid the HUD and forgot where it went!** Press **`Ctrl + Alt + H`** to show it again.
- **`Alt+F4` didn't close it?** Intentional — accidental close requests are ignored. Right-click the wheel → Gear → **Quit** to exit cleanly.
- **How do I reset all settings?** Click **Quit**, delete `%APPDATA%\SideScroll\config.json`, and relaunch.
- **GPU module shows `N/A`?** It reads NVIDIA GPUs via `nvidia-smi` (only polled every 3s while the wheel is expanded). Systems without an NVIDIA driver safely skip it with zero errors.

---

*Documentation for **SideScroll v4.0.0** — Developed by **Nilangshu Majhi**, **ISOAH Data Securities Pvt. Ltd.***
