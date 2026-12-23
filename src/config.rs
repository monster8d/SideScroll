use eframe::egui::Color32;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModuleId {
    LocalIp,
    PublicIp,
    GeoAsn,
    VpnStatus,
    Gateway,
    DnsServers,
    Traffic,
    Latency,
    ListenPorts,
    ActiveSockets,
    NicMac,
    SystemStats,
    SubnetHost,
    WifiSignal,
    ClockUtc,
    Battery,
    SecurityPosture,
    SessionQuota,
    GpuStats,
    DiskSpace,
}

impl ModuleId {
    pub const ALL: &'static [ModuleId] = &[
        ModuleId::LocalIp,
        ModuleId::PublicIp,
        ModuleId::GeoAsn,
        ModuleId::VpnStatus,
        ModuleId::Gateway,
        ModuleId::DnsServers,
        ModuleId::Traffic,
        ModuleId::Latency,
        ModuleId::ListenPorts,
        ModuleId::ActiveSockets,
        ModuleId::NicMac,
        ModuleId::SystemStats,
        ModuleId::SubnetHost,
        ModuleId::WifiSignal,
        ModuleId::ClockUtc,
        ModuleId::Battery,
        ModuleId::SecurityPosture,
        ModuleId::SessionQuota,
        ModuleId::GpuStats,
        ModuleId::DiskSpace,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            ModuleId::LocalIp => "LAN IP",
            ModuleId::PublicIp => "PUBLIC IP",
            ModuleId::GeoAsn => "GEO / ASN",
            ModuleId::VpnStatus => "VPN / TUN",
            ModuleId::Gateway => "GATEWAY",
            ModuleId::DnsServers => "DNS",
            ModuleId::Traffic => "TRAFFIC",
            ModuleId::Latency => "LATENCY",
            ModuleId::ListenPorts => "LISTEN PORTS",
            ModuleId::ActiveSockets => "SOCKETS",
            ModuleId::NicMac => "NIC / MAC",
            ModuleId::SystemStats => "SYS LOAD",
            ModuleId::SubnetHost => "SUBNET / ID",
            ModuleId::WifiSignal => "WI-FI",
            ModuleId::ClockUtc => "UTC / LOCAL",
            ModuleId::Battery => "POWER",
            ModuleId::SecurityPosture => "SEC POSTURE",
            ModuleId::SessionQuota => "DATA METER",
            ModuleId::GpuStats => "GPU / TEMP",
            ModuleId::DiskSpace => "DISK SPACE",
        }
    }

    pub fn short_code(&self) -> &'static str {
        match self {
            ModuleId::LocalIp => "LAN",
            ModuleId::PublicIp => "PUB",
            ModuleId::GeoAsn => "GEO",
            ModuleId::VpnStatus => "VPN",
            ModuleId::Gateway => "GW",
            ModuleId::DnsServers => "DNS",
            ModuleId::Traffic => "IO",
            ModuleId::Latency => "RTT",
            ModuleId::ListenPorts => "PRT",
            ModuleId::ActiveSockets => "TCP",
            ModuleId::NicMac => "MAC",
            ModuleId::SystemStats => "SYS",
            ModuleId::SubnetHost => "NET",
            ModuleId::WifiSignal => "WFI",
            ModuleId::ClockUtc => "UTC",
            ModuleId::Battery => "PWR",
            ModuleId::SecurityPosture => "SEC",
            ModuleId::SessionQuota => "DAT",
            ModuleId::GpuStats => "GPU",
            ModuleId::DiskSpace => "DSK",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            ModuleId::LocalIp => "Local IPv4/IPv6 status & CIDR",
            ModuleId::PublicIp => "External public IP via HTTPS",
            ModuleId::GeoAsn => "City, country, ISP & ASN",
            ModuleId::VpnStatus => "VPN / TUN / WireGuard detector",
            ModuleId::Gateway => "Default IPv4 gateway & RTT",
            ModuleId::DnsServers => "Active DNS resolvers & provider",
            ModuleId::Traffic => "Live RX/TX rates & dual graph",
            ModuleId::Latency => "Multi-target RTT (GW/1.1.1.1/8.8.8.8)",
            ModuleId::ListenPorts => "Local TCP LISTEN ports + process",
            ModuleId::ActiveSockets => "TCP states + top talking apps",
            ModuleId::NicMac => "Adapter, link speed & MAC",
            ModuleId::SystemStats => "CPU %, RAM usage & uptime",
            ModuleId::SubnetHost => "Mask, CIDR, hostname & arch",
            ModuleId::WifiSignal => "Wi-Fi signal %, band & channel",
            ModuleId::ClockUtc => "Dual UTC & Local live clock",
            ModuleId::Battery => "Battery %, AC state & time left",
            ModuleId::SecurityPosture => "Firewall profiles & hosts count",
            ModuleId::SessionQuota => "Session RX/TX data meter",
            ModuleId::GpuStats => "GPU load %, VRAM & temperature",
            ModuleId::DiskSpace => "Free space on C: & drives",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeId {
    CyberCyan,
    MatrixEmerald,
    CrimsonOps,
    AmberGrid,
    FrostViolet,
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub name: &'static str,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub secondary: Color32,
    pub bg_deep: Color32,
    pub bg_surface: Color32,
    pub bg_card: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub alert: Color32,
}

impl ThemePalette {
    pub fn with_custom_accent(mut self, hex: &str) -> Self {
        if let Some(c) = parse_hex_color(hex) {
            self.accent = c;
            self.accent_soft = Color32::from_rgb(
                ((c.r() as f32) * 0.8) as u8,
                ((c.g() as f32) * 0.8) as u8,
                ((c.b() as f32) * 0.8) as u8,
            );
        }
        self
    }
}

pub fn parse_hex_color(hex: &str) -> Option<Color32> {
    let s = hex.trim().trim_start_matches('#');
    if s.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some(Color32::from_rgb(r, g, b))
}

impl ThemeId {
    pub const ALL: &'static [ThemeId] = &[
        ThemeId::CyberCyan,
        ThemeId::MatrixEmerald,
        ThemeId::CrimsonOps,
        ThemeId::AmberGrid,
        ThemeId::FrostViolet,
    ];

    pub fn palette(&self) -> ThemePalette {
        match self {
            ThemeId::CyberCyan => ThemePalette {
                name: "Cyber Cyan",
                accent: Color32::from_rgb(0, 232, 255),
                accent_soft: Color32::from_rgb(46, 175, 224),
                secondary: Color32::from_rgb(98, 138, 255),
                bg_deep: Color32::from_rgba_unmultiplied(6, 11, 20, 248),
                bg_surface: Color32::from_rgba_unmultiplied(11, 19, 32, 242),
                bg_card: Color32::from_rgba_unmultiplied(15, 26, 44, 248),
                text_primary: Color32::from_rgb(232, 247, 255),
                text_muted: Color32::from_rgb(132, 162, 186),
                ok: Color32::from_rgb(46, 235, 160),
                warn: Color32::from_rgb(255, 196, 61),
                alert: Color32::from_rgb(255, 82, 114),
            },
            ThemeId::MatrixEmerald => ThemePalette {
                name: "Matrix Emerald",
                accent: Color32::from_rgb(0, 255, 156),
                accent_soft: Color32::from_rgb(38, 196, 130),
                secondary: Color32::from_rgb(0, 210, 235),
                bg_deep: Color32::from_rgba_unmultiplied(5, 14, 11, 248),
                bg_surface: Color32::from_rgba_unmultiplied(9, 24, 18, 242),
                bg_card: Color32::from_rgba_unmultiplied(12, 32, 24, 248),
                text_primary: Color32::from_rgb(225, 255, 240),
                text_muted: Color32::from_rgb(122, 178, 152),
                ok: Color32::from_rgb(0, 255, 156),
                warn: Color32::from_rgb(255, 209, 64),
                alert: Color32::from_rgb(255, 88, 100),
            },
            ThemeId::CrimsonOps => ThemePalette {
                name: "Crimson Ops",
                accent: Color32::from_rgb(255, 68, 102),
                accent_soft: Color32::from_rgb(214, 62, 92),
                secondary: Color32::from_rgb(255, 150, 64),
                bg_deep: Color32::from_rgba_unmultiplied(16, 7, 12, 248),
                bg_surface: Color32::from_rgba_unmultiplied(28, 12, 20, 242),
                bg_card: Color32::from_rgba_unmultiplied(36, 15, 24, 248),
                text_primary: Color32::from_rgb(255, 235, 239),
                text_muted: Color32::from_rgb(186, 132, 144),
                ok: Color32::from_rgb(66, 235, 168),
                warn: Color32::from_rgb(255, 190, 68),
                alert: Color32::from_rgb(255, 68, 102),
            },
            ThemeId::AmberGrid => ThemePalette {
                name: "Amber Grid",
                accent: Color32::from_rgb(255, 192, 46),
                accent_soft: Color32::from_rgb(219, 156, 36),
                secondary: Color32::from_rgb(255, 112, 58),
                bg_deep: Color32::from_rgba_unmultiplied(16, 12, 6, 248),
                bg_surface: Color32::from_rgba_unmultiplied(28, 21, 10, 242),
                bg_card: Color32::from_rgba_unmultiplied(36, 27, 13, 248),
                text_primary: Color32::from_rgb(255, 247, 224),
                text_muted: Color32::from_rgb(190, 164, 118),
                ok: Color32::from_rgb(80, 235, 150),
                warn: Color32::from_rgb(255, 192, 46),
                alert: Color32::from_rgb(255, 86, 86),
            },
            ThemeId::FrostViolet => ThemePalette {
                name: "Frost Violet",
                accent: Color32::from_rgb(180, 120, 255),
                accent_soft: Color32::from_rgb(142, 92, 224),
                secondary: Color32::from_rgb(64, 216, 255),
                bg_deep: Color32::from_rgba_unmultiplied(12, 9, 22, 248),
                bg_surface: Color32::from_rgba_unmultiplied(21, 15, 36, 242),
                bg_card: Color32::from_rgba_unmultiplied(28, 20, 48, 248),
                text_primary: Color32::from_rgb(243, 236, 255),
                text_muted: Color32::from_rgb(158, 140, 192),
                ok: Color32::from_rgb(68, 238, 180),
                warn: Color32::from_rgb(255, 202, 72),
                alert: Color32::from_rgb(255, 88, 130),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoundPack {
    CyberTick,
    MechRatchet,
    SoftClick,
}

impl SoundPack {
    pub const ALL: &'static [SoundPack] = &[
        SoundPack::CyberTick,
        SoundPack::MechRatchet,
        SoundPack::SoftClick,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            SoundPack::CyberTick => "Cyber Tick",
            SoundPack::MechRatchet => "Mech Ratchet",
            SoundPack::SoftClick => "Soft Click",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockSide {
    Right,
    Left,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyFormat {
    Raw,
    Markdown,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HudProfile {
    FullOps,
    NetDebug,
    StreamPrivacy,
    Minimal,
}

fn default_selected_module() -> ModuleId {
    ModuleId::LocalIp
}
fn default_true() -> bool {
    true
}
fn default_false() -> bool {
    false
}
fn default_custom_ping() -> String {
    "9.9.9.9:53".to_string()
}
fn default_spike_mbps() -> f32 {
    25.0
}
fn default_watchlist() -> Vec<String> {
    vec!["1.1.1.1".to_string(), "github.com".to_string()]
}
fn default_selected_nic() -> String {
    "ALL".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HudConfig {
    pub enabled_modules: Vec<ModuleId>,
    #[serde(default = "default_selected_module")]
    pub selected_module: ModuleId,
    pub theme: ThemeId,
    pub sound_enabled: bool,
    pub sound_pack: SoundPack,
    pub sound_volume: f32,
    pub mask_sensitive: bool,
    pub pinned_open: bool,
    pub show_radar: bool,
    pub show_sparkline: bool,
    pub dock_side: DockSide,
    pub y_offset_ratio: f32,
    pub refresh_secs: u64,
    pub public_ip_refresh_secs: u64,
    pub hud_scale: f32,

    // v2.0 options (all serde(default) so existing user configs upgrade seamlessly!)
    #[serde(default)]
    pub edge_strip_mode: bool,
    #[serde(default = "default_false")]
    pub fullscreen_autohide: bool,
    #[serde(default)]
    pub monitor_index: usize,
    #[serde(default = "default_selected_nic")]
    pub selected_nic: String,
    #[serde(default = "default_true")]
    pub alert_ip_change: bool,
    #[serde(default = "default_true")]
    pub alert_new_port: bool,
    #[serde(default = "default_true")]
    pub alert_usb: bool,
    #[serde(default = "default_spike_mbps")]
    pub spike_threshold_mbps: f32,
    #[serde(default = "default_custom_ping")]
    pub custom_ping_target: String,
    #[serde(default = "default_watchlist")]
    pub watchlist: Vec<String>,
    #[serde(default)]
    pub copy_format: CopyFormat,
    #[serde(default)]
    pub scratchpad: String,
    #[serde(default)]
    pub scratchpad_pinned: bool,
    #[serde(default)]
    pub hidden: bool,

    // v3.0 options
    #[serde(default)]
    pub custom_accent_hex: String,
    #[serde(default)]
    pub clipboard_ring_enabled: bool,
    #[serde(default = "default_true")]
    pub alert_startup: bool,

    // v4.0 options
    #[serde(default = "default_opacity")]
    pub glass_opacity: f32,
    #[serde(default)]
    pub ghost_lock: bool,
    #[serde(default)]
    pub dual_collapsed_box: bool,
    #[serde(default = "default_secondary_module")]
    pub secondary_module: ModuleId,
    #[serde(default)]
    pub auto_privacy_calls: bool,
    #[serde(default)]
    pub persist_log_file: bool,
    #[serde(default)]
    pub os_toast_alerts: bool,
    #[serde(default)]
    pub scope_label: String,
    #[serde(default)]
    pub expected_egress: String,
    #[serde(default)]
    pub git_repo_path: String,
    #[serde(default)]
    pub watch_proc_name: String,
    #[serde(default)]
    pub watch_log_path: String,
}

fn default_opacity() -> f32 {
    0.96
}
fn default_secondary_module() -> ModuleId {
    ModuleId::PublicIp
}

impl Default for CopyFormat {
    fn default() -> Self {
        CopyFormat::Raw
    }
}

impl Default for HudConfig {
    fn default() -> Self {
        Self {
            enabled_modules: ModuleId::ALL.to_vec(),
            selected_module: ModuleId::LocalIp,
            theme: ThemeId::CyberCyan,
            sound_enabled: true,
            sound_pack: SoundPack::CyberTick,
            sound_volume: 0.72,
            mask_sensitive: false,
            pinned_open: false,
            show_radar: true,
            show_sparkline: true,
            dock_side: DockSide::Right,
            y_offset_ratio: 0.0,
            refresh_secs: 1,
            public_ip_refresh_secs: 45,
            hud_scale: 1.0,
            edge_strip_mode: false,
            fullscreen_autohide: false,
            monitor_index: 0,
            selected_nic: "ALL".to_string(),
            alert_ip_change: true,
            alert_new_port: true,
            alert_usb: true,
            spike_threshold_mbps: 25.0,
            custom_ping_target: default_custom_ping(),
            watchlist: default_watchlist(),
            copy_format: CopyFormat::Raw,
            scratchpad: String::new(),
            scratchpad_pinned: false,
            hidden: false,
            custom_accent_hex: String::new(),
            clipboard_ring_enabled: false,
            alert_startup: true,
            glass_opacity: 0.96,
            ghost_lock: false,
            dual_collapsed_box: false,
            secondary_module: ModuleId::PublicIp,
            auto_privacy_calls: false,
            persist_log_file: false,
            os_toast_alerts: true,
            scope_label: String::new(),
            expected_egress: String::new(),
            git_repo_path: String::new(),
            watch_proc_name: String::new(),
            watch_log_path: String::new(),
        }
    }
}

impl HudConfig {
    pub fn config_path() -> PathBuf {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let side = base.join("SideScroll").join("config.json");
        if side.exists() {
            return side;
        }
        // Seamless migration from earlier NetDialHUD config if present
        let legacy = base.join("NetDialHUD").join("config.json");
        if legacy.exists() {
            if let Some(parent) = side.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::copy(&legacy, &side);
        }
        side
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<HudConfig>(&content) {
                if cfg.enabled_modules.is_empty() {
                    cfg.enabled_modules = vec![ModuleId::LocalIp, ModuleId::PublicIp];
                }
                cfg.sound_volume = cfg.sound_volume.clamp(0.0, 1.0);
                cfg.hud_scale = cfg.hud_scale.clamp(0.8, 1.25);
                cfg.y_offset_ratio = cfg.y_offset_ratio.clamp(-0.38, 0.38);
                cfg.refresh_secs = cfg.refresh_secs.clamp(1, 10);
                cfg.public_ip_refresh_secs = cfg.public_ip_refresh_secs.clamp(15, 600);
                cfg.spike_threshold_mbps = cfg.spike_threshold_mbps.clamp(1.0, 1000.0);
                cfg.glass_opacity = cfg.glass_opacity.clamp(0.55, 1.0);
                cfg.ghost_lock = false; // Never trap the user locked out after reboot
                cfg.hidden = false; // Always start visible after relaunch/reboot
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }

    pub fn active_palette(&self) -> ThemePalette {
        self.theme.palette().with_custom_accent(&self.custom_accent_hex)
    }

    pub fn cycle_theme(&mut self) {
        let pos = ThemeId::ALL
            .iter()
            .position(|t| *t == self.theme)
            .unwrap_or(0);
        self.theme = ThemeId::ALL[(pos + 1) % ThemeId::ALL.len()];
        self.custom_accent_hex.clear();
        self.save();
    }

    pub fn selected_index(&self) -> usize {
        self.enabled_modules
            .iter()
            .position(|m| *m == self.selected_module)
            .unwrap_or(0)
    }

    pub fn is_enabled(&self, id: ModuleId) -> bool {
        self.enabled_modules.contains(&id)
    }

    pub fn toggle_module(&mut self, id: ModuleId) {
        if let Some(pos) = self.enabled_modules.iter().position(|m| *m == id) {
            if self.enabled_modules.len() > 1 {
                self.enabled_modules.remove(pos);
                if self.selected_module == id {
                    self.selected_module = self.enabled_modules[0];
                }
            }
        } else {
            let mut set = self.enabled_modules.clone();
            set.push(id);
            self.enabled_modules = ModuleId::ALL
                .iter()
                .copied()
                .filter(|m| set.contains(m))
                .collect();
        }
        self.save();
    }

    pub fn apply_profile(&mut self, profile: HudProfile) {
        match profile {
            HudProfile::FullOps => {
                self.enabled_modules = ModuleId::ALL.to_vec();
                self.mask_sensitive = false;
                self.edge_strip_mode = false;
                self.show_radar = true;
                self.show_sparkline = true;
                self.sound_enabled = true;
            }
            HudProfile::NetDebug => {
                self.enabled_modules = vec![
                    ModuleId::LocalIp,
                    ModuleId::PublicIp,
                    ModuleId::VpnStatus,
                    ModuleId::Gateway,
                    ModuleId::DnsServers,
                    ModuleId::Traffic,
                    ModuleId::Latency,
                    ModuleId::ListenPorts,
                    ModuleId::ActiveSockets,
                    ModuleId::WifiSignal,
                    ModuleId::SessionQuota,
                ];
                self.edge_strip_mode = false;
                self.show_sparkline = true;
            }
            HudProfile::StreamPrivacy => {
                self.mask_sensitive = true;
                self.sound_enabled = false;
                self.edge_strip_mode = false;
                self.enabled_modules = vec![
                    ModuleId::LocalIp,
                    ModuleId::PublicIp,
                    ModuleId::VpnStatus,
                    ModuleId::Traffic,
                    ModuleId::Latency,
                    ModuleId::SystemStats,
                    ModuleId::ClockUtc,
                ];
            }
            HudProfile::Minimal => {
                self.enabled_modules = vec![
                    ModuleId::LocalIp,
                    ModuleId::PublicIp,
                    ModuleId::Traffic,
                    ModuleId::Latency,
                ];
                self.edge_strip_mode = true;
                self.show_radar = false;
            }
        }
        if !self.enabled_modules.contains(&self.selected_module) {
            self.selected_module = self.enabled_modules[0];
        }
        self.save();
    }
}
