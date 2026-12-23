use crate::audio::SoundEngine;
use crate::config::{
    CopyFormat, DockSide, HudConfig, HudProfile, ModuleId, SoundPack, ThemeId, ThemePalette,
};
use crate::icons;
use crate::telemetry::{
    format_bytes_short, format_rate, format_uptime, mask_ip, mask_mac, shorten, TelemetryService,
    TelemetrySnapshot,
};
use crate::tools;
use crate::win_native::{self, MonitorRect, ShellEvent};
use eframe::egui::{
    self, Align2, Color32, FontFamily, FontId, Painter, Pos2, Rect, Sense, Shape, Stroke,
    StrokeKind, Vec2,
};
use std::collections::VecDeque;
use std::f32::consts::{PI, TAU};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const WINDOW_TITLE: &str = "NetDialHUD_Overlay";
pub const WINDOW_LOGICAL_W: f32 = 900.0;
pub const WINDOW_LOGICAL_H: f32 = 720.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    Modules,
    Style,
    Alerts,
    Tools,
    Ops,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolMode {
    Cidr,
    Epoch,
    Sha256,
    Sha512,
    Base64,
    Hex,
    Bin,
    Dec,
    Unicode,
    Rot13,
    Url,
    Defang,
    Dns,
    Jwt,
    Json,
}

impl ToolMode {
    const ALL: &'static [ToolMode] = &[
        ToolMode::Cidr,
        ToolMode::Epoch,
        ToolMode::Sha256,
        ToolMode::Sha512,
        ToolMode::Base64,
        ToolMode::Hex,
        ToolMode::Bin,
        ToolMode::Dec,
        ToolMode::Unicode,
        ToolMode::Rot13,
        ToolMode::Url,
        ToolMode::Defang,
        ToolMode::Dns,
        ToolMode::Jwt,
        ToolMode::Json,
    ];
    fn name(&self) -> &'static str {
        match self {
            ToolMode::Cidr => "CIDR",
            ToolMode::Epoch => "Epoch",
            ToolMode::Sha256 => "SHA256",
            ToolMode::Sha512 => "SHA512",
            ToolMode::Base64 => "B64",
            ToolMode::Hex => "Hex",
            ToolMode::Bin => "Bin",
            ToolMode::Dec => "Dec",
            ToolMode::Unicode => "Uni",
            ToolMode::Rot13 => "ROT13",
            ToolMode::Url => "URL",
            ToolMode::Defang => "Defang",
            ToolMode::Dns => "DNS",
            ToolMode::Jwt => "JWT",
            ToolMode::Json => "JSON",
        }
    }
}

struct Ripple {
    radius: f32,
    alpha: f32,
    color: Color32,
    thick: f32,
}

struct WatchBounds {
    edge_x: AtomicI32,
    center_y: AtomicI32,
    box_w: AtomicI32,
    box_h: AtomicI32,
    is_right: AtomicBool,
}

pub struct NetDialApp {
    config: HudConfig,
    telemetry: TelemetryService,
    sound: SoundEngine,
    shell_rx: Receiver<ShellEvent>,

    // Zero-clone cached snapshot
    cached_snap_ver: u64,
    cached_snap: Arc<TelemetrySnapshot>,

    allow_close: bool,
    monitors: Vec<MonitorRect>,
    last_mon_refresh: Instant,
    last_fs_check: Instant,
    fs_hidden: bool,
    last_idle_draw: Instant,

    // Fast-wake hover watcher (0.00% CPU while collapsed!)
    watch_bounds: Arc<WatchBounds>,
    hover_hint: Arc<AtomicBool>,

    // Native window management
    hwnd: isize,
    last_passthrough: Option<bool>,
    last_win_pos: Option<(i32, i32)>,
    last_win_visible: Option<bool>,
    last_ppp: f32,

    // Animation physics state
    expand: f32,
    expand_vel: f32,
    scroll_pos: f32,
    scroll_vel: f32,
    selected_idx: usize,
    last_detent_idx: i32,
    was_hovered: bool,
    time_sec: f32,
    last_frame: Instant,
    ripples: Vec<Ripple>,
    copy_toast: Option<(String, Instant)>,
    alert_toast: Option<(String, bool, Instant)>,
    settings_open: bool,
    settings_tab: SettingsTab,
    settings_anim: f32,
    dragging_edge: bool,
    drag_start_cursor_y: i32,
    drag_start_offset: f32,
    hover_scroll_accum: f32,
    save_pending_at: Option<Instant>,

    // Offline tools & Ops inputs
    tool_mode: ToolMode,
    tool_input: String,
    tool_output: String,
    new_watch_input: String,
    port_filter: String,
    custom_hex_input: String,
    header_url_input: String,
    header_output: String,
    evidence_note: String,
    clipboard_ring: VecDeque<String>,
    last_clip_seq: u32,
}

impl NetDialApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = HudConfig::load();
        let telemetry = TelemetryService::start(
            config.refresh_secs,
            config.public_ip_refresh_secs,
            config.selected_nic.clone(),
            config.custom_ping_target.clone(),
            config.watchlist.clone(),
            config.spike_threshold_mbps,
            config.alert_ip_change,
            config.alert_new_port,
            config.alert_usb,
            config.alert_startup,
            config.persist_log_file,
            config.os_toast_alerts,
            config.expected_egress.clone(),
            config.git_repo_path.clone(),
            config.watch_proc_name.clone(),
            config.watch_log_path.clone(),
        );
        let sound = SoundEngine::new(config.sound_volume);
        let monitors = win_native::list_monitors();

        // Spawn 0% CPU system tray icon + global hotkeys (Ctrl+Alt+M / H / P)
        let (shell_tx, shell_rx) = mpsc::channel();
        win_native::spawn_tray_and_hotkeys(shell_tx);

        let watch_bounds = Arc::new(WatchBounds {
            edge_x: AtomicI32::new(1920),
            center_y: AtomicI32::new(540),
            box_w: AtomicI32::new(310),
            box_h: AtomicI32::new(40),
            is_right: AtomicBool::new(config.dock_side == DockSide::Right),
        });
        let hover_hint = Arc::new(AtomicBool::new(false));

        // Ultra-lightweight cursor-edge watcher (60Hz GetCursorPos, <0.005% CPU)
        {
            let wb = Arc::clone(&watch_bounds);
            let hh = Arc::clone(&hover_hint);
            let ctx = cc.egui_ctx.clone();
            thread::spawn(move || loop {
                if let Some((cx, cy)) = win_native::cursor_pos() {
                    let ex = wb.edge_x.load(Ordering::Relaxed);
                    let ey = wb.center_y.load(Ordering::Relaxed);
                    let bw = wb.box_w.load(Ordering::Relaxed) as f32;
                    let bh = wb.box_h.load(Ordering::Relaxed) as f32;
                    let is_right = wb.is_right.load(Ordering::Relaxed);
                    let inside_side = if is_right { cx <= ex + 8 } else { cx >= ex - 8 };
                    let dx = (cx - ex) as f32;
                    let dy = (cy - ey) as f32;
                    let now_in = inside_side && dx.abs() <= bw && dy.abs() <= bh;
                    let prev = hh.swap(now_in, Ordering::Relaxed);
                    if now_in != prev {
                        ctx.request_repaint();
                    }
                }
                thread::sleep(Duration::from_millis(16));
            });
        }

        // Apply crisp dark theme defaults across ALL egui widgets (no default white buttons!)
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::TRANSPARENT;
        visuals.window_fill = Color32::TRANSPARENT;
        visuals.override_text_color = Some(Color32::from_rgb(232, 247, 255));
        visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(24, 28, 38, 235);
        visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(38, 44, 60, 245);
        visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(52, 60, 82, 250);
        cc.egui_ctx.set_visuals(visuals);

        let start_idx = config.selected_index();
        let custom_hex_input = config.custom_accent_hex.clone();
        Self {
            config,
            telemetry,
            sound,
            shell_rx,
            cached_snap_ver: 0,
            cached_snap: Arc::new(TelemetrySnapshot::default()),
            allow_close: false,
            monitors,
            last_mon_refresh: Instant::now(),
            last_fs_check: Instant::now(),
            fs_hidden: false,
            last_idle_draw: Instant::now(),
            watch_bounds,
            hover_hint,
            hwnd: 0,
            last_passthrough: None,
            last_win_pos: None,
            last_win_visible: None,
            last_ppp: 1.0,
            expand: 0.0,
            expand_vel: 0.0,
            scroll_pos: start_idx as f32,
            scroll_vel: 0.0,
            selected_idx: start_idx,
            last_detent_idx: start_idx as i32,
            was_hovered: false,
            time_sec: 0.0,
            last_frame: Instant::now(),
            ripples: Vec::new(),
            copy_toast: None,
            alert_toast: None,
            settings_open: false,
            settings_tab: SettingsTab::Modules,
            settings_anim: 0.0,
            dragging_edge: false,
            drag_start_cursor_y: 0,
            drag_start_offset: 0.0,
            hover_scroll_accum: 0.0,
            save_pending_at: None,
            tool_mode: ToolMode::Cidr,
            tool_input: "192.168.1.0/24".to_string(),
            tool_output: tools::cidr_calc("192.168.1.0/24"),
            new_watch_input: String::new(),
            port_filter: String::new(),
            custom_hex_input,
            header_url_input: String::new(),
            header_output: String::new(),
            evidence_note: String::new(),
            clipboard_ring: VecDeque::new(),
            last_clip_seq: win_native::clipboard_seq(),
        }
    }

    fn active_monitor(&self) -> MonitorRect {
        self.monitors
            .get(self.config.monitor_index)
            .copied()
            .unwrap_or_else(|| self.monitors[0])
    }

    fn hub_pos(&self, rect: Rect) -> Pos2 {
        match self.config.dock_side {
            DockSide::Right => Pos2::new(rect.right(), rect.center().y),
            DockSide::Left => Pos2::new(rect.left(), rect.center().y),
        }
    }

    fn dir(&self) -> f32 {
        match self.config.dock_side {
            DockSide::Right => -1.0,
            DockSide::Left => 1.0,
        }
    }

    fn outer_radius(&self) -> f32 {
        248.0 * self.config.hud_scale
    }

    fn wheel_vis(&self) -> f32 {
        ((self.expand - 0.25) / 0.75).clamp(0.0, 1.0)
    }

    fn collapsed_box_rect(&self, hub: Pos2) -> Rect {
        let s = self.config.hud_scale;
        let (w, h) = if self.config.edge_strip_mode {
            (10.0 * s, 96.0 * s)
        } else if self.config.dual_collapsed_box {
            (262.0 * s, 72.0 * s)
        } else {
            (248.0 * s, 58.0 * s)
        };
        match self.config.dock_side {
            DockSide::Right => Rect::from_min_max(
                Pos2::new(hub.x - w, hub.y - h * 0.5),
                Pos2::new(hub.x + 2.0, hub.y + h * 0.5),
            ),
            DockSide::Left => Rect::from_min_max(
                Pos2::new(hub.x - 2.0, hub.y - h * 0.5),
                Pos2::new(hub.x + w, hub.y + h * 0.5),
            ),
        }
    }

    fn hero_rect(&self, hub: Pos2, r_outer: f32) -> Rect {
        let s = self.config.hud_scale;
        let w = 262.0 * s;
        let h = 162.0 * s;
        let gap = 16.0 * s;
        let dir = self.dir();
        let x_edge = hub.x + dir * (r_outer + gap);
        if dir < 0.0 {
            Rect::from_min_size(Pos2::new(x_edge - w, hub.y - h * 0.5), Vec2::new(w, h))
        } else {
            Rect::from_min_size(Pos2::new(x_edge, hub.y - h * 0.5), Vec2::new(w, h))
        }
    }

    fn settings_rect(&self, rect: Rect, hub: Pos2, r_outer: f32) -> Rect {
        let s = self.config.hud_scale;
        let w = 314.0 * s;
        let h = 468.0 * s;
        let dir = self.dir();
        let ideal_x = if dir < 0.0 {
            (hub.x - r_outer - 292.0 * s - w).max(rect.left() + 8.0)
        } else {
            (hub.x + r_outer + 292.0 * s).min(rect.right() - w - 8.0)
        };
        let ideal_y = (hub.y - h * 0.5).clamp(rect.top() + 8.0, rect.bottom() - h - 8.0);
        Rect::from_min_size(Pos2::new(ideal_x, ideal_y), Vec2::new(w, h))
    }

    fn ensure_native_window(&mut self, ppp: f32) {
        if self.hwnd == 0 {
            let h = win_native::find_window(WINDOW_TITLE);
            if h != 0 {
                self.hwnd = h;
                win_native::configure_overlay_window(h, true);
                self.last_passthrough = Some(true);
            }
        }
        if self.hwnd == 0 {
            return;
        }
        self.last_ppp = ppp;

        // Dynamically refresh monitors every 10s so plugging/unplugging screens never strands the HUD!
        if self.last_mon_refresh.elapsed() > Duration::from_secs(10) {
            self.last_mon_refresh = Instant::now();
            let fresh = win_native::list_monitors();
            if !fresh.is_empty() {
                self.monitors = fresh;
                self.last_win_pos = None;
            }
        }

        let mon = self.active_monitor();
        let phys_w = (WINDOW_LOGICAL_W * ppp).round() as i32;
        let phys_h = (WINDOW_LOGICAL_H * ppp).round() as i32;
        let target_x = match self.config.dock_side {
            DockSide::Right => mon.left + mon.width - phys_w,
            DockSide::Left => mon.left,
        };
        let center_y = mon.top + (mon.height - phys_h) / 2;
        let offset_px = (self.config.y_offset_ratio * mon.height as f32).round() as i32;
        let target_y = (center_y + offset_px).clamp(mon.top - phys_h / 3, mon.top + mon.height - (phys_h * 2) / 3);

        if self.last_win_pos != Some((target_x, target_y)) {
            win_native::position_window(self.hwnd, target_x, target_y);
            self.last_win_pos = Some((target_x, target_y));
        }

        // Fullscreen check (~1x/sec) — NEVER call ShowWindow(SW_HIDE) because that breaks WGL vsync
        // and causes 100% CPU spinning in winit! Instead we skip drawing + force click-through.
        if self.last_fs_check.elapsed() > Duration::from_millis(1200) {
            self.last_fs_check = Instant::now();
            self.fs_hidden = self.config.fullscreen_autohide
                && !self.settings_open
                && win_native::is_foreground_fullscreen(mon, self.hwnd);
        }
        if self.last_win_visible != Some(true) {
            win_native::set_window_visible(self.hwnd, true);
            self.last_win_visible = Some(true);
        }
        if (self.config.hidden || self.fs_hidden) && self.last_passthrough != Some(true) {
            win_native::set_window_passthrough(self.hwnd, true);
            self.last_passthrough = Some(true);
        }

        // Update cursor-watch bounds
        let is_right = self.config.dock_side == DockSide::Right;
        let edge_x = if is_right { target_x + phys_w } else { target_x };
        let center_y_phys = target_y + phys_h / 2;
        let (bw, bh) = if self.config.edge_strip_mode {
            (22.0, 58.0)
        } else {
            (256.0, 36.0)
        };
        self.watch_bounds.edge_x.store(edge_x, Ordering::Relaxed);
        self.watch_bounds.center_y.store(center_y_phys, Ordering::Relaxed);
        self.watch_bounds.box_w.store((bw * self.config.hud_scale * ppp) as i32, Ordering::Relaxed);
        self.watch_bounds.box_h.store((bh * self.config.hud_scale * ppp) as i32, Ordering::Relaxed);
        self.watch_bounds.is_right.store(is_right, Ordering::Relaxed);
    }

    fn process_shell_events(&mut self) {
        while let Ok(ev) = self.shell_rx.try_recv() {
            match ev {
                ShellEvent::ToggleMask => {
                    self.config.mask_sensitive = !self.config.mask_sensitive;
                    self.config.save();
                    self.alert_toast = Some((
                        if self.config.mask_sensitive {
                            "PRIVACY MASK ON".to_string()
                        } else {
                            "PRIVACY MASK OFF".to_string()
                        },
                        false,
                        Instant::now(),
                    ));
                }
                ShellEvent::ToggleHide => {
                    self.config.hidden = !self.config.hidden;
                    self.last_win_visible = None;
                }
                ShellEvent::TogglePin => {
                    self.config.pinned_open = !self.config.pinned_open;
                    self.config.save();
                }
                ShellEvent::CycleTheme => {
                    self.config.cycle_theme();
                    self.custom_hex_input.clear();
                    self.alert_toast = Some((
                        format!("THEME: {}", self.config.theme.palette().name),
                        false,
                        Instant::now(),
                    ));
                }
                ShellEvent::ToggleGhostLock => {
                    self.config.ghost_lock = !self.config.ghost_lock;
                    self.alert_toast = Some((
                        if self.config.ghost_lock {
                            "GHOST LOCK ON (Ctrl+Alt+L)".to_string()
                        } else {
                            "GHOST LOCK OFF".to_string()
                        },
                        false,
                        Instant::now(),
                    ));
                }
                ShellEvent::OpenSettings => {
                    self.config.hidden = false;
                    self.last_win_visible = None;
                    self.settings_open = true;
                }
                ShellEvent::Quit => {
                    self.config.save();
                    std::process::exit(0);
                }
            }
        }
    }

    fn check_global_hover(&mut self, rect: Rect) -> (bool, bool) {
        if self.config.hidden || self.fs_hidden {
            return (false, false);
        }
        if self.config.ghost_lock && !self.settings_open {
            if self.last_passthrough != Some(true) {
                win_native::set_window_passthrough(self.hwnd, true);
                self.last_passthrough = Some(true);
            }
            return (false, false);
        }
        let Some((cx, cy)) = win_native::cursor_pos() else {
            return (false, false);
        };
        let Some((wx, wy)) = self.last_win_pos else {
            return (false, false);
        };
        let ppp = self.last_ppp.max(0.5);
        let local = Pos2::new((cx - wx) as f32 / ppp, (cy - wy) as f32 / ppp);
        let hub = self.hub_pos(rect);
        let r_outer = self.outer_radius();
        let dist = local.distance(hub);

        let inside_side = match self.config.dock_side {
            DockSide::Right => local.x <= hub.x + 12.0,
            DockSide::Left => local.x >= hub.x - 12.0,
        };
        let in_wheel = if self.expand <= 0.25 {
            self.collapsed_box_rect(hub).expand(6.0).contains(local)
        } else {
            inside_side && dist <= r_outer + 24.0
        };
        let in_hero = self.expand > 0.25 && self.hero_rect(hub, r_outer).expand(12.0).contains(local);
        let in_settings =
            self.settings_open && self.settings_rect(rect, hub, r_outer).expand(12.0).contains(local);

        let in_pad = self.config.scratchpad_pinned
            && self.scratchpad_rect(hub, r_outer).expand(8.0).contains(local);

        let over_hud = in_wheel || in_hero || in_settings || in_pad || self.dragging_edge;
        let want_passthrough = !over_hud;
        if self.last_passthrough != Some(want_passthrough) {
            win_native::set_window_passthrough(self.hwnd, want_passthrough);
            self.last_passthrough = Some(want_passthrough);
        }
        (over_hud, in_wheel || in_hero)
    }

    fn scratchpad_rect(&self, hub: Pos2, r_outer: f32) -> Rect {
        let s = self.config.hud_scale;
        let hero = self.hero_rect(hub, r_outer);
        Rect::from_min_size(Pos2::new(hero.left(), hero.top() - 96.0 * s), Vec2::new(hero.width(), 86.0 * s))
    }

    fn spawn_ripple(&mut self, start_r: f32, color: Color32, thick: f32) {
        self.ripples.push(Ripple {
            radius: start_r,
            alpha: 0.9,
            color,
            thick,
        });
    }

    fn copy_module_formatted(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        raw: String,
        detail: &str,
        accent: Color32,
    ) {
        let text = match self.config.copy_format {
            CopyFormat::Raw => raw,
            CopyFormat::Markdown => format!("| {} | `{}` | {} |", title, raw, detail),
            CopyFormat::Json => {
                serde_json::json!({ "module": title, "value": raw, "detail": detail }).to_string()
            }
        };
        ctx.copy_text(text);
        self.copy_toast = Some((format!("COPIED {}", title), Instant::now()));
        self.sound
            .play_copy(self.config.sound_enabled, self.config.sound_volume);
        self.spawn_ripple(70.0 * self.config.hud_scale, accent, 3.0);
    }

    fn is_masked(&self, snap: &TelemetrySnapshot) -> bool {
        self.config.mask_sensitive || (self.config.auto_privacy_calls && snap.call_app_running)
    }

    fn module_view(
        &self,
        id: ModuleId,
        snap: &TelemetrySnapshot,
    ) -> (&'static str, String, String, String, Color32) {
        let p = self.config.active_palette();
        let masked = self.is_masked(snap);
        match id {
            ModuleId::LocalIp => {
                let v6_tag = if snap.local_ipv6.is_some() { "IPv6 ON" } else { "IPv4" };
                (
                    "LAN IP",
                    mask_ip(&snap.local_ip, masked),
                    format!("/{} • {} • {}", snap.cidr, v6_tag, shorten(&snap.adapter_name, 14)),
                    snap.local_ip.clone(),
                    if snap.online { p.ok } else { p.alert },
                )
            }
            ModuleId::PublicIp => {
                let age = if snap.public_ip_fetching {
                    "Syncing external IP…".to_string()
                } else {
                    format!("{}s ago • {} • hist {}", snap.public_ip_age_secs, snap.geo_asn, snap.ip_history.len())
                };
                (
                    "PUBLIC IP",
                    mask_ip(&snap.public_ip, masked),
                    age,
                    snap.public_ip.clone(),
                    if snap.public_ip == "Unavailable" { p.alert } else { p.accent },
                )
            }
            ModuleId::GeoAsn => (
                "GEO / ASN",
                shorten(&snap.geo_location, 20),
                format!("{} • {}", shorten(&snap.geo_isp, 18), snap.geo_asn),
                format!("{} | {} | {}", snap.geo_location, snap.geo_isp, snap.geo_asn),
                p.secondary,
            ),
            ModuleId::VpnStatus => {
                let status = if snap.vpn_active { "TUNNELED" } else { "DIRECT" };
                let sub = if snap.vpn_active {
                    format!("NIC: {}", shorten(&snap.vpn_name, 22))
                } else {
                    "No virtual VPN adapter active".to_string()
                };
                (
                    "VPN / TUN",
                    status.to_string(),
                    sub,
                    format!("{} ({})", status, snap.vpn_name),
                    if snap.vpn_active { p.ok } else { p.warn },
                )
            }
            ModuleId::Gateway => (
                "GATEWAY",
                mask_ip(&snap.gateway, masked),
                format!("Default route • RTT {}", fmt_rtt(snap.ping_gw_ms)),
                snap.gateway.clone(),
                p.accent_soft,
            ),
            ModuleId::DnsServers => {
                let primary = snap
                    .dns_servers
                    .first()
                    .map(|s| mask_ip(s, masked))
                    .unwrap_or_else(|| "—".to_string());
                let extra = if snap.dns_servers.len() > 1 {
                    format!("{} • +{} more", snap.dns_tag, snap.dns_servers.len() - 1)
                } else {
                    format!("Provider: {}", snap.dns_tag)
                };
                let raw = if snap.dns_servers.is_empty() {
                    "—".to_string()
                } else {
                    snap.dns_servers.join(", ")
                };
                ("DNS", primary, extra, raw, p.accent)
            }
            ModuleId::Traffic => (
                "TRAFFIC",
                format!("↓ {}", format_rate(snap.rx_bps)),
                format!("↑ {} • NIC: {}", format_rate(snap.tx_bps), shorten(&self.config.selected_nic, 10)),
                format!(
                    "RX: {} | TX: {} | Session: ↓{} ↑{}",
                    format_rate(snap.rx_bps),
                    format_rate(snap.tx_bps),
                    format_bytes_short(snap.session_rx_bytes),
                    format_bytes_short(snap.session_tx_bytes)
                ),
                p.ok,
            ),
            ModuleId::Latency => {
                let val = fmt_rtt(snap.ping_wan_ms.or(snap.ping_google_ms));
                let col = match snap.ping_wan_ms.or(snap.ping_google_ms) {
                    Some(ms) if ms < 45.0 => p.ok,
                    Some(ms) if ms < 110.0 => p.warn,
                    _ => p.alert,
                };
                let detail = format!(
                    "GW {} • CF {} • J {:.1}ms • Loss {:.0}%",
                    fmt_rtt_short(snap.ping_gw_ms),
                    fmt_rtt_short(snap.ping_wan_ms),
                    snap.jitter_ms,
                    snap.loss_pct
                );
                ("LATENCY", val.clone(), detail.clone(), detail, col)
            }
            ModuleId::ListenPorts => {
                let count = snap.listening_ports.len();
                let preview = if count == 0 {
                    "None".to_string()
                } else {
                    snap.listening_ports
                        .iter()
                        .take(3)
                        .map(|(pt, _pid, nm, lan)| format!(":{}{} {}", pt, if *lan { "*" } else { "" }, shorten(nm, 7)))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let raw = snap
                    .listening_ports
                    .iter()
                    .map(|(pt, pid, nm, lan)| format!("{}:{}:{}:{}", pt, if *lan { "LAN" } else { "LO" }, pid, nm))
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    "LISTEN PORTS",
                    format!("{} open", count),
                    preview,
                    raw,
                    if count > 20 { p.warn } else { p.accent },
                )
            }
            ModuleId::ActiveSockets => {
                let top = snap
                    .top_procs
                    .iter()
                    .take(2)
                    .map(|(nm, cnt)| format!("{}({})", shorten(nm, 10), cnt))
                    .collect::<Vec<_>>()
                    .join(" ");
                let detail = if top.is_empty() {
                    format!("WAIT {} • {} peers", snap.time_wait_count, snap.unique_remote_peers)
                } else {
                    format!("Top: {} • {} peers", top, snap.unique_remote_peers)
                };
                (
                    "SOCKETS",
                    format!("{} ESTAB", snap.established_count),
                    detail.clone(),
                    format!("ESTAB {} | WAIT {} | {}", snap.established_count, snap.time_wait_count, top),
                    p.secondary,
                )
            }
            ModuleId::NicMac => {
                let speed = if snap.link_mbps > 0 {
                    format!("{} Mbps • {}", snap.link_mbps, shorten(&snap.adapter_name, 16))
                } else {
                    shorten(&snap.adapter_name, 26)
                };
                (
                    "NIC / MAC",
                    mask_mac(&snap.mac_address, masked),
                    speed,
                    format!("{} ({} Mbps, {})", snap.adapter_name, snap.link_mbps, snap.mac_address),
                    p.accent_soft,
                )
            }
            ModuleId::SystemStats => (
                "SYS LOAD",
                format!("CPU {:>4.1}%", snap.cpu_pct),
                format!(
                    "RAM {:.1}/{:.1}G ({}%) • {}",
                    snap.ram_used_gb,
                    snap.ram_total_gb,
                    snap.ram_pct,
                    format_uptime(snap.uptime_secs)
                ),
                format!("CPU {:.1}% | RAM {}% | Up {}", snap.cpu_pct, snap.ram_pct, format_uptime(snap.uptime_secs)),
                if snap.cpu_pct > 85.0 { p.alert } else { p.ok },
            ),
            ModuleId::SubnetHost => (
                "SUBNET / ID",
                shorten(&snap.hostname, 18),
                format!("{} (/{}) • {}", snap.subnet_mask, snap.cidr, snap.os_arch),
                format!("{} | {} (/{})", snap.hostname, snap.subnet_mask, snap.cidr),
                p.accent,
            ),
            ModuleId::WifiSignal => {
                let val = match snap.wifi_signal_pct {
                    Some(pct) => format!("{}% SIG", pct),
                    None => "WIRED / OFF".to_string(),
                };
                let ssid = if masked && snap.wifi_ssid != "Wired / Off" {
                    "••••••".to_string()
                } else {
                    shorten(&snap.wifi_ssid, 12)
                };
                let detail = format!("{} • {} • CH {}", ssid, snap.wifi_band, snap.wifi_channel);
                let col = match snap.wifi_signal_pct {
                    Some(pct) if pct >= 65 => p.ok,
                    Some(pct) if pct >= 35 => p.warn,
                    Some(_) => p.alert,
                    None => p.accent_soft,
                };
                ("WI-FI", val, detail.clone(), detail, col)
            }
            ModuleId::ClockUtc => {
                let now = tools::now_unix_secs();
                let utc = tools::format_utc_clock(now);
                let local = tools::format_local_clock(now, snap.tz_offset_secs);
                (
                    "UTC / LOCAL",
                    utc.clone(),
                    format!("Local: {} • Unix {}", local, now),
                    format!("{} | Local {} | Unix {}", utc, local, now),
                    p.accent,
                )
            }
            ModuleId::Battery => {
                let val = if !snap.bat_present {
                    "AC POWER".to_string()
                } else if snap.bat_charging {
                    format!("⚡ {}%", snap.bat_pct)
                } else {
                    format!("{}%", snap.bat_pct)
                };
                let sub = {
                    let rate_txt = match snap.bat_rate_pct_hr {
                        Some(r) if r.abs() >= 0.5 => format!(" • {:+.0}%/h", r),
                        _ => String::new(),
                    };
                    if let Some(m) = snap.bat_mins_left {
                        format!("{}h {:02}m{} • {}", m / 60, m % 60, rate_txt, shorten(&snap.power_plan, 12))
                    } else {
                        format!("{}{}", shorten(&snap.power_plan, 18), rate_txt)
                    }
                };
                let col = if snap.bat_present && snap.bat_pct < 20 && !snap.bat_charging {
                    p.alert
                } else if snap.bat_charging || !snap.bat_present {
                    p.ok
                } else {
                    p.accent
                };
                ("POWER", val, sub.clone(), sub, col)
            }
            ModuleId::SecurityPosture => (
                "SEC POSTURE",
                snap.firewall_summary.clone(),
                format!("hosts entries: {} • alerts: {}", snap.hosts_entries, snap.alert_log.len()),
                format!("{} | hosts: {}", snap.firewall_summary, snap.hosts_entries),
                if snap.firewall_all_on { p.ok } else { p.warn },
            ),
            ModuleId::SessionQuota => {
                let total = snap.session_rx_bytes + snap.session_tx_bytes;
                (
                    "DATA METER",
                    format_bytes_short(total),
                    format!(
                        "↓{} ↑{} • All {}",
                        format_bytes_short(snap.session_rx_bytes),
                        format_bytes_short(snap.session_tx_bytes),
                        format_bytes_short(snap.total_rx_bytes + snap.total_tx_bytes)
                    ),
                    format!("Session {} (RX {} / TX {})", format_bytes_short(total), format_bytes_short(snap.session_rx_bytes), format_bytes_short(snap.session_tx_bytes)),
                    p.accent,
                )
            }
            ModuleId::GpuStats => {
                if snap.gpu_available {
                    let val = format!("{:.0}%  {:.0}°C", snap.gpu_load_pct, snap.gpu_temp_c);
                    let detail = format!("{} • VRAM {:.0}/{:.0}MB", shorten(&snap.gpu_name, 14), snap.gpu_vram_used_mb, snap.gpu_vram_total_mb);
                    let col = if snap.gpu_temp_c >= 82.0 { p.alert } else if snap.gpu_temp_c >= 70.0 { p.warn } else { p.ok };
                    ("GPU / TEMP", val, detail.clone(), detail, col)
                } else {
                    ("GPU / TEMP", "N/A".to_string(), "Open wheel to sample NVIDIA GPU".to_string(), "N/A".to_string(), p.text_muted)
                }
            }
            ModuleId::DiskSpace => {
                if let Some((drv, free, total)) = snap.disks.first() {
                    let pct_free = if *total > 0.0 { (*free / *total) * 100.0 } else { 0.0 };
                    let val = format!("{} {:.0} GB", drv, free);
                    let more: String = snap.disks.iter().skip(1).take(2).map(|(d, f, _)| format!("{} {:.0}G", d, f)).collect::<Vec<_>>().join(" ");
                    let detail = if more.is_empty() {
                        format!("{:.0}% free of {:.0} GB", pct_free, total)
                    } else {
                        format!("{:.0}% free • {}", pct_free, more)
                    };
                    let col = if pct_free < 10.0 { p.alert } else if pct_free < 20.0 { p.warn } else { p.ok };
                    ("DISK SPACE", val, detail.clone(), detail, col)
                } else {
                    ("DISK SPACE", "—".to_string(), "Reading drives...".to_string(), "—".to_string(), p.text_muted)
                }
            }
        }
    }

    fn wheel_value_short(&self, id: ModuleId, snap: &TelemetrySnapshot) -> String {
        let masked = self.is_masked(snap);
        match id {
            ModuleId::LocalIp => mask_ip(&snap.local_ip, masked),
            ModuleId::PublicIp => mask_ip(&snap.public_ip, masked),
            ModuleId::GeoAsn => shorten(&snap.geo_location, 14),
            ModuleId::VpnStatus => if snap.vpn_active { "TUNNEL" } else { "DIRECT" }.to_string(),
            ModuleId::Gateway => mask_ip(&snap.gateway, masked),
            ModuleId::DnsServers => snap.dns_tag.clone(),
            ModuleId::Traffic => format!("↓{}", format_rate(snap.rx_bps)),
            ModuleId::Latency => fmt_rtt(snap.ping_wan_ms.or(snap.ping_google_ms)),
            ModuleId::ListenPorts => format!("{} open", snap.listening_ports.len()),
            ModuleId::ActiveSockets => format!("{} est", snap.established_count),
            ModuleId::NicMac => mask_mac(&snap.mac_address, masked),
            ModuleId::SystemStats => format!("{:.0}%/{}%", snap.cpu_pct, snap.ram_pct),
            ModuleId::SubnetHost => format!("/{} {}", snap.cidr, shorten(&snap.hostname, 8)),
            ModuleId::WifiSignal => snap.wifi_signal_pct.map(|p| format!("{}%", p)).unwrap_or_else(|| "Wired".to_string()),
            ModuleId::ClockUtc => tools::format_utc_clock(tools::now_unix_secs()).replace(" UTC", "Z"),
            ModuleId::Battery => if snap.bat_present { format!("{}%", snap.bat_pct) } else { "AC".to_string() },
            ModuleId::SecurityPosture => snap.firewall_summary.clone(),
            ModuleId::SessionQuota => format_bytes_short(snap.session_rx_bytes + snap.session_tx_bytes),
            ModuleId::GpuStats => if snap.gpu_available { format!("{:.0}% {:.0}°C", snap.gpu_load_pct, snap.gpu_temp_c) } else { "N/A".to_string() },
            ModuleId::DiskSpace => snap.disks.first().map(|(d, f, _)| format!("{} {:.0}G", d, f)).unwrap_or_else(|| "—".to_string()),
        }
    }

    fn draw_half_disc(&self, p: &Painter, hub: Pos2, radius: f32, fill: Color32, stroke: Stroke, segs: usize) {
        let dir = self.dir();
        let mut pts = Vec::with_capacity(segs + 2);
        pts.push(hub);
        for i in 0..=segs {
            let a = -PI * 0.5 + (i as f32 / segs as f32) * PI;
            pts.push(Pos2::new(hub.x + dir * radius * a.cos(), hub.y + radius * a.sin()));
        }
        p.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
        if stroke.width > 0.0 {
            self.draw_half_arc(p, hub, radius, -PI * 0.5, PI * 0.5, stroke, segs);
        }
    }

    fn draw_half_arc(&self, p: &Painter, hub: Pos2, radius: f32, a0: f32, a1: f32, stroke: Stroke, segs: usize) {
        let dir = self.dir();
        let pts: Vec<Pos2> = (0..=segs)
            .map(|i| {
                let a = a0 + (a1 - a0) * (i as f32 / segs as f32);
                Pos2::new(hub.x + dir * radius * a.cos(), hub.y + radius * a.sin())
            })
            .collect();
        p.add(Shape::line(pts, stroke));
    }

    fn pt(&self, hub: Pos2, radius: f32, offset_angle: f32) -> Pos2 {
        Pos2::new(hub.x + self.dir() * radius * offset_angle.cos(), hub.y + radius * offset_angle.sin())
    }

    fn draw_collapsed_box(&self, p: &Painter, hub: Pos2, snap: &TelemetrySnapshot, pal: ThemePalette) {
        let s = self.config.hud_scale;
        let op = self.config.glass_opacity;
        let alpha_fade = (1.0 - self.expand / 0.25).clamp(0.0, 1.0) * op;
        if alpha_fade <= 0.02 {
            return;
        }
        let pulse = 0.5 + 0.5 * (self.time_sec * 2.6).sin();
        let slide = (1.0 - (alpha_fade / op.max(0.1)).min(1.0)) * 30.0 * s;
        let base_rect = self.collapsed_box_rect(hub);
        let rect = base_rect.translate(Vec2::new(-self.dir() * slide, 0.0));
        let is_right = self.config.dock_side == DockSide::Right;
        let border_col = if snap.egress_mismatch { pal.alert } else { pal.accent };

        if self.config.edge_strip_mode {
            let strip_col = if snap.egress_mismatch { pal.alert } else if snap.vpn_active { pal.ok } else { pal.accent };
            p.rect_filled(rect.expand(3.0 * s), 5.0, with_alpha(strip_col, ((22.0 + pulse * 14.0) * alpha_fade) as u8));
            p.rect_filled(rect, 4.0, with_alpha(strip_col, ((190.0 + pulse * 60.0) * alpha_fade) as u8));
            return;
        }

        let corner = if is_right {
            egui::CornerRadius { nw: (11.0 * s) as u8, sw: (11.0 * s) as u8, ne: 0, se: 0 }
        } else {
            egui::CornerRadius { nw: 0, sw: 0, ne: (11.0 * s) as u8, se: (11.0 * s) as u8 }
        };

        p.rect_filled(
            rect.expand(4.0 * s),
            egui::CornerRadius {
                nw: corner.nw.saturating_add((4.0 * s) as u8),
                sw: corner.sw.saturating_add((4.0 * s) as u8),
                ne: corner.ne.saturating_add((4.0 * s) as u8),
                se: corner.se.saturating_add((4.0 * s) as u8),
            },
            with_alpha(border_col, ((22.0 + pulse * 10.0) * alpha_fade) as u8),
        );

        let bg = Color32::from_rgba_unmultiplied(pal.bg_deep.r(), pal.bg_deep.g(), pal.bg_deep.b(), (250.0 * alpha_fade) as u8);
        p.rect_filled(rect, corner, bg);
        p.rect_stroke(rect, corner, Stroke::new(1.5_f32, with_alpha(border_col, (228.0 * alpha_fade) as u8)), StrokeKind::Inside);

        let bar_x = if is_right { rect.left() + 3.0 * s } else { rect.right() - 6.0 * s };
        p.rect_filled(
            Rect::from_min_size(Pos2::new(bar_x, rect.top() + 10.0 * s), Vec2::new(3.0 * s, rect.height() - 20.0 * s)),
            2.0,
            with_alpha(border_col, ((205.0 + pulse * 50.0) * alpha_fade) as u8),
        );

        let sel_mod = self.config.enabled_modules.get(self.selected_idx).copied().unwrap_or(self.config.selected_module);
        let (title, value, _detail, _raw, status_col) = self.module_view(sel_mod, snap);
        let left_x = if is_right { rect.left() + 13.0 * s } else { rect.left() + 11.0 * s };
        let led_col = if snap.egress_mismatch { pal.alert } else if snap.vpn_active { pal.ok } else if snap.online { status_col } else { pal.alert };

        if self.config.dual_collapsed_box {
            let (t2, v2, _, _, c2) = self.module_view(self.config.secondary_module, snap);
            p.circle_filled(Pos2::new(left_x + 2.5 * s, rect.top() + 14.0 * s), 2.3 * s, with_alpha(led_col, (255.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x + 9.0 * s, rect.top() + 14.0 * s), Align2::LEFT_CENTER, title, FontId::new(7.8 * s, FontFamily::Monospace), with_alpha(pal.accent, (240.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x, rect.top() + 27.0 * s), Align2::LEFT_CENTER, shorten(&value, 16), FontId::new(11.4 * s, FontFamily::Monospace), with_alpha(pal.text_primary, (255.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x, rect.top() + 44.0 * s), Align2::LEFT_CENTER, t2, FontId::new(7.8 * s, FontFamily::Monospace), with_alpha(c2, (235.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x, rect.top() + 57.0 * s), Align2::LEFT_CENTER, shorten(&v2, 16), FontId::new(11.4 * s, FontFamily::Monospace), with_alpha(pal.text_primary, (255.0 * alpha_fade) as u8));
        } else {
            let top_y = rect.top() + 17.0 * s;
            let bot_y = rect.top() + 38.0 * s;
            p.circle_filled(Pos2::new(left_x + 3.0 * s, top_y), 3.2 * s + pulse * 0.8 * s, with_alpha(led_col, (52.0 * alpha_fade) as u8));
            p.circle_filled(Pos2::new(left_x + 3.0 * s, top_y), 2.4 * s, with_alpha(led_col, (255.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x + 11.0 * s, top_y), Align2::LEFT_CENTER, title, FontId::new(8.6 * s, FontFamily::Monospace), with_alpha(pal.accent, (245.0 * alpha_fade) as u8));
            p.text(Pos2::new(left_x, bot_y), Align2::LEFT_CENTER, shorten(&value, 16), FontId::new(13.0 * s, FontFamily::Monospace), with_alpha(pal.text_primary, (255.0 * alpha_fade) as u8));
        }

        if snap.cam_active || snap.mic_active {
            let mut dx = rect.right() - 10.0 * s;
            if snap.cam_active {
                p.circle_filled(Pos2::new(dx, rect.top() + 10.0 * s), 3.2 * s, pal.alert);
                dx -= 9.0 * s;
            }
            if snap.mic_active {
                p.circle_filled(Pos2::new(dx, rect.top() + 10.0 * s), 3.2 * s, pal.warn);
            }
        }

        let graph_w = 78.0 * s;
        let graph_h = rect.height() - 18.0 * s;
        let gx = if is_right { rect.right() - graph_w - 10.0 * s } else { rect.right() - graph_w - 14.0 * s };
        let graph_rect = Rect::from_min_size(Pos2::new(gx, rect.center().y - graph_h * 0.5), Vec2::new(graph_w, graph_h));
        draw_module_live_graph(p, graph_rect, sel_mod, snap, pal, status_col, alpha_fade, false);

        let mut toast_y_off = 28.0 * s;
        if !self.config.scope_label.trim().is_empty() {
            let sr = Rect::from_min_size(Pos2::new(rect.left(), rect.top() - 20.0 * s), Vec2::new(rect.width(), 17.0 * s));
            p.rect_filled(sr, 4.0, with_alpha(pal.bg_deep, 238));
            p.rect_stroke(sr, 4.0, Stroke::new(0.8_f32, with_alpha(pal.accent_soft, 160)), StrokeKind::Inside);
            p.text(sr.center(), Align2::CENTER_CENTER, shorten(&self.config.scope_label, 34), FontId::new(7.8 * s, FontFamily::Monospace), pal.accent);
            toast_y_off += 21.0 * s;
        }

        if let Some((ref msg, crit, ts)) = self.alert_toast {
            if ts.elapsed().as_secs_f32() < 4.0 {
                let col = if crit { pal.alert } else { pal.warn };
                let tr = Rect::from_min_size(Pos2::new(rect.left(), rect.top() - toast_y_off), Vec2::new(rect.width(), 22.0 * s));
                p.rect_filled(tr, 6.0, with_alpha(pal.bg_deep, 245));
                p.rect_stroke(tr, 6.0, Stroke::new(1.2_f32, col), StrokeKind::Inside);
                p.text(tr.center(), Align2::CENTER_CENTER, shorten(msg, 30), FontId::new(9.0 * s, FontFamily::Monospace), col);
            }
        }
    }

    fn draw_expanded_wheel(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        p: &Painter,
        hub: Pos2,
        snap: &TelemetrySnapshot,
        pal: ThemePalette,
    ) {
        let s = self.config.hud_scale;
        let vis = self.wheel_vis() * self.config.glass_opacity;
        if vis <= 0.02 {
            return;
        }
        let r = self.outer_radius();
        let dir = self.dir();
        let slide = (1.0 - ease_out_cubic(vis)) * 130.0 * s;
        let hub = Pos2::new(hub.x - dir * slide, hub.y);

        // Smooth single-pass soft neon outer rim (zero stripes!)
        self.draw_half_arc(p, hub, r + 7.0 * s, -PI * 0.5, PI * 0.5, Stroke::new(14.0 * s, with_alpha(pal.accent, (18.0 * vis) as u8)), 72);
        self.draw_half_arc(p, hub, r + 3.0 * s, -PI * 0.5, PI * 0.5, Stroke::new(5.5 * s, with_alpha(pal.accent, (32.0 * vis) as u8)), 72);

        // Frosted glass wheel body
        self.draw_half_disc(p, hub, r, with_alpha(pal.bg_deep, (248.0 * vis) as u8), Stroke::new(2.0_f32, with_alpha(pal.accent, (225.0 * vis) as u8)), 84);
        self.draw_half_disc(p, hub, r * 0.88, with_alpha(pal.bg_surface, (95.0 * vis) as u8), Stroke::new(1.0_f32, with_alpha(pal.accent_soft, (42.0 * vis) as u8)), 72);
        self.draw_half_disc(p, hub, r * 0.59, with_alpha(pal.bg_deep, (185.0 * vis) as u8), Stroke::new(1.1_f32, with_alpha(pal.accent, (78.0 * vis) as u8)), 64);

        // Animated radar sweep
        if self.config.show_radar && vis > 0.25 {
            let sweep_center = (self.time_sec * 0.85).sin() * 1.15;
            for k in 0..8 {
                let frac = k as f32 / 8.0;
                let a0 = (sweep_center - 0.34 + frac * 0.34).clamp(-PI * 0.49, PI * 0.49);
                let a1 = (a0 + 0.055).clamp(-PI * 0.49, PI * 0.49);
                self.draw_half_arc(
                    p,
                    hub,
                    r - 4.0 * s,
                    a0,
                    a1,
                    Stroke::new((3.4 * s) * (0.35 + 0.65 * frac), with_alpha(pal.accent, ((14.0 + 145.0 * frac) * vis) as u8)),
                    8,
                );
            }
        }

        // Precision rotating bezel ticks
        let tick_r_out = r - 7.0 * s;
        let phase = -self.scroll_pos * 0.19;
        let total_ticks = 56;
        for i in 0..total_ticks {
            let a = wrap_pi((i as f32 / total_ticks as f32) * TAU + phase);
            if a.abs() > PI * 0.485 {
                continue;
            }
            let is_major = i % 4 == 0;
            let len = if is_major { 9.5 * s } else { 4.2 * s };
            let col = if is_major {
                with_alpha(pal.accent, (185.0 * vis) as u8)
            } else {
                with_alpha(pal.text_muted, (78.0 * vis) as u8)
            };
            p.line_segment([self.pt(hub, tick_r_out, a), self.pt(hub, tick_r_out - len, a)], Stroke::new(if is_major { 1.6_f32 } else { 1.0_f32 }, col));
        }

        // Curved live RX/TX sparkline ribbon
        if self.config.show_sparkline && vis > 0.35 && snap.rx_history.len() >= 2 {
            let base_r = r * 0.535;
            let max_amp = 9.5 * s;
            let max_val = snap.rx_history.iter().chain(snap.tx_history.iter()).copied().fold(2048.0_f32, f32::max);
            self.draw_half_arc(p, hub, base_r, -PI * 0.44, PI * 0.44, Stroke::new(1.0_f32, with_alpha(pal.accent_soft, (42.0 * vis) as u8)), 56);
            let rx_vals: Vec<f32> = snap.rx_history.iter().map(|v| (*v / max_val).sqrt().clamp(0.0, 1.0)).collect();
            let tx_vals: Vec<f32> = snap.tx_history.iter().map(|v| (*v / max_val).sqrt().clamp(0.0, 1.0)).collect();
            p.add(Shape::line(smooth_polar_wave(dir, hub, base_r, max_amp, &rx_vals), Stroke::new(1.8_f32, with_alpha(pal.accent, (205.0 * vis) as u8))));
            p.add(Shape::line(smooth_polar_wave(dir, hub, base_r, -max_amp * 0.58, &tx_vals), Stroke::new(1.3_f32, with_alpha(pal.secondary, (165.0 * vis) as u8))));
        }

        // Radial scrollable module capsules
        let count = self.config.enabled_modules.len().max(1);
        let slot_step = 0.36_f32;
        let slot_r = r * 0.765;
        let mut clicked_copy: Option<(String, &'static str, String)> = None;
        let mut clicked_focus: Option<usize> = None;

        for (i, mod_id) in self.config.enabled_modules.iter().enumerate() {
            let diff = wrap_ring_diff(i as f32 - self.scroll_pos, count as f32);
            let angle = diff * slot_step;
            if angle.abs() > 1.38 {
                continue;
            }
            let focus = (1.0 - (diff.abs() / 0.82)).clamp(0.0, 1.0);
            let fade = (1.0 - (angle.abs() / 1.38).powf(1.85)).clamp(0.0, 1.0) * vis;
            let center = self.pt(hub, slot_r + focus * 8.0 * s, angle);
            let pill_w = (96.0 + focus * 24.0) * s;
            let pill_h = (27.0 + focus * 8.0) * s;
            let pill = Rect::from_center_size(center, Vec2::new(pill_w, pill_h));

            let resp = ui.interact(pill, egui::Id::new(("dial_slot", i)), Sense::click());
            let hovered = resp.hovered();
            if focus > 0.55 {
                p.rect_filled(pill.expand(3.0 * s), (pill_h * 0.5).min(14.0), with_alpha(pal.accent, (36.0 * focus * fade) as u8));
            }
            p.rect_filled(
                pill,
                (pill_h * 0.45).min(12.0),
                with_alpha(if focus > 0.6 { pal.bg_card } else { pal.bg_surface }, ((125.0 + focus * 120.0 + if hovered { 25.0 } else { 0.0 }) * fade).min(250.0) as u8),
            );
            p.rect_stroke(
                pill,
                (pill_h * 0.45).min(12.0),
                Stroke::new(if focus > 0.6 { 1.8_f32 } else { 1.0_f32 }, with_alpha(if focus > 0.6 { pal.accent } else { pal.accent_soft }, ((115.0 + focus * 140.0) * fade).min(255.0) as u8)),
                StrokeKind::Middle,
            );
            if focus > 0.55 {
                p.circle_filled(Pos2::new(pill.left() + 8.5 * s, pill.center().y), 2.5 * s, with_alpha(pal.accent, (255.0 * fade) as u8));
            }
            let val_short = self.wheel_value_short(*mod_id, snap);
            p.text(
                Pos2::new(center.x + if focus > 0.55 { 4.5 * s } else { 0.0 }, center.y - 5.2 * s),
                Align2::CENTER_CENTER,
                mod_id.short_code(),
                FontId::new((8.0 + focus * 1.4) * s, FontFamily::Monospace),
                with_alpha(if focus > 0.6 { pal.accent } else { pal.text_muted }, (248.0 * fade) as u8),
            );
            p.text(
                Pos2::new(center.x + if focus > 0.55 { 4.5 * s } else { 0.0 }, center.y + 6.0 * s),
                Align2::CENTER_CENTER,
                shorten(&val_short, 16),
                FontId::new((8.3 + focus * 1.5) * s, FontFamily::Monospace),
                with_alpha(pal.text_primary, (250.0 * fade) as u8),
            );

            if resp.clicked() {
                if i == self.selected_idx {
                    let (lbl, _, detail, raw, _) = self.module_view(*mod_id, snap);
                    clicked_copy = Some((raw, lbl, detail));
                } else {
                    clicked_focus = Some(i);
                }
            }
        }

        if let Some(target_i) = clicked_focus {
            self.selected_idx = target_i;
            if let Some(&mod_id) = self.config.enabled_modules.get(target_i) {
                self.config.selected_module = mod_id;
                self.config.save();
            }
            self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
            self.spawn_ripple(r * 0.62, pal.accent, 2.0);
        }
        if let Some((raw, lbl, detail)) = clicked_copy {
            self.copy_module_formatted(ctx, lbl, raw, &detail, pal.ok);
        }

        // Focal needle chevron
        let tip = self.pt(hub, r + 5.5 * s, 0.0);
        p.add(Shape::convex_polygon(
            vec![tip, Pos2::new(tip.x - dir * 13.5 * s, tip.y - 7.8 * s), Pos2::new(tip.x - dir * 13.5 * s, tip.y + 7.8 * s)],
            with_alpha(pal.accent, (250.0 * vis) as u8),
            Stroke::new(1.0_f32, with_alpha(Color32::WHITE, (190.0 * vis) as u8)),
        ));

        for rip in &self.ripples {
            self.draw_half_arc(p, hub, rip.radius, -PI * 0.48, PI * 0.48, Stroke::new(rip.thick, with_alpha(rip.color, (rip.alpha * 190.0 * vis) as u8)), 48);
        }

        self.draw_inner_hub(ui, p, hub, r * 0.465, snap, pal, vis);
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_inner_hub(
        &mut self,
        ui: &mut egui::Ui,
        p: &Painter,
        hub: Pos2,
        hub_r: f32,
        snap: &TelemetrySnapshot,
        pal: ThemePalette,
        vis: f32,
    ) {
        let s = self.config.hud_scale;
        let dir = self.dir();

        let drag_rect = if dir < 0.0 {
            Rect::from_min_max(Pos2::new(hub.x - hub_r * 0.92, hub.y - hub_r * 0.72), Pos2::new(hub.x, hub.y + hub_r * 0.72))
        } else {
            Rect::from_min_max(Pos2::new(hub.x, hub.y - hub_r * 0.72), Pos2::new(hub.x + hub_r * 0.92, hub.y + hub_r * 0.72))
        };
        let drag_resp = ui.interact(drag_rect, egui::Id::new("hub_drag"), Sense::drag());
        if drag_resp.drag_started() {
            if let Some((_, cy)) = win_native::cursor_pos() {
                self.dragging_edge = true;
                self.drag_start_cursor_y = cy;
                self.drag_start_offset = self.config.y_offset_ratio;
            }
        }
        if drag_resp.dragged() && self.dragging_edge {
            if let Some((_, cy)) = win_native::cursor_pos() {
                let mon = self.active_monitor();
                let delta_ratio = (cy - self.drag_start_cursor_y) as f32 / mon.height.max(1) as f32;
                self.config.y_offset_ratio = (self.drag_start_offset + delta_ratio).clamp(-0.38, 0.38);
            }
        }
        if drag_resp.drag_stopped() {
            self.dragging_edge = false;
            self.config.save();
        }

        self.draw_half_disc(p, hub, hub_r, with_alpha(pal.bg_deep, (250.0 * vis) as u8), Stroke::new(1.8_f32, with_alpha(pal.accent, (208.0 * vis) as u8)), 48);

        let text_x = hub.x + dir * (hub_r * 0.50);
        let masked = self.is_masked(snap);
        let status_col = if snap.vpn_active { pal.ok } else if snap.online { pal.accent } else { pal.alert };
        p.text(Pos2::new(text_x, hub.y - 45.0 * s), Align2::CENTER_CENTER, if snap.vpn_active { "● VPN" } else if snap.online { "● LIVE" } else { "● OFF" }, FontId::new(8.2 * s, FontFamily::Monospace), with_alpha(status_col, (250.0 * vis) as u8));
        p.text(Pos2::new(text_x, hub.y - 29.0 * s), Align2::CENTER_CENTER, "LAN", FontId::new(7.4 * s, FontFamily::Monospace), with_alpha(pal.text_muted, (215.0 * vis) as u8));
        p.text(Pos2::new(text_x, hub.y - 16.0 * s), Align2::CENTER_CENTER, shorten(&mask_ip(&snap.local_ip, masked), 16), FontId::new(8.4 * s, FontFamily::Monospace), with_alpha(pal.text_primary, (252.0 * vis) as u8));
        p.text(Pos2::new(text_x, hub.y + 3.0 * s), Align2::CENTER_CENTER, "PUBLIC", FontId::new(7.4 * s, FontFamily::Monospace), with_alpha(pal.text_muted, (215.0 * vis) as u8));
        p.text(Pos2::new(text_x, hub.y + 16.0 * s), Align2::CENTER_CENTER, shorten(&mask_ip(&snap.public_ip, masked), 16), FontId::new(8.4 * s, FontFamily::Monospace), with_alpha(pal.accent, (252.0 * vis) as u8));

        let icon_y = hub.y + 39.0 * s;
        let btn_r = 10.5 * s;
        let spacing = 22.0 * s;
        let cx0 = hub.x + dir * (hub_r * 0.16);
        let btns = [
            (Pos2::new(cx0, icon_y), "gear"),
            (Pos2::new(cx0 + dir * spacing, icon_y), "refresh"),
            (Pos2::new(cx0 + dir * spacing * 2.0, icon_y), "eye"),
            (Pos2::new(cx0 + dir * spacing * 3.0, icon_y), "pin"),
        ];
        for (center, kind) in btns {
            let rect = Rect::from_center_size(center, Vec2::splat(btn_r * 2.0));
            let resp = ui.interact(rect, egui::Id::new(("hub_btn", kind)), Sense::click());
            let active = (kind == "gear" && self.settings_open)
                || (kind == "eye" && self.config.mask_sensitive)
                || (kind == "pin" && self.config.pinned_open);
            let col = if active || resp.hovered() { pal.accent } else { pal.text_muted };
            p.circle_filled(center, btn_r, with_alpha(if active { pal.bg_card } else { pal.bg_surface }, (235.0 * vis) as u8));
            p.circle_stroke(center, btn_r, Stroke::new(if active || resp.hovered() { 1.4_f32 } else { 0.9_f32 }, with_alpha(col, (190.0 * vis) as u8)));
            match kind {
                "gear" => icons::draw_gear(p, center, 5.8 * s, with_alpha(col, (255.0 * vis) as u8)),
                "refresh" => icons::draw_refresh(p, center, 5.5 * s, with_alpha(col, (255.0 * vis) as u8), if snap.public_ip_fetching { self.time_sec * 6.0 } else { 0.0 }),
                "eye" => icons::draw_eye(p, center, 5.6 * s, with_alpha(col, (255.0 * vis) as u8), self.config.mask_sensitive),
                "pin" => icons::draw_pin(p, center, 5.5 * s, with_alpha(col, (255.0 * vis) as u8), self.config.pinned_open),
                _ => {}
            }
            if resp.clicked() {
                match kind {
                    "gear" => {
                        self.settings_open = !self.settings_open;
                        self.sound.play_pop_open(self.config.sound_enabled, self.config.sound_volume);
                    }
                    "refresh" => {
                        self.telemetry.trigger_public_refresh();
                        self.spawn_ripple(hub_r + 6.0, pal.accent, 2.2);
                        self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
                    }
                    "eye" => {
                        self.config.mask_sensitive = !self.config.mask_sensitive;
                        self.config.save();
                        self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
                    }
                    "pin" => {
                        self.config.pinned_open = !self.config.pinned_open;
                        self.config.save();
                        self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
                    }
                    _ => {}
                }
            }
        }
    }

    fn draw_hero_card(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        p: &Painter,
        hub: Pos2,
        snap: &TelemetrySnapshot,
        pal: ThemePalette,
    ) {
        let vis = self.wheel_vis() * self.config.glass_opacity;
        if vis <= 0.02 {
            return;
        }
        let s = self.config.hud_scale;
        let r_outer = self.outer_radius();
        let slide = (1.0 - ease_out_cubic(vis)) * 90.0 * s;
        let card = self.hero_rect(hub, r_outer).translate(Vec2::new(-self.dir() * slide, 0.0));

        let mod_id = self.config.enabled_modules.get(self.selected_idx).copied().unwrap_or(ModuleId::LocalIp);
        let (title, value, detail, copy_raw, status_col) = self.module_view(mod_id, snap);

        let resp = ui.interact(card, egui::Id::new("hero_card"), Sense::click());
        let hovered = resp.hovered();

        p.rect_filled(card.expand(4.0 * s), 14.0 * s, with_alpha(pal.accent, ((18.0 + if hovered { 18.0 } else { 0.0 }) * vis) as u8));
        p.rect_filled(card, 11.0 * s, with_alpha(pal.bg_card, (248.0 * vis) as u8));
        p.rect_stroke(card, 11.0 * s, Stroke::new(if hovered { 1.8_f32 } else { 1.3_f32 }, with_alpha(if hovered { pal.accent } else { pal.accent_soft }, (225.0 * vis) as u8)), StrokeKind::Middle);

        let bar_x = match self.config.dock_side {
            DockSide::Right => card.right() - 4.0 * s,
            DockSide::Left => card.left(),
        };
        p.rect_filled(Rect::from_min_size(Pos2::new(bar_x, card.top() + 14.0 * s), Vec2::new(4.0 * s, card.height() - 28.0 * s)), 2.0, with_alpha(status_col, (255.0 * vis) as u8));

        let left = card.left() + 14.0 * s;
        p.text(Pos2::new(left, card.top() + 17.0 * s), Align2::LEFT_CENTER, title, FontId::new(10.0 * s, FontFamily::Monospace), with_alpha(pal.accent, (250.0 * vis) as u8));
        let idx_str = format!("{:02}/{:02}", self.selected_idx + 1, self.config.enabled_modules.len().max(1));
        p.text(Pos2::new(card.right() - 14.0 * s, card.top() + 17.0 * s), Align2::RIGHT_CENTER, idx_str, FontId::new(9.5 * s, FontFamily::Monospace), with_alpha(pal.text_muted, (215.0 * vis) as u8));
        p.text(Pos2::new(left, card.top() + 43.0 * s), Align2::LEFT_CENTER, shorten(&value, 18), FontId::new(18.5 * s, FontFamily::Monospace), with_alpha(pal.text_primary, (255.0 * vis) as u8));
        p.text(Pos2::new(left, card.top() + 67.0 * s), Align2::LEFT_CENTER, shorten(&detail, 34), FontId::new(9.0 * s, FontFamily::Monospace), with_alpha(pal.text_muted, (225.0 * vis) as u8));

        // Large live GPU gradient filled area graph!
        let graph = Rect::from_min_max(Pos2::new(left, card.top() + 81.0 * s), Pos2::new(card.right() - 14.0 * s, card.bottom() - 27.0 * s));
        draw_module_live_graph(p, graph, mod_id, snap, pal, status_col, vis, true);

        let footer_y = card.bottom() - 14.0 * s;
        let show_toast = self.copy_toast.as_ref().filter(|(_, t)| t.elapsed().as_secs_f32() < 1.35).map(|(m, _)| m.clone());
        if let Some(msg) = show_toast {
            p.text(Pos2::new(left, footer_y), Align2::LEFT_CENTER, format!("OK: {}", msg), FontId::new(8.8 * s, FontFamily::Monospace), with_alpha(pal.ok, (255.0 * vis) as u8));
        } else {
            let fmt_tag = match self.config.copy_format {
                CopyFormat::Raw => "RAW",
                CopyFormat::Markdown => "MD",
                CopyFormat::Json => "JSON",
            };
            p.text(Pos2::new(left, footer_y), Align2::LEFT_CENTER, format!("SCROLL DIAL  •  CLICK COPY ({})", fmt_tag), FontId::new(8.0 * s, FontFamily::Monospace), with_alpha(if hovered { pal.accent } else { pal.text_muted }, (205.0 * vis) as u8));
        }
        icons::draw_copy(p, Pos2::new(card.right() - 20.0 * s, footer_y), 4.8 * s, with_alpha(if hovered { pal.accent } else { pal.text_muted }, (235.0 * vis) as u8));

        if resp.clicked() {
            self.copy_module_formatted(ctx, title, copy_raw, &detail, status_col);
        }
    }

    fn draw_pinned_scratchpad(&mut self, ctx: &egui::Context, hub: Pos2, pal: ThemePalette) {
        if !self.config.scratchpad_pinned {
            return;
        }
        let r = self.scratchpad_rect(hub, self.outer_radius());
        egui::Area::new(egui::Id::new("scratchpad_pin"))
            .fixed_pos(r.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(pal.bg_deep)
                    .stroke(Stroke::new(1.1_f32, with_alpha(pal.accent_soft, 180)))
                    .corner_radius(9.0)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(r.width() - 16.0);
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("NOTE").color(pal.accent).monospace().size(9.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(themed_btn("X", pal.text_muted, pal, false)).clicked() {
                                    self.config.scratchpad_pinned = false;
                                    self.config.save();
                                }
                            });
                        });
                        if ui.add(egui::TextEdit::multiline(&mut self.config.scratchpad).desired_rows(3).desired_width(f32::INFINITY).font(FontId::monospace(10.0))).changed() {
                            self.config.save();
                        }
                    });
            });
    }

    fn draw_settings_drawer(
        &mut self,
        ctx: &egui::Context,
        rect: Rect,
        hub: Pos2,
        snap: &TelemetrySnapshot,
        pal: ThemePalette,
    ) {
        if !self.settings_open && self.settings_anim <= 0.02 {
            return;
        }
        let target = if self.settings_open { 1.0 } else { 0.0 };
        self.settings_anim += (target - self.settings_anim) * 0.24;
        if self.settings_anim <= 0.02 {
            return;
        }
        let panel_rect = self.settings_rect(rect, hub, self.outer_radius());

        egui::Area::new(egui::Id::new("settings_drawer"))
            .fixed_pos(panel_rect.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(with_alpha(pal.bg_deep, (250.0 * self.settings_anim) as u8))
                    .stroke(Stroke::new(1.4_f32, with_alpha(pal.accent, (215.0 * self.settings_anim) as u8)))
                    .corner_radius(12.0)
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(panel_rect.width() - 24.0);
                        ui.set_height(panel_rect.height() - 24.0);

                        // Header
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("SIDESCROLL v4.0").color(pal.accent).monospace().strong().size(12.5));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(themed_btn("X", pal.text_muted, pal, false)).clicked() {
                                    self.settings_open = false;
                                }
                            });
                        });
                        ui.label(
                            egui::RichText::new("By Nilangshu Majhi • ISOAH Data Securities Pvt. Ltd.")
                                .color(pal.text_muted)
                                .size(8.4),
                        );

                        ui.add_space(4.0);
                        // 5 Clean Tabs
                        ui.horizontal(|ui| {
                            for (tab, label) in [
                                (SettingsTab::Modules, "Mod"),
                                (SettingsTab::Style, "Style"),
                                (SettingsTab::Alerts, "Alerts"),
                                (SettingsTab::Tools, "Tools"),
                                (SettingsTab::Ops, "Ops"),
                            ] {
                                if ui.add(themed_btn(label, pal.text_primary, pal, self.settings_tab == tab)).clicked() {
                                    self.settings_tab = tab;
                                }
                            }
                        });
                        ui.add_space(5.0);
                        ui.separator();
                        ui.add_space(4.0);

                        match self.settings_tab {
                            SettingsTab::Modules => {
                                ui.horizontal(|ui| {
                                    if ui.add(themed_btn("All", pal.text_primary, pal, false)).clicked() {
                                        self.config.enabled_modules = ModuleId::ALL.to_vec();
                                        self.config.save();
                                    }
                                    if ui.add(themed_btn("Net", pal.text_primary, pal, false)).clicked() {
                                        self.config.apply_profile(HudProfile::NetDebug);
                                        self.sync_selected_idx();
                                    }
                                    if ui.add(themed_btn("Min", pal.text_primary, pal, false)).clicked() {
                                        self.config.apply_profile(HudProfile::Minimal);
                                        self.sync_selected_idx();
                                    }
                                });
                                // Per-NIC selector
                                ui.horizontal(|ui| {
                                    ui.label(egui::RichText::new("NIC:").color(pal.text_muted).size(10.0));
                                    egui::ComboBox::from_id_salt("nic_sel")
                                        .selected_text(shorten(&self.config.selected_nic, 22))
                                        .width(210.0)
                                        .show_ui(ui, |ui| {
                                            for nic in &snap.available_nics {
                                                if ui.selectable_label(&self.config.selected_nic == nic, shorten(nic, 28)).clicked() {
                                                    self.config.selected_nic = nic.clone();
                                                    self.telemetry.set_selected_nic(nic.clone());
                                                    self.config.save();
                                                }
                                            }
                                        });
                                });
                                ui.add_space(3.0);
                                egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                                    for id in ModuleId::ALL {
                                        let mut on = self.config.is_enabled(*id);
                                        let is_def = self.config.selected_module == *id && on;
                                        let col = if is_def { pal.accent } else if on { pal.text_primary } else { pal.text_muted };
                                        let prefix = if is_def { "[DEF] " } else { "" };
                                        if ui.checkbox(&mut on, egui::RichText::new(format!("{}{} — {}", prefix, id.label(), id.description())).size(10.0).color(col)).changed() {
                                            self.config.toggle_module(*id);
                                            self.sync_selected_idx();
                                            self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
                                        }
                                    }
                                });
                            }
                            SettingsTab::Style => {
                                egui::ScrollArea::vertical().max_height(335.0).show(ui, |ui| {
                                    ui.label(egui::RichText::new("Profiles").color(pal.text_muted).size(10.0));
                                    ui.horizontal(|ui| {
                                        for (prof, lbl) in [
                                            (HudProfile::FullOps, "Full"),
                                            (HudProfile::NetDebug, "Debug"),
                                            (HudProfile::StreamPrivacy, "Stream"),
                                            (HudProfile::Minimal, "Min"),
                                        ] {
                                            if ui.add(themed_btn(lbl, pal.text_primary, pal, false)).clicked() {
                                                self.config.apply_profile(prof);
                                                self.sync_selected_idx();
                                            }
                                        }
                                    });
                                    ui.add_space(5.0);
                                    ui.label(egui::RichText::new("Theme").color(pal.text_muted).size(10.0));
                                    for t in ThemeId::ALL {
                                        let tp = t.palette();
                                        let sel = self.config.theme == *t && self.config.custom_accent_hex.trim().is_empty();
                                        if ui.add_sized([268.0, 22.0], themed_btn(&format!("● {}", tp.name), if sel { tp.accent } else { pal.text_primary }, pal, sel)).clicked() {
                                            self.config.theme = *t;
                                            self.config.custom_accent_hex.clear();
                                            self.custom_hex_input.clear();
                                            self.config.save();
                                        }
                                    }
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Accent Hex:").size(9.5));
                                        if ui.add(egui::TextEdit::singleline(&mut self.custom_hex_input).desired_width(82.0).hint_text("#00FFAA").font(FontId::monospace(9.8))).changed() {
                                            if crate::config::parse_hex_color(&self.custom_hex_input).is_some() {
                                                self.config.custom_accent_hex = self.custom_hex_input.clone();
                                                self.config.save();
                                            }
                                        }
                                        if ui.add(themed_btn("Clear", pal.text_muted, pal, false)).clicked() {
                                            self.custom_hex_input.clear();
                                            self.config.custom_accent_hex.clear();
                                            self.config.save();
                                        }
                                    });
                                    ui.add_space(5.0);
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Dock:").size(10.5));
                                        if ui.add(themed_btn("Right", pal.text_primary, pal, self.config.dock_side == DockSide::Right)).clicked() {
                                            self.config.dock_side = DockSide::Right;
                                            self.last_win_pos = None;
                                            self.config.save();
                                        }
                                        if ui.add(themed_btn("Left", pal.text_primary, pal, self.config.dock_side == DockSide::Left)).clicked() {
                                            self.config.dock_side = DockSide::Left;
                                            self.last_win_pos = None;
                                            self.config.save();
                                        }
                                    });
                                    if self.monitors.len() > 1 {
                                        ui.horizontal(|ui| {
                                            ui.label(egui::RichText::new("Display:").size(10.5));
                                            for i in 0..self.monitors.len() {
                                                if ui.add(themed_btn(&format!("#{}", i + 1), pal.text_primary, pal, self.config.monitor_index == i)).clicked() {
                                                    self.config.monitor_index = i;
                                                    self.last_win_pos = None;
                                                    self.config.save();
                                                }
                                            }
                                        });
                                    }
                                    if ui.checkbox(&mut self.config.edge_strip_mode, "Whisper-thin edge strip").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.dual_collapsed_box, "Dual-metric collapsed box").changed() { self.config.save(); }
                                    if self.config.dual_collapsed_box {
                                        egui::ComboBox::from_id_salt("sec_mod_sel")
                                            .selected_text(self.config.secondary_module.label())
                                            .width(150.0)
                                            .show_ui(ui, |ui| {
                                                for m in ModuleId::ALL {
                                                    if ui.selectable_label(self.config.secondary_module == *m, m.label()).clicked() {
                                                        self.config.secondary_module = *m;
                                                        self.config.save();
                                                    }
                                                }
                                            });
                                    }
                                    if ui.checkbox(&mut self.config.fullscreen_autohide, "Auto-hide in fullscreen").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.auto_privacy_calls, "Auto-mask during OBS/Zoom/Teams").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.ghost_lock, "Ghost Lock click-through (Ctrl+Alt+L)").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.show_radar, "Radar sweep arc").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.show_sparkline, "Wheel RX/TX ribbon").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.mask_sensitive, "Mask IPs & MAC (Ctrl+Alt+M)").changed() { self.config.save(); }
                                    if ui.checkbox(&mut self.config.pinned_open, "Pin wheel open (Ctrl+Alt+P)").changed() { self.config.save(); }
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Opacity").size(10.0));
                                        if ui.add(egui::Slider::new(&mut self.config.glass_opacity, 0.55..=1.0)).changed() { self.config.save(); }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Scale").size(10.0));
                                        if ui.add(egui::Slider::new(&mut self.config.hud_scale, 0.8..=1.22)).changed() { self.config.save(); }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("V-Pos").size(10.0));
                                        if ui.add(egui::Slider::new(&mut self.config.y_offset_ratio, -0.38..=0.38)).changed() { self.config.save(); }
                                        if ui.add(themed_btn("Mid", pal.text_primary, pal, false)).clicked() {
                                            self.config.y_offset_ratio = 0.0;
                                            self.config.save();
                                        }
                                    });
                                });
                            }
                            SettingsTab::Alerts => {
                                egui::ScrollArea::vertical().max_height(335.0).show(ui, |ui| {
                                    let mut changed_alerts = false;
                                    changed_alerts |= ui.checkbox(&mut self.config.alert_ip_change, "IP / VPN / DNS change alert").changed();
                                    changed_alerts |= ui.checkbox(&mut self.config.alert_new_port, "New local LISTEN port alert").changed();
                                    changed_alerts |= ui.checkbox(&mut self.config.alert_usb, "USB / drive attach toast").changed();
                                    changed_alerts |= ui.checkbox(&mut self.config.alert_startup, "New Run startup entry alert").changed();
                                    changed_alerts |= ui.checkbox(&mut self.config.persist_log_file, "Persist events to events.log").changed();
                                    changed_alerts |= ui.checkbox(&mut self.config.os_toast_alerts, "Windows toast notifications").changed();
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Spike Mbps").size(10.0));
                                        changed_alerts |= ui.add(egui::Slider::new(&mut self.config.spike_threshold_mbps, 1.0..=500.0)).changed();
                                    });
                                    if changed_alerts {
                                        self.telemetry.set_alert_prefs(self.config.alert_ip_change, self.config.alert_new_port, self.config.alert_usb, self.config.alert_startup, self.config.persist_log_file, self.config.os_toast_alerts, self.config.spike_threshold_mbps);
                                        self.config.save();
                                    }
                                    let mut ctx_changed = false;
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Scope:").size(9.5));
                                        ctx_changed |= ui.add(egui::TextEdit::singleline(&mut self.config.scope_label).desired_width(190.0).hint_text("client.lab | 10.10.0.0/16").font(FontId::monospace(9.3))).changed();
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Egress:").size(9.5));
                                        ctx_changed |= ui.add(egui::TextEdit::singleline(&mut self.config.expected_egress).desired_width(185.0).hint_text("Expected IP / ASN / CC").font(FontId::monospace(9.3))).changed();
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Git Dir:").size(9.5));
                                        ctx_changed |= ui.add(egui::TextEdit::singleline(&mut self.config.git_repo_path).desired_width(185.0).hint_text("C:\\path\\to\\repo").font(FontId::monospace(9.3))).changed();
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Watch:").size(9.5));
                                        ctx_changed |= ui.add(egui::TextEdit::singleline(&mut self.config.watch_proc_name).desired_width(92.0).hint_text("cargo.exe").font(FontId::monospace(9.3))).changed();
                                        ctx_changed |= ui.add(egui::TextEdit::singleline(&mut self.config.watch_log_path).desired_width(95.0).hint_text("app.log").font(FontId::monospace(9.3))).changed();
                                    });
                                    if ctx_changed {
                                        self.telemetry.set_context_paths(self.config.expected_egress.clone(), self.config.git_repo_path.clone(), self.config.watch_proc_name.clone(), self.config.watch_log_path.clone());
                                        self.config.save();
                                    }
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Ping:").size(10.0));
                                        if ui.add(egui::TextEdit::singleline(&mut self.config.custom_ping_target).desired_width(135.0).font(FontId::monospace(10.0))).changed() {
                                            self.telemetry.set_custom_ping(self.config.custom_ping_target.clone());
                                            self.config.save();
                                        }
                                    });
                                    ui.separator();
                                    if ui.checkbox(&mut self.config.sound_enabled, "Scroll & alert sounds").changed() { self.config.save(); }
                                    ui.horizontal(|ui| {
                                        for pack in SoundPack::ALL {
                                            if ui.add(themed_btn(pack.name(), pal.text_primary, pal, self.config.sound_pack == *pack)).clicked() {
                                                self.config.sound_pack = *pack;
                                                self.config.save();
                                                self.sound.play_scroll_tick(true, *pack, self.config.sound_volume);
                                            }
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Vol").size(10.0));
                                        if ui.add(egui::Slider::new(&mut self.config.sound_volume, 0.0..=1.0)).changed() { self.config.save(); }
                                        if ui.add(themed_btn("Test", pal.accent, pal, false)).clicked() {
                                            self.sound.play_scroll_tick(true, self.config.sound_pack, self.config.sound_volume);
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Poll:").size(10.0));
                                        for sec in [1u64, 2, 5] {
                                            if ui.add(themed_btn(&format!("{}s", sec), pal.text_primary, pal, self.config.refresh_secs == sec)).clicked() {
                                                self.config.refresh_secs = sec;
                                                self.telemetry.set_intervals(sec, self.config.public_ip_refresh_secs);
                                                self.config.save();
                                            }
                                        }
                                    });
                                    ui.separator();
                                    ui.label(egui::RichText::new("Hotkeys: M Mask • H Hide • P Pin • T Theme • L Lock").color(pal.text_muted).size(8.6));
                                    ui.label(egui::RichText::new(format!("Startup Entries ({} HKCU/HKLM):", snap.startup_entries.len())).color(pal.accent).size(9.3));
                                    for (hive, name, _val) in snap.startup_entries.iter().take(5) {
                                        ui.label(egui::RichText::new(format!("{} | {}", hive, shorten(name, 26))).monospace().color(pal.text_muted).size(8.6));
                                    }
                                    ui.label(egui::RichText::new("Recent Events & IP Log:").color(pal.accent).size(9.3));
                                    if snap.alert_log.is_empty() {
                                        ui.label(egui::RichText::new("No alerts yet.").color(pal.text_muted).size(9.0));
                                    } else {
                                        for line in snap.alert_log.iter().take(6) {
                                            ui.label(egui::RichText::new(line).monospace().color(pal.text_primary).size(8.8));
                                        }
                                    }
                                });
                            }
                            SettingsTab::Tools => {
                                // Offline Analyst & Dev Toolkit (100% local, zero network!)
                                ui.horizontal_wrapped(|ui| {
                                    for m in ToolMode::ALL {
                                        if ui.add(themed_btn(m.name(), pal.text_primary, pal, self.tool_mode == *m)).clicked() {
                                            self.tool_mode = *m;
                                            self.recompute_tool(true, snap);
                                        }
                                    }
                                });
                                ui.add_space(4.0);
                                ui.add(egui::TextEdit::multiline(&mut self.tool_input).desired_rows(3).desired_width(f32::INFINITY).font(FontId::monospace(9.8)).hint_text("Paste input..."));
                                ui.horizontal(|ui| {
                                    if ui.add(themed_btn("Run / Enc", pal.accent, pal, false)).clicked() {
                                        self.recompute_tool(true, snap);
                                    }
                                    if ui.add(themed_btn("Dec / Min", pal.text_primary, pal, false)).clicked() {
                                        self.recompute_tool(false, snap);
                                    }
                                    if ui.add(themed_btn("Copy Out", pal.ok, pal, false)).clicked() {
                                        ctx.copy_text(self.tool_output.clone());
                                        self.copy_toast = Some(("COPIED TOOL".to_string(), Instant::now()));
                                    }
                                });
                                egui::ScrollArea::vertical().max_height(115.0).show(ui, |ui| {
                                    ui.add(egui::TextEdit::multiline(&mut self.tool_output).desired_rows(5).desired_width(f32::INFINITY).font(FontId::monospace(9.2)));
                                });
                                ui.separator();
                                ui.horizontal(|ui| {
                                    if ui.checkbox(&mut self.config.clipboard_ring_enabled, "In-RAM Clipboard Ring (10 max)").changed() {
                                        if !self.config.clipboard_ring_enabled {
                                            self.clipboard_ring.clear();
                                        }
                                        self.config.save();
                                    }
                                    if ui.add(themed_btn("Clear", pal.text_muted, pal, false)).clicked() {
                                        self.clipboard_ring.clear();
                                    }
                                });
                                if self.config.clipboard_ring_enabled {
                                    egui::ScrollArea::vertical().id_salt("clip_scroll").max_height(68.0).show(ui, |ui| {
                                        let mut pick: Option<String> = None;
                                        for item in &self.clipboard_ring {
                                            if ui.add(themed_btn(&shorten(item.replace('\n', " ").as_str(), 32), pal.text_primary, pal, false)).clicked() {
                                                pick = Some(item.clone());
                                            }
                                        }
                                        if let Some(val) = pick {
                                            ctx.copy_text(val);
                                            self.copy_toast = Some(("COPIED RING".to_string(), Instant::now()));
                                        }
                                    });
                                }
                            }
                            SettingsTab::Ops => {
                                egui::ScrollArea::vertical().max_height(335.0).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Copy Format:").size(10.0));
                                        for (fmt, lbl) in [(CopyFormat::Raw, "Raw"), (CopyFormat::Markdown, "MD"), (CopyFormat::Json, "JSON")] {
                                            if ui.add(themed_btn(lbl, pal.text_primary, pal, self.config.copy_format == fmt)).clicked() {
                                                self.config.copy_format = fmt;
                                                self.config.save();
                                            }
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new(format!("Session: ↓{} ↑{}", format_bytes_short(snap.session_rx_bytes), format_bytes_short(snap.session_tx_bytes))).monospace().size(9.5));
                                        if ui.add(themed_btn("Reset", pal.warn, pal, false)).clicked() {
                                            self.telemetry.reset_session_quota();
                                        }
                                    });
                                    ui.separator();
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Service Watchlist").color(pal.accent).size(10.0));
                                        if ui.add(themed_btn("Check", pal.text_primary, pal, false)).clicked() {
                                            self.telemetry.trigger_watchlist_refresh();
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.add(egui::TextEdit::singleline(&mut self.new_watch_input).desired_width(185.0).hint_text("host or host/path").font(FontId::monospace(9.8)));
                                        if ui.add(themed_btn("Add", pal.ok, pal, false)).clicked() && !self.new_watch_input.trim().is_empty() {
                                            self.config.watchlist.push(self.new_watch_input.trim().to_string());
                                            self.new_watch_input.clear();
                                            self.telemetry.set_watchlist(self.config.watchlist.clone());
                                            self.config.save();
                                        }
                                    });
                                    let mut remove_idx: Option<usize> = None;
                                    for (i, t) in self.config.watchlist.iter().enumerate() {
                                        let st = snap.watchlist_status.iter().find(|w| w.target == *t);
                                        let (badge, col) = match st {
                                            Some(w) if w.ok => {
                                                let tls = match w.cert_days_left {
                                                    Some(d) if d < 14 => format!(" TLS:{}d!", d),
                                                    Some(d) => format!(" TLS:{}d", d),
                                                    None => String::new(),
                                                };
                                                let c = if w.cert_days_left.map(|d| d < 14).unwrap_or(false) { pal.warn } else { pal.ok };
                                                (format!("{} {:.0}ms{}", w.status_code.unwrap_or(200), w.rtt_ms.unwrap_or(0.0), tls), c)
                                            }
                                            Some(_) => ("DOWN".to_string(), pal.alert),
                                            None => ("...".to_string(), pal.text_muted),
                                        };
                                        ui.horizontal(|ui| {
                                            ui.label(egui::RichText::new(shorten(t, 14)).monospace().size(9.2));
                                            ui.label(egui::RichText::new(badge).monospace().color(col).size(8.6));
                                            if ui.add(themed_btn("x", pal.alert, pal, false)).clicked() {
                                                remove_idx = Some(i);
                                            }
                                        });
                                    }
                                    if let Some(i) = remove_idx {
                                        self.config.watchlist.remove(i);
                                        self.telemetry.set_watchlist(self.config.watchlist.clone());
                                        self.config.save();
                                    }
                                    ui.separator();
                                    ui.horizontal(|ui| {
                                        if ui.add(themed_btn("DNS Bench", pal.accent, pal, false)).clicked() {
                                            self.telemetry.trigger_dns_bench();
                                        }
                                        if ui.add(themed_btn(if snap.trace_running { "Tracing..." } else { "Trace" }, pal.accent, pal, false)).clicked() && !snap.trace_running {
                                            self.telemetry.trigger_traceroute(self.config.custom_ping_target.clone());
                                        }
                                        if ui.add(themed_btn("Export MD", pal.ok, pal, false)).clicked() {
                                            self.export_report(snap, false);
                                        }
                                        if ui.add(themed_btn("JSON", pal.ok, pal, false)).clicked() {
                                            self.export_report(snap, true);
                                        }
                                    });
                                    if !snap.dns_bench.is_empty() {
                                        for (lbl, ms) in &snap.dns_bench {
                                            let txt = match ms {
                                                Some(v) => format!("{}: {:.1} ms", lbl, v),
                                                None => format!("{}: timeout", lbl),
                                            };
                                            ui.label(egui::RichText::new(txt).monospace().color(pal.text_primary).size(8.8));
                                        }
                                    }
                                    if !snap.trace_lines.is_empty() {
                                        for line in snap.trace_lines.iter().take(6) {
                                            ui.label(egui::RichText::new(line).monospace().color(pal.text_muted).size(8.3));
                                        }
                                    }
                                    ui.separator();
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new("Ports:").color(pal.accent).size(9.5));
                                        ui.add(egui::TextEdit::singleline(&mut self.port_filter).desired_width(120.0).hint_text("filter port/exe").font(FontId::monospace(9.2)));
                                    });
                                    let q = self.port_filter.trim().to_ascii_lowercase();
                                    for (pt, pid, exe, is_lan) in snap.listening_ports.iter().filter(|(pt, pid, exe, _)| {
                                        q.is_empty()
                                            || pt.to_string().contains(&q)
                                            || pid.to_string().contains(&q)
                                            || exe.to_ascii_lowercase().contains(&q)
                                    }).take(8) {
                                        ui.horizontal(|ui| {
                                            let tag = if *is_lan { "LAN" } else { "LO " };
                                            let tcol = if *is_lan { pal.warn } else { pal.ok };
                                            ui.label(egui::RichText::new(tag).monospace().color(tcol).size(8.3));
                                            ui.label(egui::RichText::new(format!(":{} {} ({})", pt, shorten(exe, 11), pid)).monospace().size(8.6));
                                            if ui.add(themed_btn("cp", pal.text_muted, pal, false)).clicked() {
                                                ctx.copy_text(format!("{}:{} [{}] (PID {})", pt, exe, tag.trim(), pid));
                                                self.copy_toast = Some(("COPIED PORT".to_string(), Instant::now()));
                                            }
                                        });
                                    }
                                    ui.separator();
                                    ui.horizontal(|ui| {
                                        if ui.add(themed_btn(if snap.speed_test_running { "Testing..." } else { "Speed Test" }, pal.accent, pal, false)).clicked() && !snap.speed_test_running {
                                            self.telemetry.trigger_speed_test();
                                        }
                                        if ui.add(themed_btn("Flush DNS", pal.warn, pal, false)).clicked() {
                                            let ok = self.telemetry.trigger_flush_dns();
                                            self.alert_toast = Some((if ok { "DNS FLUSHED" } else { "FLUSH FAILED" }.to_string(), !ok, Instant::now()));
                                        }
                                        if ui.add(themed_btn("Env Copy", pal.ok, pal, false)).clicked() {
                                            let env_md = format!(
                                                "OS: Windows ({}) | Host: {} | CPU: {:.1}% | RAM: {:.1}/{:.1}G | GPU: {} ({:.0}%/{:.0}C) | Branch: {} | LAN: {} | PUB: {} | Listeners: {} ({} LAN)",
                                                snap.os_arch, snap.hostname, snap.cpu_pct, snap.ram_used_gb, snap.ram_total_gb,
                                                snap.gpu_name, snap.gpu_load_pct, snap.gpu_temp_c,
                                                if snap.git_status.is_empty() { "—" } else { &snap.git_status },
                                                mask_ip(&snap.local_ip, true), mask_ip(&snap.public_ip, true),
                                                snap.listening_ports.len(), snap.lan_exposed_count
                                            );
                                            ctx.copy_text(env_md);
                                            self.copy_toast = Some(("COPIED ENV".to_string(), Instant::now()));
                                        }
                                    });
                                    if let Some(mbps) = snap.speed_test_mbps {
                                        ui.label(egui::RichText::new(format!("Last DL Speed: {:.1} Mbps", mbps)).monospace().color(pal.ok).size(9.0));
                                    }
                                    if !snap.git_status.is_empty() {
                                        ui.label(egui::RichText::new(format!("Git: {}", snap.git_status)).monospace().color(pal.accent).size(9.0));
                                    }
                                    if snap.log_err_count > 0 || snap.log_warn_count > 0 {
                                        ui.label(egui::RichText::new(format!("Log: {} ERR / {} WARN", snap.log_err_count, snap.log_warn_count)).monospace().color(if snap.log_err_count > 0 { pal.alert } else { pal.warn }).size(9.0));
                                    }
                                    ui.horizontal(|ui| {
                                        ui.add(egui::TextEdit::singleline(&mut self.header_url_input).desired_width(185.0).hint_text("https://example.com").font(FontId::monospace(9.2)));
                                        if ui.add(themed_btn("Hdrs", pal.accent, pal, false)).clicked() {
                                            self.header_output = win_native::fetch_security_headers(&self.header_url_input);
                                        }
                                    });
                                    if !self.header_output.is_empty() {
                                        ui.label(egui::RichText::new(&self.header_output).monospace().color(pal.text_muted).size(8.1));
                                    }
                                    if !snap.dev_procs.is_empty() {
                                        ui.label(egui::RichText::new("Dev / Agent Procs:").color(pal.accent).size(9.2));
                                        for (nm, mb) in &snap.dev_procs {
                                            ui.label(egui::RichText::new(format!("  {}  ({:.0} MB)", shorten(nm, 18), mb)).monospace().color(pal.ok).size(8.4));
                                        }
                                    }
                                    if !snap.top_ram_procs.is_empty() {
                                        ui.label(egui::RichText::new("Top RAM:").color(pal.accent).size(9.2));
                                        for (nm, mb) in &snap.top_ram_procs {
                                            ui.label(egui::RichText::new(format!("  {}  ({:.0} MB)", shorten(nm, 18), mb)).monospace().color(pal.text_muted).size(8.4));
                                        }
                                    }
                                    if !snap.arp_neighbors.is_empty() {
                                        ui.label(egui::RichText::new(format!("ARP Cache ({}):", snap.arp_neighbors.len())).color(pal.accent).size(9.2));
                                        for (ip, mac, kind) in snap.arp_neighbors.iter().take(6) {
                                            ui.label(egui::RichText::new(format!("  {} {} {}", ip, mac, kind)).monospace().color(pal.text_muted).size(8.0));
                                        }
                                    }
                                    ui.horizontal(|ui| {
                                        ui.add(egui::TextEdit::singleline(&mut self.evidence_note).desired_width(185.0).hint_text("UTC evidence note...").font(FontId::monospace(9.2)));
                                        if ui.add(themed_btn("Log", pal.ok, pal, false)).clicked() && !self.evidence_note.trim().is_empty() {
                                            let base = std::env::var_os("APPDATA").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(".")).join("NetDialHUD");
                                            let _ = std::fs::create_dir_all(&base);
                                            let ts = tools::format_utc_full(tools::now_unix_secs() as i64);
                                            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(base.join("evidence.md")) {
                                                use std::io::Write;
                                                let _ = writeln!(f, "- `[{}]` | IP: `{}` | {}", ts, snap.public_ip, self.evidence_note.trim());
                                            }
                                            self.evidence_note.clear();
                                            self.alert_toast = Some(("LOGGED TO evidence.md".to_string(), false, Instant::now()));
                                        }
                                    });
                                    ui.separator();
                                    ui.label(egui::RichText::new(format!("{}  •  hosts overrides: {}  •  LAN ports: {}", snap.firewall_summary, snap.hosts_entries, snap.lan_exposed_count)).monospace().color(pal.text_muted).size(8.8));
                                    ui.checkbox(&mut self.config.scratchpad_pinned, "Pin quick scratchpad note");
                                    if ui.add(egui::TextEdit::multiline(&mut self.config.scratchpad).desired_rows(3).desired_width(f32::INFINITY).font(FontId::monospace(9.5)).hint_text("Quick IP / port / note...")).changed() {
                                        self.config.save();
                                    }
                                });
                            }
                        }

                        // Flat bottom utility bar
                        let rem = (ui.available_height() - 32.0).max(4.0);
                        ui.add_space(rem);
                        ui.separator();
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.add(themed_btn("Copy JSON", pal.text_primary, pal, false)).clicked() {
                                if let Ok(json) = serde_json::to_string_pretty(snap) {
                                    ctx.copy_text(json);
                                    self.copy_toast = Some(("COPIED JSON".to_string(), Instant::now()));
                                }
                            }
                            if ui.add(themed_btn("Sync IP", pal.text_primary, pal, false)).clicked() {
                                self.telemetry.trigger_public_refresh();
                            }
                            ui.add_space((ui.available_width() - 52.0).max(6.0));
                            let qbtn = egui::Button::new(egui::RichText::new("Quit").color(pal.alert).monospace().strong().size(11.0))
                                .fill(with_alpha(pal.alert, 32))
                                .stroke(Stroke::new(1.2_f32, pal.alert))
                                .corner_radius(6.0);
                            if ui.add(qbtn).clicked() {
                                self.allow_close = true;
                                self.config.save();
                                std::process::exit(0);
                            }
                        });
                    });
            });
    }

    fn sync_selected_idx(&mut self) {
        let next = self.config.selected_index();
        self.selected_idx = next;
        self.scroll_pos = next as f32;
        self.last_detent_idx = next as i32;
    }

    fn recompute_tool(&mut self, primary: bool, snap: &TelemetrySnapshot) {
        let s = self.tool_input.as_str();
        self.tool_output = match self.tool_mode {
            ToolMode::Cidr => tools::cidr_calc(s),
            ToolMode::Epoch => tools::epoch_convert(s, snap.tz_offset_secs),
            ToolMode::Sha256 => tools::sha256_hex(s.as_bytes()),
            ToolMode::Sha512 => tools::sha512_hex(s.as_bytes()),
            ToolMode::Base64 => {
                if primary {
                    tools::base64_encode(s.as_bytes())
                } else {
                    tools::base64_decode(s)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_else(|| "Invalid Base64".to_string())
                }
            }
            ToolMode::Hex => if primary { tools::hex_encode(s) } else { tools::hex_decode(s) },
            ToolMode::Bin => if primary { tools::bin_encode(s) } else { tools::bin_decode(s) },
            ToolMode::Dec => if primary { tools::dec_encode(s) } else { tools::dec_decode(s) },
            ToolMode::Unicode => if primary { tools::unicode_escape(s) } else { tools::unicode_unescape(s) },
            ToolMode::Rot13 => tools::rot13(s),
            ToolMode::Url => if primary { tools::url_encode(s) } else { tools::url_decode(s) },
            ToolMode::Defang => if primary { tools::defang(s) } else { tools::refang(s) },
            ToolMode::Dns => tools::dns_lookup_simple(s),
            ToolMode::Jwt => tools::jwt_decode_offline(s),
            ToolMode::Json => if primary { tools::json_pretty(s) } else { tools::json_minify(s) },
        };
    }

    fn export_report(&mut self, snap: &TelemetrySnapshot, as_json: bool) {
        let desktop = std::env::var_os("USERPROFILE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("Desktop");
        let ts = tools::now_unix_secs();
        let (path, content) = if as_json {
            (
                desktop.join(format!("SideScroll_Report_{}.json", ts)),
                serde_json::to_string_pretty(snap).unwrap_or_default(),
            )
        } else {
            let mut md = format!(
                "# SideScroll Diagnostic Report\n- Software: SideScroll v4.0 (By Nilangshu Majhi | ISOAH Data Securities Pvt. Ltd.)\n- Generated: {}\n- Host: {} ({})\n- LAN IP: {} (/{}) | Gateway: {}\n- Public IP: {} | Geo: {} | ISP: {} ({})\n- VPN: {} ({})\n- DNS: {} ({})\n- Latency: GW {} | CF {} | GG {} | Jitter {:.1}ms | Loss {:.0}%\n- Traffic: RX {} / TX {} | Session: ↓{} ↑{}\n- CPU: {:.1}% | RAM: {:.1}/{:.1} GB ({}%)\n- GPU: {} ({:.0}% / {:.0}°C / {:.0}/{:.0} MB)\n- Security: {} | hosts entries: {}\n\n## Listening Ports\n",
                tools::format_utc_full(ts as i64),
                snap.hostname,
                snap.os_arch,
                snap.local_ip,
                snap.cidr,
                snap.gateway,
                snap.public_ip,
                snap.geo_location,
                snap.geo_isp,
                snap.geo_asn,
                if snap.vpn_active { "TUNNELED" } else { "DIRECT" },
                snap.vpn_name,
                snap.dns_servers.join(", "),
                snap.dns_tag,
                fmt_rtt(snap.ping_gw_ms),
                fmt_rtt(snap.ping_wan_ms),
                fmt_rtt(snap.ping_google_ms),
                snap.jitter_ms,
                snap.loss_pct,
                format_rate(snap.rx_bps),
                format_rate(snap.tx_bps),
                format_bytes_short(snap.session_rx_bytes),
                format_bytes_short(snap.session_tx_bytes),
                snap.cpu_pct,
                snap.ram_used_gb,
                snap.ram_total_gb,
                snap.ram_pct,
                snap.gpu_name,
                snap.gpu_load_pct,
                snap.gpu_temp_c,
                snap.gpu_vram_used_mb,
                snap.gpu_vram_total_mb,
                snap.firewall_summary,
                snap.hosts_entries
            );
            for (pt, pid, exe, lan) in &snap.listening_ports {
                md.push_str(&format!("- `:{}` [{}] — `{}` (PID {})\n", pt, if *lan { "LAN" } else { "LO" }, exe, pid));
            }
            if !snap.alert_log.is_empty() {
                md.push_str("\n## Recent Events\n");
                for l in &snap.alert_log {
                    md.push_str(&format!("- {}\n", l));
                }
            }
            (desktop.join(format!("SideScroll_Report_{}.md", ts)), md)
        };
        if std::fs::write(&path, content).is_ok() {
            self.alert_toast = Some(("REPORT SAVED TO DESKTOP".to_string(), false, Instant::now()));
        }
    }
}

impl eframe::App for NetDialApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // NEVER exit on accidental Alt+F4 / OS close requests unless explicit Quit was clicked!
        if !self.allow_close && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        let now = Instant::now();
        let dt = now.duration_since(self.last_frame).as_secs_f32().clamp(0.001, 0.05);
        self.last_frame = now;
        self.time_sec += dt;

        self.process_shell_events();
        let ppp = ctx.pixels_per_point();
        self.ensure_native_window(ppp);

        // If hidden or fullscreen-paused, sleep cleanly so CPU stays ~0.00% (prevents WGL spin!)
        if self.config.hidden || self.fs_hidden {
            thread::sleep(Duration::from_millis(180));
            ctx.request_repaint_after(Duration::from_millis(250));
            return;
        }

        // Drain live alert queue (IP change, VPN drop, new LISTEN port, USB attach)
        if let Some((msg, crit)) = self.telemetry.pop_alert() {
            self.alert_toast = Some((msg, crit, Instant::now()));
            if crit {
                self.sound.play_pop_open(self.config.sound_enabled, self.config.sound_volume);
            }
        }

        // Opt-in in-memory clipboard ring (0.0001ms sequence-number check!)
        if self.config.clipboard_ring_enabled {
            let seq = win_native::clipboard_seq();
            if seq != self.last_clip_seq {
                self.last_clip_seq = seq;
                if let Some(txt) = win_native::read_clipboard_text() {
                    if self.clipboard_ring.front().map(|f| f != &txt).unwrap_or(true) {
                        if self.clipboard_ring.len() >= 10 {
                            self.clipboard_ring.pop_back();
                        }
                        self.clipboard_ring.push_front(txt);
                    }
                }
            }
        }

        let full_rect = ctx.screen_rect();
        let (over_hud, in_wheel_or_hero) = self.check_global_hover(full_rect);

        if in_wheel_or_hero && ctx.input(|i| i.pointer.secondary_clicked()) {
            self.settings_open = !self.settings_open;
            self.sound.play_pop_open(self.config.sound_enabled, self.config.sound_volume);
        }

        let want_open = over_hud
            || self.hover_hint.load(Ordering::Relaxed)
            || self.settings_open
            || self.config.pinned_open;
        self.telemetry.set_hud_active(want_open);
        if want_open && !self.was_hovered && !self.config.pinned_open {
            self.sound.play_pop_open(self.config.sound_enabled, self.config.sound_volume);
        }
        self.was_hovered = want_open;

        let target_expand = if want_open { 1.0 } else { 0.0 };
        let force = (target_expand - self.expand) * 290.0 - self.expand_vel * 26.0;
        self.expand_vel += force * dt;
        self.expand = (self.expand + self.expand_vel * dt).clamp(0.0, 1.0);

        // Mouse wheel dial scrolling
        let count = self.config.enabled_modules.len().max(1);
        if in_wheel_or_hero && !self.settings_open {
            let scroll_y = ctx.input(|i| i.raw_scroll_delta.y);
            if scroll_y.abs() > 0.1 {
                self.hover_scroll_accum += scroll_y;
                while self.hover_scroll_accum.abs() >= 36.0 {
                    let dir_step = if self.hover_scroll_accum > 0.0 { -1isize } else { 1isize };
                    self.hover_scroll_accum -= 36.0 * if self.hover_scroll_accum > 0.0 { 1.0 } else { -1.0 };
                    self.selected_idx = (self.selected_idx as isize + dir_step).rem_euclid(count as isize) as usize;
                    if let Some(&mod_id) = self.config.enabled_modules.get(self.selected_idx) {
                        self.config.selected_module = mod_id;
                        self.save_pending_at = Some(now + Duration::from_millis(450));
                    }
                    self.scroll_vel += dir_step as f32 * 2.2;
                }
            }
        } else {
            self.hover_scroll_accum = 0.0;
        }

        if let Some(due) = self.save_pending_at {
            if now >= due {
                self.save_pending_at = None;
                self.config.save();
            }
        }

        let diff = wrap_ring_diff(self.selected_idx as f32 - self.scroll_pos, count as f32);
        self.scroll_vel += (diff * 185.0 - self.scroll_vel * 18.0) * dt;
        self.scroll_pos = (self.scroll_pos + self.scroll_vel * dt).rem_euclid(count as f32);

        let detent = (self.scroll_pos.round() as i32).rem_euclid(count as i32);
        if detent != self.last_detent_idx {
            self.last_detent_idx = detent;
            let pal = self.config.active_palette();
            self.sound.play_scroll_tick(self.config.sound_enabled, self.config.sound_pack, self.config.sound_volume);
            self.spawn_ripple(self.outer_radius() * 0.68, pal.accent, 1.8);
        }

        for rip in &mut self.ripples {
            rip.radius += 195.0 * dt;
            rip.alpha -= 2.4 * dt;
        }
        self.ripples.retain(|r| r.alpha > 0.02);

        self.telemetry.get_if_newer(&mut self.cached_snap_ver, &mut self.cached_snap);
        let snap = Arc::clone(&self.cached_snap);
        let pal = self.config.active_palette();
        let hub = self.hub_pos(full_rect);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                let p = ui.painter().clone();
                if self.expand <= 0.25 {
                    self.draw_collapsed_box(&p, hub, &snap, pal);
                } else {
                    self.draw_expanded_wheel(ctx, ui, &p, hub, &snap, pal);
                    self.draw_hero_card(ctx, ui, &p, hub, &snap, pal);
                }
            });

        self.draw_pinned_scratchpad(ctx, hub, pal);
        self.draw_settings_drawer(ctx, full_rect, hub, &snap, pal);

        let animating = (self.expand - target_expand).abs() > 0.002
            || self.expand_vel.abs() > 0.02
            || self.scroll_vel.abs() > 0.02
            || diff.abs() > 0.002
            || !self.ripples.is_empty()
            || self.dragging_edge
            || (self.settings_open && self.settings_anim < 0.995)
            || (!self.settings_open && self.settings_anim > 0.02);

        if animating {
            self.last_idle_draw = now;
            ctx.request_repaint();
        } else if want_open && self.config.show_radar {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else {
            // Hard CPU-spin guard: if winit/OpenGL fires spurious wakeups while collapsed
            // (e.g. after monitor sleep/driver reset), sleep smoothly instead of burning 100% CPU.
            let since = now.duration_since(self.last_idle_draw);
            if since < Duration::from_millis(180) {
                thread::sleep(Duration::from_millis(60));
            }
            self.last_idle_draw = Instant::now();
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

fn themed_btn(label: &str, text_col: Color32, pal: ThemePalette, active: bool) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.to_string())
            .monospace()
            .size(10.0)
            .color(if active { pal.bg_deep } else { text_col }),
    )
    .fill(if active { pal.accent } else { pal.bg_card })
    .stroke(Stroke::new(if active { 1.2_f32 } else { 0.8_f32 }, if active { pal.accent } else { with_alpha(pal.accent_soft, 110) }))
    .corner_radius(5.0)
}

fn wrap_pi(mut a: f32) -> f32 {
    while a > PI { a -= TAU; }
    while a < -PI { a += TAU; }
    a
}

fn wrap_ring_diff(mut diff: f32, count: f32) -> f32 {
    if count <= 1.0 { return 0.0; }
    let half = count * 0.5;
    while diff > half { diff -= count; }
    while diff < -half { diff += count; }
    diff
}

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn fmt_rtt(rtt: Option<f32>) -> String {
    match rtt {
        Some(ms) => format!("{:.0} ms", ms),
        None => "—".to_string(),
    }
}

fn fmt_rtt_short(rtt: Option<f32>) -> String {
    match rtt {
        Some(ms) => format!("{:.0}", ms),
        None => "-".to_string(),
    }
}

fn ease_out_cubic(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

fn smooth_polar_wave(dir: f32, hub: Pos2, base_r: f32, amp: f32, values: &[f32]) -> Vec<Pos2> {
    if values.len() < 2 { return Vec::new(); }
    let n = values.len();
    let sub = 3usize;
    let total = (n - 1) * sub;
    let mut pts = Vec::with_capacity(total + 1);
    for s in 0..=total {
        let u = s as f32 / sub as f32;
        let idx = (u.floor() as usize).min(n - 2);
        let frac = u - idx as f32;
        let ease = (1.0 - (frac * PI).cos()) * 0.5;
        let v = values[idx] + (values[idx + 1] - values[idx]) * ease;
        let a = -PI * 0.43 + (s as f32 / total as f32) * PI * 0.86;
        let r = base_r + v * amp;
        pts.push(Pos2::new(hub.x + dir * r * a.cos(), hub.y + r * a.sin()));
    }
    pts
}

#[allow(clippy::too_many_arguments)]
fn draw_module_live_graph(
    p: &Painter,
    rect: Rect,
    mod_id: ModuleId,
    snap: &TelemetrySnapshot,
    pal: ThemePalette,
    primary_col: Color32,
    vis: f32,
    show_labels: bool,
) {
    if rect.width() < 20.0 || rect.height() < 12.0 || vis <= 0.02 { return; }
    p.rect_filled(rect, 4.0, with_alpha(pal.bg_deep, (175.0 * vis) as u8));
    p.rect_stroke(rect, 4.0, Stroke::new(0.8_f32, with_alpha(pal.accent_soft, (58.0 * vis) as u8)), StrokeKind::Inside);
    p.line_segment([Pos2::new(rect.left() + 2.0, rect.center().y), Pos2::new(rect.right() - 2.0, rect.center().y)], Stroke::new(0.6_f32, with_alpha(pal.text_muted, (45.0 * vis) as u8)));

    let (primary, secondary, max_floor, peak_lbl) = match mod_id {
        ModuleId::Traffic | ModuleId::SessionQuota => {
            let pk = snap.rx_history.iter().chain(snap.tx_history.iter()).copied().fold(1024.0_f32, f32::max);
            (&snap.rx_history, Some(&snap.tx_history), pk, format!("PK {}", format_rate(pk as f64)))
        }
        ModuleId::Latency => {
            let pk = snap.rtt_history.iter().copied().fold(25.0_f32, f32::max);
            (&snap.rtt_history, None, pk, format!("PK {:.0}ms", pk))
        }
        ModuleId::SystemStats => (&snap.cpu_history, Some(&snap.ram_history), 100.0_f32, "CPU/RAM".to_string()),
        ModuleId::ActiveSockets | ModuleId::ListenPorts => {
            let pk = snap.estab_history.iter().copied().fold(10.0_f32, f32::max);
            (&snap.estab_history, None, pk, format!("PK {:.0}", pk))
        }
        ModuleId::GpuStats => (&snap.gpu_history, None, 100.0_f32, format!("TMP {:.0}°C", snap.gpu_temp_c)),
        _ => {
            let pk = snap.rx_history.iter().copied().fold(1024.0_f32, f32::max);
            (&snap.rx_history, None, pk, format!("IO {}", format_rate(pk as f64)))
        }
    };

    let inner = Rect::from_min_max(Pos2::new(rect.left() + 2.0, rect.top() + 3.0), Pos2::new(rect.right() - 2.0, rect.bottom() - 2.0));
    if let Some(sec) = secondary {
        draw_area_series(p, inner, sec, max_floor, pal.secondary, 0.14 * vis, 1.1_f32, vis);
    }
    draw_area_series(p, inner, primary, max_floor, primary_col, 0.25 * vis, 1.7_f32, vis);
    // Live event markers (vertical colored ticks for IP/VPN/port/spike events!)
    for &(slot, kind) in &snap.event_markers {
        let t = (slot as f32 / 47.0).clamp(0.0, 1.0);
        let x = inner.left() + t * inner.width();
        let col = match kind {
            0 => pal.alert,
            1 => pal.warn,
            _ => pal.secondary,
        };
        p.line_segment(
            [Pos2::new(x, inner.top()), Pos2::new(x, inner.bottom())],
            Stroke::new(1.0_f32, with_alpha(col, (140.0 * vis) as u8)),
        );
    }
    if show_labels {
        p.text(Pos2::new(rect.right() - 5.0, rect.top() + 8.0), Align2::RIGHT_CENTER, peak_lbl, FontId::new(7.4, FontFamily::Monospace), with_alpha(pal.text_muted, (200.0 * vis) as u8));
    }
}

fn draw_area_series(
    p: &Painter,
    rect: Rect,
    data: &std::collections::VecDeque<f32>,
    max_val: f32,
    color: Color32,
    fill_alpha: f32,
    stroke_w: f32,
    vis: f32,
) {
    let n = data.len();
    if n < 2 { return; }
    let denom = max_val.max(0.001);
    let mut pts = Vec::with_capacity(n);
    for (i, v) in data.iter().enumerate() {
        let x = rect.left() + (i as f32 / (n - 1) as f32) * rect.width();
        let y = rect.bottom() - (*v / denom).clamp(0.0, 1.0) * rect.height();
        pts.push(Pos2::new(x, y));
    }
    let fill_col = with_alpha(color, (fill_alpha * 255.0) as u8);
    let base_y = rect.bottom();
    let mut mesh = egui::Mesh::default();
    for (i, &top) in pts.iter().enumerate() {
        let idx = mesh.vertices.len() as u32;
        mesh.colored_vertex(top, fill_col);
        mesh.colored_vertex(Pos2::new(top.x, base_y), Color32::TRANSPARENT);
        if i > 0 {
            mesh.add_triangle(idx - 2, idx - 1, idx);
            mesh.add_triangle(idx - 1, idx + 1, idx);
        }
    }
    p.add(Shape::mesh(mesh));
    p.add(Shape::line(pts.clone(), Stroke::new(stroke_w, with_alpha(color, (238.0 * vis) as u8))));
    if let Some(&last) = pts.last() {
        p.circle_filled(last, 3.0, with_alpha(color, (85.0 * vis) as u8));
        p.circle_filled(last, 1.8, with_alpha(Color32::WHITE, (240.0 * vis) as u8));
    }
}
