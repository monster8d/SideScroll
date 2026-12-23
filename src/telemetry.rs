use crate::tools;
use crate::win_native::{self, TcpScanner};
use serde::Serialize;
use std::collections::{BTreeSet, VecDeque};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize)]
pub struct WatchStatus {
    pub target: String,
    pub ok: bool,
    pub status_code: Option<u32>,
    pub rtt_ms: Option<f32>,
    pub cert_days_left: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub online: bool,
    pub local_ip: String,
    pub local_ipv6: Option<String>,
    pub subnet_mask: String,
    pub cidr: u8,
    pub public_ip: String,
    pub public_ip_age_secs: u64,
    pub public_ip_fetching: bool,
    pub ip_history: VecDeque<String>,
    pub geo_location: String,
    pub geo_isp: String,
    pub geo_asn: String,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub dns_tag: String,
    pub adapter_name: String,
    pub mac_address: String,
    pub link_mbps: u64,
    pub available_nics: Vec<String>,
    pub vpn_active: bool,
    pub vpn_name: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_history: VecDeque<f32>,
    pub tx_history: VecDeque<f32>,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub ping_wan_ms: Option<f32>,
    pub ping_google_ms: Option<f32>,
    pub ping_gw_ms: Option<f32>,
    pub ping_custom_ms: Option<f32>,
    pub rtt_history: VecDeque<f32>,
    pub rtt_min_ms: f32,
    pub rtt_avg_ms: f32,
    pub rtt_max_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub listening_ports: Vec<(u16, u32, String, bool)>,
    pub lan_exposed_count: usize,
    pub top_procs: Vec<(String, usize)>,
    pub top_ram_procs: Vec<(String, f32)>,
    pub dev_procs: Vec<(String, f32)>,
    pub call_app_running: bool,
    pub cam_active: bool,
    pub mic_active: bool,
    pub arp_neighbors: Vec<(String, String, &'static str)>,
    pub git_status: String,
    pub log_err_count: usize,
    pub log_warn_count: usize,
    pub speed_test_mbps: Option<f32>,
    pub speed_test_running: bool,
    pub egress_mismatch: bool,
    pub listen_count: usize,
    pub established_count: usize,
    pub time_wait_count: usize,
    pub unique_remote_peers: usize,
    pub estab_history: VecDeque<f32>,
    pub cpu_pct: f32,
    pub cpu_history: VecDeque<f32>,
    pub ram_used_gb: f32,
    pub ram_total_gb: f32,
    pub ram_pct: u32,
    pub ram_history: VecDeque<f32>,
    pub gpu_available: bool,
    pub gpu_name: String,
    pub gpu_load_pct: f32,
    pub gpu_vram_used_mb: f32,
    pub gpu_vram_total_mb: f32,
    pub gpu_temp_c: f32,
    pub gpu_history: VecDeque<f32>,
    pub disks: Vec<(String, f32, f32)>,
    pub startup_entries: Vec<(String, String, String)>,
    pub wifi_signal_pct: Option<u8>,
    pub wifi_band: String,
    pub wifi_channel: String,
    pub wifi_ssid: String,
    pub bat_present: bool,
    pub bat_pct: u8,
    pub bat_charging: bool,
    pub bat_on_ac: bool,
    pub bat_mins_left: Option<u32>,
    pub bat_rate_pct_hr: Option<f32>,
    pub power_plan: String,
    pub firewall_summary: String,
    pub firewall_all_on: bool,
    pub hosts_entries: usize,
    pub tz_offset_secs: i32,
    pub hostname: String,
    pub os_arch: String,
    pub uptime_secs: u64,
    pub alert_log: VecDeque<String>,
    pub event_markers: VecDeque<(usize, u8)>, // (graph_slot 0..47, kind: 0=IP/VPN, 1=port, 2=spike, 3=loss)
    pub watchlist_status: Vec<WatchStatus>,
    pub dns_bench: Vec<(String, Option<f32>)>,
    pub trace_lines: Vec<String>,
    pub trace_running: bool,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            online: false,
            local_ip: "Detecting...".to_string(),
            local_ipv6: None,
            subnet_mask: "255.255.255.0".to_string(),
            cidr: 24,
            public_ip: "Fetching...".to_string(),
            public_ip_age_secs: 0,
            public_ip_fetching: true,
            ip_history: VecDeque::new(),
            geo_location: "—".to_string(),
            geo_isp: "—".to_string(),
            geo_asn: "—".to_string(),
            gateway: "—".to_string(),
            dns_servers: Vec::new(),
            dns_tag: "—".to_string(),
            adapter_name: "—".to_string(),
            mac_address: "—".to_string(),
            link_mbps: 0,
            available_nics: vec!["ALL".to_string()],
            vpn_active: false,
            vpn_name: "Direct".to_string(),
            rx_bps: 0.0,
            tx_bps: 0.0,
            rx_history: VecDeque::from(vec![0.0; 48]),
            tx_history: VecDeque::from(vec![0.0; 48]),
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            session_rx_bytes: 0,
            session_tx_bytes: 0,
            ping_wan_ms: None,
            ping_google_ms: None,
            ping_gw_ms: None,
            ping_custom_ms: None,
            rtt_history: VecDeque::from(vec![0.0; 48]),
            rtt_min_ms: 0.0,
            rtt_avg_ms: 0.0,
            rtt_max_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            listening_ports: Vec::new(),
            lan_exposed_count: 0,
            top_procs: Vec::new(),
            top_ram_procs: Vec::new(),
            dev_procs: Vec::new(),
            call_app_running: false,
            cam_active: false,
            mic_active: false,
            arp_neighbors: Vec::new(),
            git_status: String::new(),
            log_err_count: 0,
            log_warn_count: 0,
            speed_test_mbps: None,
            speed_test_running: false,
            egress_mismatch: false,
            listen_count: 0,
            established_count: 0,
            time_wait_count: 0,
            unique_remote_peers: 0,
            estab_history: VecDeque::from(vec![0.0; 48]),
            cpu_pct: 0.0,
            cpu_history: VecDeque::from(vec![0.0; 48]),
            ram_used_gb: 0.0,
            ram_total_gb: 0.0,
            ram_pct: 0,
            ram_history: VecDeque::from(vec![0.0; 48]),
            gpu_available: false,
            gpu_name: "—".to_string(),
            gpu_load_pct: 0.0,
            gpu_vram_used_mb: 0.0,
            gpu_vram_total_mb: 0.0,
            gpu_temp_c: 0.0,
            gpu_history: VecDeque::from(vec![0.0; 48]),
            disks: Vec::new(),
            startup_entries: Vec::new(),
            wifi_signal_pct: None,
            wifi_band: "—".to_string(),
            wifi_channel: "—".to_string(),
            wifi_ssid: "—".to_string(),
            bat_present: false,
            bat_pct: 0,
            bat_charging: false,
            bat_on_ac: true,
            bat_mins_left: None,
            bat_rate_pct_hr: None,
            power_plan: "Balanced".to_string(),
            firewall_summary: "Checking...".to_string(),
            firewall_all_on: true,
            hosts_entries: 0,
            tz_offset_secs: win_native::local_tz_offset_secs(),
            hostname: win_native::hostname(),
            os_arch: std::env::consts::ARCH.to_uppercase(),
            uptime_secs: win_native::uptime_secs(),
            alert_log: VecDeque::new(),
            event_markers: VecDeque::new(),
            watchlist_status: Vec::new(),
            dns_bench: Vec::new(),
            trace_lines: Vec::new(),
            trace_running: false,
        }
    }
}

struct SharedStore {
    version: u64,
    data: Arc<TelemetrySnapshot>,
}

struct WakeSignal {
    flag: Mutex<bool>,
    cvar: Condvar,
}

impl WakeSignal {
    fn new() -> Self {
        Self {
            flag: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }
    fn notify(&self) {
        if let Ok(mut f) = self.flag.lock() {
            *f = true;
            self.cvar.notify_all();
        }
    }
    fn wait_timeout(&self, dur: Duration) {
        if let Ok(mut f) = self.flag.lock() {
            if *f {
                *f = false;
                return;
            }
            let (mut f2, _) = self.cvar.wait_timeout(f, dur).unwrap_or_else(|e| e.into_inner());
            *f2 = false;
        } else {
            thread::sleep(dur);
        }
    }
}

struct AlertQueue {
    events: VecDeque<(String, bool)>, // (message, is_critical)
}

pub struct TelemetryService {
    store: Arc<RwLock<SharedStore>>,
    hud_active: Arc<AtomicBool>,
    net_dirty: Arc<AtomicBool>,
    force_public_refresh: Arc<AtomicBool>,
    force_watchlist_refresh: Arc<AtomicBool>,
    reset_session_flag: Arc<AtomicBool>,
    refresh_ms: Arc<AtomicU64>,
    pub_refresh_secs: Arc<AtomicU64>,
    selected_nic: Arc<RwLock<String>>,
    custom_ping_target: Arc<RwLock<String>>,
    watchlist: Arc<RwLock<Vec<String>>>,
    spike_mbps: Arc<AtomicU64>,
    alert_ip: Arc<AtomicBool>,
    alert_port: Arc<AtomicBool>,
    alert_usb: Arc<AtomicBool>,
    alert_startup: Arc<AtomicBool>,
    persist_log: Arc<AtomicBool>,
    os_toast: Arc<AtomicBool>,
    expected_egress: Arc<RwLock<String>>,
    git_repo_path: Arc<RwLock<String>>,
    watch_proc_name: Arc<RwLock<String>>,
    watch_log_path: Arc<RwLock<String>>,
    alert_queue: Arc<Mutex<AlertQueue>>,
    wake_fast: Arc<WakeSignal>,
    wake_pub: Arc<WakeSignal>,
    wake_watch: Arc<WakeSignal>,
}

impl TelemetryService {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        refresh_secs: u64,
        pub_refresh_secs: u64,
        selected_nic: String,
        custom_ping_target: String,
        watchlist: Vec<String>,
        spike_mbps: f32,
        alert_ip: bool,
        alert_port: bool,
        alert_usb: bool,
        alert_startup: bool,
        persist_log: bool,
        os_toast: bool,
        expected_egress: String,
        git_repo_path: String,
        watch_proc_name: String,
        watch_log_path: String,
    ) -> Self {
        let store = Arc::new(RwLock::new(SharedStore {
            version: 1,
            data: Arc::new(TelemetrySnapshot::default()),
        }));
        let hud_active = Arc::new(AtomicBool::new(false));
        let net_dirty = Arc::new(AtomicBool::new(true));
        let force_public_refresh = Arc::new(AtomicBool::new(true));
        let force_watchlist_refresh = Arc::new(AtomicBool::new(true));
        let reset_session_flag = Arc::new(AtomicBool::new(false));
        let refresh_ms = Arc::new(AtomicU64::new((refresh_secs.max(1) * 500).clamp(400, 2000)));
        let pub_refresh_atom = Arc::new(AtomicU64::new(pub_refresh_secs.max(15)));
        let nic_arc = Arc::new(RwLock::new(selected_nic));
        let ping_arc = Arc::new(RwLock::new(custom_ping_target));
        let watch_arc = Arc::new(RwLock::new(watchlist));
        let spike_atom = Arc::new(AtomicU64::new((spike_mbps.max(1.0) * 100.0) as u64));
        let alert_ip_atom = Arc::new(AtomicBool::new(alert_ip));
        let alert_port_atom = Arc::new(AtomicBool::new(alert_port));
        let alert_usb_atom = Arc::new(AtomicBool::new(alert_usb));
        let alert_startup_atom = Arc::new(AtomicBool::new(alert_startup));
        let persist_log_atom = Arc::new(AtomicBool::new(persist_log));
        let os_toast_atom = Arc::new(AtomicBool::new(os_toast));
        let egress_arc = Arc::new(RwLock::new(expected_egress));
        let git_arc = Arc::new(RwLock::new(git_repo_path));
        let watch_proc_arc = Arc::new(RwLock::new(watch_proc_name));
        let watch_log_arc = Arc::new(RwLock::new(watch_log_path));
        let alert_queue = Arc::new(Mutex::new(AlertQueue {
            events: VecDeque::new(),
        }));
        let wake_fast = Arc::new(WakeSignal::new());
        let wake_pub = Arc::new(WakeSignal::new());
        let wake_watch = Arc::new(WakeSignal::new());

        // Thread 1: Kernel event-driven network change watcher (0.00% CPU idle!)
        {
            let net_dirty = Arc::clone(&net_dirty);
            let force_pub = Arc::clone(&force_public_refresh);
            let wake_fast = Arc::clone(&wake_fast);
            let wake_pub = Arc::clone(&wake_pub);
            thread::spawn(move || loop {
                if win_native::wait_for_network_change() {
                    net_dirty.store(true, Ordering::SeqCst);
                    force_pub.store(true, Ordering::SeqCst);
                    wake_fast.notify();
                    wake_pub.notify();
                    thread::sleep(Duration::from_millis(180));
                } else {
                    thread::sleep(Duration::from_secs(2));
                }
            });
        }

        // Thread 2: Pure Win32 fast telemetry loop (0 subprocesses during normal ticks!)
        {
            let store = Arc::clone(&store);
            let hud_active = Arc::clone(&hud_active);
            let net_dirty = Arc::clone(&net_dirty);
            let reset_sess = Arc::clone(&reset_session_flag);
            let nic_arc = Arc::clone(&nic_arc);
            let spike_atom = Arc::clone(&spike_atom);
            let alert_ip_atom = Arc::clone(&alert_ip_atom);
            let alert_port_atom = Arc::clone(&alert_port_atom);
            let alert_usb_atom = Arc::clone(&alert_usb_atom);
            let alert_startup_atom = Arc::clone(&alert_startup_atom);
            let persist_log_atom = Arc::clone(&persist_log_atom);
            let os_toast_atom = Arc::clone(&os_toast_atom);
            let egress_arc = Arc::clone(&egress_arc);
            let git_arc = Arc::clone(&git_arc);
            let watch_proc_arc = Arc::clone(&watch_proc_arc);
            let watch_log_arc = Arc::clone(&watch_log_arc);
            let alert_queue = Arc::clone(&alert_queue);
            let wake_fast = Arc::clone(&wake_fast);
            let refresh_ms = Arc::clone(&refresh_ms);

            thread::spawn(move || {
                let mut tcp_scanner = TcpScanner::new();
                let mut prev_cpu = win_native::system_times();
                let mut prev_if = win_native::query_if_totals("ALL");
                let mut prev_if_time = Instant::now();
                let mut prev_nic_filter = String::from("ALL");
                let mut last_local_ip = String::new();
                let mut last_vpn: Option<bool> = None;
                let mut last_dns = String::new();
                let mut last_ports: BTreeSet<u16> = BTreeSet::new();
                let mut last_drives = win_native::logical_drives_mask();
                let mut hosts_mtime: Option<SystemTime> = None;
                let mut last_wifi_check: Option<Instant> = None;
                let mut last_fw_check: Option<Instant> = None;
                let mut last_gpu_check: Option<Instant> = None;
                let mut last_startup_check: Option<Instant> = None;
                let mut last_disk_check: Option<Instant> = None;
                let mut last_plan_check: Option<Instant> = None;
                let mut last_proc_check: Option<Instant> = None;
                let mut last_arp_check: Option<Instant> = None;
                let mut last_cam_check: Option<Instant> = None;
                let mut last_git_check: Option<Instant> = None;
                let mut watch_proc_was_running = false;
                let mut watch_log_mtime: Option<SystemTime> = None;
                let mut last_startup_set: BTreeSet<String> = BTreeSet::new();
                let mut bat_sample: Option<(u8, Instant)> = None;
                let mut last_spike_alert: Option<Instant> = None;
                let mut last_egress_alert: Option<Instant> = None;
                let mut session_base_rx: Option<u64> = None;
                let mut session_base_tx: Option<u64> = None;
                let mut state = TelemetrySnapshot::default();
                let mut version = 1u64;

                let push_alert = |st: &mut TelemetrySnapshot, msg: String, crit: bool, kind: u8| {
                    let ts = tools::format_local_clock(tools::now_unix_secs(), st.tz_offset_secs);
                    let line = format!("[{}] {}", ts, msg);
                    if st.alert_log.len() >= 24 {
                        st.alert_log.pop_back();
                    }
                    st.alert_log.push_front(line.clone());
                    if st.event_markers.len() >= 14 {
                        st.event_markers.pop_front();
                    }
                    st.event_markers.push_back((47, kind));
                    if persist_log_atom.load(Ordering::Relaxed) {
                        append_event_log(&line);
                    }
                    if crit && os_toast_atom.load(Ordering::Relaxed) {
                        win_native::show_tray_toast("NetDial HUD Alert", &msg);
                    }
                    if let Ok(mut q) = alert_queue.lock() {
                        if q.events.len() < 8 {
                            q.events.push_back((msg, crit));
                        }
                    }
                };

                loop {
                    let active = hud_active.load(Ordering::Relaxed);
                    let cur_filter = nic_arc
                        .read()
                        .map(|s| s.clone())
                        .unwrap_or_else(|_| "ALL".to_string());
                    let filter_changed = cur_filter != prev_nic_filter;
                    if filter_changed {
                        prev_nic_filter = cur_filter.clone();
                        prev_if = None;
                    }

                    // 1. Local IPv4 + IPv6 check (0 packets sent, <0.05ms)
                    let local_ip = detect_local_ip();
                    let online = local_ip.is_some();
                    let local_ip_str = local_ip.unwrap_or_else(|| "Offline".to_string());
                    state.local_ipv6 = detect_local_ipv6();
                    if local_ip_str != last_local_ip {
                        last_local_ip = local_ip_str.clone();
                        net_dirty.store(true, Ordering::SeqCst);
                    }
                    state.online = online;
                    state.local_ip = local_ip_str.clone();

                    // 2. Per-NIC / Total 64-bit Rx/Tx + Link speed + VPN check (<0.08ms)
                    let now = Instant::now();
                    let elapsed = now.duration_since(prev_if_time).as_secs_f64().max(0.2);
                    if let Some(cur_if) = win_native::query_if_totals(&cur_filter) {
                        if reset_sess.swap(false, Ordering::SeqCst)
                            || session_base_rx.is_none()
                            || filter_changed
                        {
                            session_base_rx = Some(cur_if.rx_bytes);
                            session_base_tx = Some(cur_if.tx_bytes);
                        }
                        if let Some(ref p) = prev_if {
                            if cur_if.rx_bytes >= p.rx_bytes {
                                state.rx_bps = (cur_if.rx_bytes - p.rx_bytes) as f64 / elapsed;
                            }
                            if cur_if.tx_bytes >= p.tx_bytes {
                                state.tx_bps = (cur_if.tx_bytes - p.tx_bytes) as f64 / elapsed;
                            }
                        }
                        state.total_rx_bytes = cur_if.rx_bytes;
                        state.total_tx_bytes = cur_if.tx_bytes;
                        state.session_rx_bytes =
                            cur_if.rx_bytes.saturating_sub(session_base_rx.unwrap_or(cur_if.rx_bytes));
                        state.session_tx_bytes =
                            cur_if.tx_bytes.saturating_sub(session_base_tx.unwrap_or(cur_if.tx_bytes));
                        state.link_mbps = cur_if.link_mbps;
                        state.available_nics.clear();
                        state.available_nics.push("ALL".to_string());
                        for n in &cur_if.nics {
                            state.available_nics.push(n.name.clone());
                        }

                        if let Some(pv) = last_vpn {
                            if pv != cur_if.vpn_active && alert_ip_atom.load(Ordering::Relaxed) {
                                let msg = if cur_if.vpn_active {
                                    format!("VPN UP: {}", cur_if.vpn_name)
                                } else {
                                    "VPN DROPPED -> DIRECT!".to_string()
                                };
                                push_alert(&mut state, msg, !cur_if.vpn_active, 0);
                            }
                        }
                        last_vpn = Some(cur_if.vpn_active);
                        state.vpn_active = cur_if.vpn_active;
                        state.vpn_name = cur_if.vpn_name.clone();
                        prev_if = Some(cur_if);
                        prev_if_time = now;
                    }

                    push_capped(&mut state.rx_history, state.rx_bps as f32, 48);
                    push_capped(&mut state.tx_history, state.tx_bps as f32, 48);
                    // Shift live graph event markers left by 1 sample so they scroll with the curve!
                    for m in state.event_markers.iter_mut() {
                        m.0 = m.0.saturating_sub(1);
                    }
                    state.event_markers.retain(|m| m.0 > 0);

                    // Bandwidth spike alert
                    let thresh_mbps = spike_atom.load(Ordering::Relaxed) as f64 / 100.0;
                    let cur_mbps = (state.rx_bps * 8.0) / 1_000_000.0;
                    if cur_mbps >= thresh_mbps
                        && last_spike_alert
                            .map(|t| t.elapsed() > Duration::from_secs(15))
                            .unwrap_or(true)
                    {
                        last_spike_alert = Some(now);
                        push_alert(
                            &mut state,
                            format!("RX spike {:.1} Mbps", cur_mbps),
                            false,
                            2,
                        );
                    }

                    // 3. Process-mapped TCP table (<0.15ms, cached PID names!)
                    let tcp = tcp_scanner.scan();
                    let cur_port_set: BTreeSet<u16> =
                        tcp.listening_ports.iter().map(|(p, _, _, _)| *p).collect();
                    if !last_ports.is_empty() && alert_port_atom.load(Ordering::Relaxed) {
                        for &(port, _pid, ref pname, is_lan) in &tcp.listening_ports {
                            if !last_ports.contains(&port) {
                                push_alert(
                                    &mut state,
                                    format!("New LISTEN :{} {} ({})", port, if is_lan { "[LAN]" } else { "[LO]" }, pname),
                                    is_lan,
                                    1,
                                );
                                break;
                            }
                        }
                    }
                    last_ports = cur_port_set;
                    state.lan_exposed_count = tcp.listening_ports.iter().filter(|(_, _, _, lan)| *lan).count();
                    state.listening_ports = tcp.listening_ports;
                    state.top_procs = tcp.top_procs;
                    state.listen_count = tcp.listen_count;
                    state.established_count = tcp.established;
                    state.time_wait_count = tcp.time_wait;
                    state.unique_remote_peers = tcp.unique_remote_peers;
                    push_capped(&mut state.estab_history, tcp.established as f32, 48);

                    // 4. CPU / RAM / Battery / Uptime (<0.05ms)
                    let cur_cpu = win_native::system_times();
                    if let (Some((pi, pk, pu)), Some((ci, ck, cu))) = (prev_cpu, cur_cpu) {
                        let di = ci.saturating_sub(pi) as f64;
                        let dk = ck.saturating_sub(pk) as f64;
                        let du = cu.saturating_sub(pu) as f64;
                        let total = dk + du;
                        if total > 0.0 {
                            state.cpu_pct =
                                (((total - di) / total) * 100.0).clamp(0.0, 100.0) as f32;
                        }
                    }
                    prev_cpu = cur_cpu;
                    push_capped(&mut state.cpu_history, state.cpu_pct, 48);

                    if let Some((used, total, pct)) = win_native::memory_usage() {
                        state.ram_used_gb = used;
                        state.ram_total_gb = total;
                        state.ram_pct = pct;
                    }
                    push_capped(&mut state.ram_history, state.ram_pct as f32, 48);

                    let bat = win_native::battery_status();
                    state.bat_present = bat.present;
                    state.bat_pct = bat.pct;
                    state.bat_charging = bat.charging;
                    state.bat_on_ac = bat.on_ac;
                    state.bat_mins_left = bat.mins_left;
                    if bat.present {
                        if let Some((prev_pct, prev_t)) = bat_sample {
                            let hrs = now.duration_since(prev_t).as_secs_f32() / 3600.0;
                            if hrs >= 0.03 && prev_pct != bat.pct {
                                state.bat_rate_pct_hr = Some((bat.pct as f32 - prev_pct as f32) / hrs);
                                bat_sample = Some((bat.pct, now));
                            }
                        } else {
                            bat_sample = Some((bat.pct, now));
                        }
                    }
                    state.uptime_secs = win_native::uptime_secs();

                    // Disk free space (every 15s, <0.02ms)
                    if last_disk_check
                        .map(|t| t.elapsed() >= Duration::from_secs(15))
                        .unwrap_or(true)
                    {
                        last_disk_check = Some(now);
                        state.disks = win_native::disk_free_list();
                    }

                    // Active Windows power plan (startup + every 90s)
                    if last_plan_check
                        .map(|t| t.elapsed() >= Duration::from_secs(90))
                        .unwrap_or(true)
                    {
                        last_plan_check = Some(now);
                        state.power_plan = read_power_plan();
                    }

                    // GPU stats via nvidia-smi (ONLY every 3s when expanded!)
                    if last_gpu_check.is_none()
                        || (active
                            && last_gpu_check
                                .map(|t| t.elapsed() >= Duration::from_secs(3))
                                .unwrap_or(true))
                    {
                        last_gpu_check = Some(now);
                        if let Some((name, load, used, total, temp)) = query_nvidia_gpu() {
                            state.gpu_available = true;
                            state.gpu_name = name;
                            state.gpu_load_pct = load;
                            state.gpu_vram_used_mb = used;
                            state.gpu_vram_total_mb = total;
                            state.gpu_temp_c = temp;
                            push_capped(&mut state.gpu_history, load, 48);
                        }
                    }

                    // Startup Run registry watcher (every 30s, pure Win32 RegEnumValueW!)
                    if last_startup_check
                        .map(|t| t.elapsed() >= Duration::from_secs(30))
                        .unwrap_or(true)
                    {
                        last_startup_check = Some(now);
                        let entries = win_native::startup_run_entries();
                        let cur_set: BTreeSet<String> =
                            entries.iter().map(|(h, n, _)| format!("{}:{}", h, n)).collect();
                        if !last_startup_set.is_empty() && alert_startup_atom.load(Ordering::Relaxed) {
                            for k in cur_set.difference(&last_startup_set) {
                                push_alert(&mut state, format!("New Startup: {}", k), true, 1);
                            }
                        }
                        last_startup_set = cur_set;
                        state.startup_entries = entries;
                    }

                    // Single lightweight Toolhelp32 snapshot every 4s (Top RAM, dev/agent procs, calls, process-finish watch!)
                    if last_proc_check
                        .map(|t| t.elapsed() >= Duration::from_secs(4))
                        .unwrap_or(true)
                    {
                        last_proc_check = Some(now);
                        let (top_ram, dev, call_on, names) = win_native::snapshot_processes();
                        state.top_ram_procs = top_ram;
                        state.dev_procs = dev;
                        state.call_app_running = call_on;

                        let wp = watch_proc_arc.read().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
                        if !wp.is_empty() {
                            let is_running = names.iter().any(|n| n.contains(&wp));
                            if watch_proc_was_running && !is_running {
                                push_alert(&mut state, format!("Process finished: {}", wp), true, 1);
                            }
                            watch_proc_was_running = is_running;
                        } else {
                            watch_proc_was_running = false;
                        }
                    }

                    // Camera / Mic active privacy indicator (every 4s, registry check)
                    if last_cam_check
                        .map(|t| t.elapsed() >= Duration::from_secs(4))
                        .unwrap_or(true)
                    {
                        last_cam_check = Some(now);
                        let (cam, mic) = win_native::check_cam_mic_active();
                        state.cam_active = cam;
                        state.mic_active = mic;
                    }

                    // Read-only ARP neighbor table (every 15s when expanded)
                    if last_arp_check.is_none()
                        || (active
                            && last_arp_check
                                .map(|t| t.elapsed() >= Duration::from_secs(15))
                                .unwrap_or(true))
                    {
                        last_arp_check = Some(now);
                        state.arp_neighbors = win_native::arp_neighbors();
                    }

                    // Optional Git repo status badge (every 10s when path set)
                    if last_git_check
                        .map(|t| t.elapsed() >= Duration::from_secs(10))
                        .unwrap_or(true)
                    {
                        last_git_check = Some(now);
                        let repo = git_arc.read().map(|s| s.trim().to_string()).unwrap_or_default();
                        if !repo.is_empty() {
                            state.git_status = read_git_status(&repo);
                        } else {
                            state.git_status.clear();
                        }
                    }

                    // Optional log-file ERROR/WARN counter (mtime-gated!)
                    let lp = watch_log_arc.read().map(|s| s.trim().to_string()).unwrap_or_default();
                    if !lp.is_empty() {
                        if let Ok(meta) = std::fs::metadata(&lp) {
                            let mt = meta.modified().ok();
                            if mt != watch_log_mtime {
                                watch_log_mtime = mt;
                                let (e, w) = count_log_errors(&lp);
                                if e > state.log_err_count && state.log_err_count > 0 {
                                    push_alert(&mut state, format!("Log: {} ERROR(s)", e), false, 2);
                                }
                                state.log_err_count = e;
                                state.log_warn_count = w;
                            }
                        }
                    } else {
                        state.log_err_count = 0;
                        state.log_warn_count = 0;
                    }

                    // 5. USB / Drive attach/detach check (0.001ms bitmask!)
                    let drives = win_native::logical_drives_mask();
                    if drives != last_drives {
                        let added = drives & !last_drives;
                        let removed = last_drives & !drives;
                        last_drives = drives;
                        if alert_usb_atom.load(Ordering::Relaxed) {
                            if added != 0 {
                                let letter = (b'A' + added.trailing_zeros() as u8) as char;
                                push_alert(&mut state, format!("Drive attached ({}:)", letter), false, 0);
                            } else if removed != 0 {
                                let letter = (b'A' + removed.trailing_zeros() as u8) as char;
                                push_alert(&mut state, format!("Drive removed ({}:)", letter), false, 0);
                            }
                        }
                    }

                    // 6. Hosts file entry count (only re-reads if mtime changed!)
                    if let Ok(meta) = std::fs::metadata(r"C:\Windows\System32\drivers\etc\hosts") {
                        let mt = meta.modified().ok();
                        if mt != hosts_mtime {
                            hosts_mtime = mt;
                            state.hosts_entries = count_hosts_entries();
                        }
                    }

                    // 7. Adapter / Gateway / DNS / MAC (event-driven ONLY!)
                    let dirty = net_dirty.swap(false, Ordering::SeqCst);
                    if dirty {
                        let info = parse_ipconfig(&local_ip_str);
                        let new_dns = info.dns_servers.first().cloned().unwrap_or_default();
                        if !last_dns.is_empty()
                            && !new_dns.is_empty()
                            && new_dns != last_dns
                            && alert_ip_atom.load(Ordering::Relaxed)
                        {
                            push_alert(
                                &mut state,
                                format!("DNS changed -> {}", new_dns),
                                true,
                                0,
                            );
                        }
                        if !new_dns.is_empty() {
                            last_dns = new_dns;
                        }
                        state.adapter_name = info.adapter_name;
                        state.mac_address = info.mac;
                        state.subnet_mask = info.subnet_mask.clone();
                        state.cidr = mask_to_cidr(&info.subnet_mask);
                        state.gateway = info.gateway;
                        state.dns_tag = classify_dns(&info.dns_servers);
                        state.dns_servers = info.dns_servers;
                        if info.vpn_active && !state.vpn_active {
                            state.vpn_active = true;
                            state.vpn_name = info.vpn_name;
                        }
                    }

                    // 8. Wi-Fi signal/band/channel (event-driven or every 15s when expanded)
                    if dirty
                        || last_wifi_check.is_none()
                        || (active
                            && last_wifi_check
                                .map(|t| t.elapsed() >= Duration::from_secs(15))
                                .unwrap_or(true))
                    {
                        last_wifi_check = Some(now);
                        if let Some(wf) = parse_wifi_info() {
                            state.wifi_signal_pct = wf.signal_pct;
                            state.wifi_band = wf.band;
                            state.wifi_channel = wf.channel;
                            state.wifi_ssid = wf.ssid;
                        } else {
                            state.wifi_signal_pct = None;
                            state.wifi_band = "—".to_string();
                            state.wifi_channel = "—".to_string();
                            state.wifi_ssid = "Wired / Off".to_string();
                        }
                    }

                    // 9. Windows Firewall profile check (once on startup + every 120s)
                    if last_fw_check
                        .map(|t| t.elapsed() >= Duration::from_secs(120))
                        .unwrap_or(true)
                    {
                        last_fw_check = Some(now);
                        let (sum, all_on) = check_firewall_posture();
                        state.firewall_summary = sum;
                        state.firewall_all_on = all_on;
                    }

                    // Merge fields owned by dedicated non-blocking threads
                    version = version.wrapping_add(1);
                    if let Ok(mut w) = store.write() {
                        state.public_ip = w.data.public_ip.clone();
                        state.public_ip_age_secs = w.data.public_ip_age_secs;
                        state.public_ip_fetching = w.data.public_ip_fetching;
                        state.ip_history = w.data.ip_history.clone();
                        state.geo_location = w.data.geo_location.clone();
                        state.geo_isp = w.data.geo_isp.clone();
                        state.geo_asn = w.data.geo_asn.clone();
                        state.ping_wan_ms = w.data.ping_wan_ms;
                        state.ping_google_ms = w.data.ping_google_ms;
                        state.ping_gw_ms = w.data.ping_gw_ms;
                        state.ping_custom_ms = w.data.ping_custom_ms;
                        state.rtt_history = w.data.rtt_history.clone();
                        state.rtt_min_ms = w.data.rtt_min_ms;
                        state.rtt_avg_ms = w.data.rtt_avg_ms;
                        state.rtt_max_ms = w.data.rtt_max_ms;
                        state.jitter_ms = w.data.jitter_ms;
                        state.loss_pct = w.data.loss_pct;
                        state.watchlist_status = w.data.watchlist_status.clone();
                        state.dns_bench = w.data.dns_bench.clone();
                        state.trace_lines = w.data.trace_lines.clone();
                        state.trace_running = w.data.trace_running;
                        state.speed_test_mbps = w.data.speed_test_mbps;
                        state.speed_test_running = w.data.speed_test_running;

                        // Expected egress IP/ASN/country verification guard
                        let exp = egress_arc.read().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
                        if !exp.is_empty() && state.public_ip != "Fetching..." && state.public_ip != "Unavailable" {
                            let hay = format!("{} {} {}", state.public_ip, state.geo_asn, state.geo_location).to_ascii_lowercase();
                            let mismatch = !hay.contains(&exp);
                            if mismatch && !state.egress_mismatch && last_egress_alert.map(|t| t.elapsed() > Duration::from_secs(30)).unwrap_or(true) {
                                last_egress_alert = Some(now);
                                let msg = format!("EGRESS MISMATCH: {}", state.public_ip);
                                push_alert(&mut state, msg, true, 0);
                            }
                            state.egress_mismatch = mismatch;
                        } else {
                            state.egress_mismatch = false;
                        }
                        w.version = version;
                        w.data = Arc::new(state.clone());
                    }

                    let wait = if active {
                        Duration::from_millis(refresh_ms.load(Ordering::Relaxed).clamp(400, 2000))
                    } else {
                        Duration::from_millis(2000)
                    };
                    wake_fast.wait_timeout(wait);
                }
            });
        }

        // Thread 3: Non-blocking multi-target TCP RTT + rolling Loss % / Jitter ms
        {
            let store = Arc::clone(&store);
            let hud_active = Arc::clone(&hud_active);
            let ping_arc = Arc::clone(&ping_arc);
            thread::spawn(move || {
                let mut rtt_hist = VecDeque::from(vec![0.0; 48]);
                let mut ok_hist = VecDeque::<bool>::with_capacity(48);
                loop {
                    let active = hud_active.load(Ordering::Relaxed);
                    let gw = store
                        .read()
                        .ok()
                        .map(|s| s.data.gateway.clone())
                        .unwrap_or_default();
                    let custom = ping_arc.read().map(|s| s.clone()).unwrap_or_default();

                    let ping_wan = tcp_rtt_ms("1.1.1.1:443", 550);
                    let ping_google = tcp_rtt_ms("8.8.8.8:53", 550);
                    let ping_gw = if is_ipv4(&gw) {
                        tcp_rtt_ms(&format!("{}:80", gw), 300)
                            .or_else(|| tcp_rtt_ms(&format!("{}:443", gw), 300))
                    } else {
                        None
                    };
                    let ping_custom = if !custom.trim().is_empty() {
                        tcp_rtt_ms(custom.trim(), 600)
                    } else {
                        None
                    };
                    let primary = ping_wan.or(ping_google);
                    if ok_hist.len() >= 48 {
                        ok_hist.pop_front();
                    }
                    ok_hist.push_back(primary.is_some());
                    push_capped(&mut rtt_hist, primary.unwrap_or(0.0), 48);

                    let valid: Vec<f32> = rtt_hist.iter().copied().filter(|&v| v > 0.0).collect();
                    let (mut mn, mut mx, mut avg, mut jit) = (0.0, 0.0, 0.0, 0.0);
                    if !valid.is_empty() {
                        mn = valid.iter().copied().fold(f32::MAX, f32::min);
                        mx = valid.iter().copied().fold(0.0_f32, f32::max);
                        avg = valid.iter().sum::<f32>() / valid.len() as f32;
                        if valid.len() >= 2 {
                            let diffs: f32 = valid.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                            jit = diffs / (valid.len() - 1) as f32;
                        }
                    }
                    let lost = ok_hist.iter().filter(|&&b| !b).count();
                    let loss_pct = if ok_hist.is_empty() {
                        0.0
                    } else {
                        (lost as f32 / ok_hist.len() as f32) * 100.0
                    };

                    if let Ok(mut w) = store.write() {
                        let mut next = (*w.data).clone();
                        next.ping_wan_ms = ping_wan;
                        next.ping_google_ms = ping_google;
                        next.ping_gw_ms = ping_gw;
                        next.ping_custom_ms = ping_custom;
                        next.rtt_history = rtt_hist.clone();
                        next.rtt_min_ms = mn;
                        next.rtt_avg_ms = avg;
                        next.rtt_max_ms = mx;
                        next.jitter_ms = jit;
                        next.loss_pct = loss_pct;
                        w.version = w.version.wrapping_add(1);
                        w.data = Arc::new(next);
                    }
                    thread::sleep(Duration::from_millis(if active { 1000 } else { 2200 }));
                }
            });
        }

        // Thread 4: Public IP + Geo/ASN + IP Change Leak-Guard alert
        {
            let store = Arc::clone(&store);
            let force = Arc::clone(&force_public_refresh);
            let pub_interval = Arc::clone(&pub_refresh_atom);
            let alert_ip_atom = Arc::clone(&alert_ip_atom);
            let alert_queue = Arc::clone(&alert_queue);
            let wake_pub = Arc::clone(&wake_pub);

            thread::spawn(move || {
                let mut last_fetch: Option<Instant> = None;
                let mut last_known_ip = String::new();
                loop {
                    let wait_secs = pub_interval.load(Ordering::Relaxed).max(15);
                    let forced = force.swap(false, Ordering::SeqCst);
                    let expired = last_fetch
                        .map(|t| t.elapsed() >= Duration::from_secs(wait_secs))
                        .unwrap_or(true);

                    if forced || expired {
                        let mut got_ip: Option<String> = None;
                        if let Some(body) = win_native::https_get("api.ipify.org", "/", 2500) {
                            let t = body.trim().to_string();
                            if is_valid_ip_like(&t) {
                                got_ip = Some(t);
                            }
                        }
                        if got_ip.is_none() {
                            if let Some(body) = win_native::https_get("icanhazip.com", "/", 2500) {
                                let t = body.trim().to_string();
                                if is_valid_ip_like(&t) {
                                    got_ip = Some(t);
                                }
                            }
                        }

                        let ip_changed = got_ip
                            .as_ref()
                            .map(|ip| ip != &last_known_ip)
                            .unwrap_or(false);

                        if ip_changed {
                            if let Some(ref new_ip) = got_ip {
                                let was_set = !last_known_ip.is_empty();
                                last_known_ip = new_ip.clone();
                                if let Ok(mut w) = store.write() {
                                    let mut next = (*w.data).clone();
                                    next.public_ip = new_ip.clone();
                                    next.public_ip_age_secs = 0;
                                    let ts = tools::format_local_clock(
                                        tools::now_unix_secs(),
                                        next.tz_offset_secs,
                                    );
                                    if next.ip_history.len() >= 10 {
                                        next.ip_history.pop_back();
                                    }
                                    next.ip_history.push_front(format!("{} ({})", new_ip, ts));
                                    if was_set && alert_ip_atom.load(Ordering::Relaxed) {
                                        let msg = format!("PUBLIC IP CHANGED -> {}", new_ip);
                                        if next.alert_log.len() >= 18 {
                                            next.alert_log.pop_back();
                                        }
                                        next.alert_log.push_front(format!("[{}] {}", ts, msg));
                                        if let Ok(mut q) = alert_queue.lock() {
                                            q.events.push_back((msg, true));
                                        }
                                    }
                                    w.version = w.version.wrapping_add(1);
                                    w.data = Arc::new(next);
                                }
                            }
                        }

                        let mut geo_loc = None;
                        let mut geo_isp = None;
                        let mut geo_asn = None;
                        if ip_changed || got_ip.is_none() {
                            if let Some(body) = win_native::https_get("ipwho.is", "/", 3200) {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                                    if v.get("success").and_then(|x| x.as_bool()).unwrap_or(false) {
                                        if got_ip.is_none() {
                                            if let Some(ip) = v.get("ip").and_then(|x| x.as_str()) {
                                                if is_valid_ip_like(ip.trim()) {
                                                    let t = ip.trim().to_string();
                                                    last_known_ip = t.clone();
                                                    got_ip = Some(t);
                                                }
                                            }
                                        }
                                        let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("");
                                        let cc = v
                                            .get("country_code")
                                            .and_then(|x| x.as_str())
                                            .unwrap_or("");
                                        if !city.is_empty() || !cc.is_empty() {
                                            geo_loc = Some(if !city.is_empty() && !cc.is_empty() {
                                                format!("{}, {}", city, cc)
                                            } else {
                                                format!("{}{}", city, cc)
                                            });
                                        }
                                        if let Some(conn) = v.get("connection") {
                                            if let Some(isp) = conn.get("isp").and_then(|x| x.as_str()) {
                                                if !isp.is_empty() {
                                                    geo_isp = Some(isp.to_string());
                                                }
                                            }
                                            if let Some(asn) = conn.get("asn").and_then(|x| x.as_u64()) {
                                                geo_asn = Some(format!("AS{}", asn));
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Ok(mut w) = store.write() {
                            let mut next = (*w.data).clone();
                            next.public_ip_fetching = false;
                            if let Some(ip) = got_ip {
                                next.public_ip = ip;
                                next.public_ip_age_secs = 0;
                            } else if next.public_ip == "Fetching..." {
                                next.public_ip = "Unavailable".to_string();
                            }
                            if let Some(loc) = geo_loc {
                                next.geo_location = loc;
                            }
                            if let Some(isp) = geo_isp {
                                next.geo_isp = isp;
                            }
                            if let Some(asn) = geo_asn {
                                next.geo_asn = asn;
                            }
                            w.version = w.version.wrapping_add(1);
                            w.data = Arc::new(next);
                        }
                        last_fetch = Some(Instant::now());
                    } else if let Some(t) = last_fetch {
                        if let Ok(mut w) = store.write() {
                            let age = t.elapsed().as_secs();
                            if age != w.data.public_ip_age_secs {
                                let mut next = (*w.data).clone();
                                next.public_ip_age_secs = age;
                                w.version = w.version.wrapping_add(1);
                                w.data = Arc::new(next);
                            }
                        }
                    }

                    wake_pub.wait_timeout(Duration::from_secs(1));
                }
            });
        }

        // Thread 5: Own-Service Watchlist HTTPS HEAD probes (every 30s or on demand!)
        {
            let store = Arc::clone(&store);
            let watch_arc = Arc::clone(&watch_arc);
            let force_w = Arc::clone(&force_watchlist_refresh);
            let wake_watch = Arc::clone(&wake_watch);
            thread::spawn(move || loop {
                let _ = force_w.swap(false, Ordering::SeqCst);
                let targets = watch_arc.read().map(|v| v.clone()).unwrap_or_default();
                let mut results = Vec::with_capacity(targets.len());
                for raw in targets {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    let (code, cert_days, rtt) = win_native::endpoint_probe(&raw, 2500);
                    results.push(WatchStatus {
                        target: raw,
                        ok: code.map(|c| c < 500).unwrap_or(false),
                        status_code: code,
                        rtt_ms: code.map(|_| rtt),
                        cert_days_left: cert_days,
                    });
                }
                if let Ok(mut w) = store.write() {
                    let mut next = (*w.data).clone();
                    next.watchlist_status = results;
                    w.version = w.version.wrapping_add(1);
                    w.data = Arc::new(next);
                }
                wake_watch.wait_timeout(Duration::from_secs(30));
            });
        }

        Self {
            store,
            hud_active,
            net_dirty,
            force_public_refresh,
            force_watchlist_refresh,
            reset_session_flag,
            refresh_ms,
            pub_refresh_secs: pub_refresh_atom,
            selected_nic: nic_arc,
            custom_ping_target: ping_arc,
            watchlist: watch_arc,
            spike_mbps: spike_atom,
            alert_ip: alert_ip_atom,
            alert_port: alert_port_atom,
            alert_usb: alert_usb_atom,
            alert_startup: alert_startup_atom,
            persist_log: persist_log_atom,
            os_toast: os_toast_atom,
            expected_egress: egress_arc,
            git_repo_path: git_arc,
            watch_proc_name: watch_proc_arc,
            watch_log_path: watch_log_arc,
            alert_queue,
            wake_fast,
            wake_pub,
            wake_watch,
        }
    }

    pub fn set_hud_active(&self, active: bool) {
        let prev = self.hud_active.swap(active, Ordering::Relaxed);
        if active && !prev {
            self.wake_fast.notify();
        }
    }

    pub fn trigger_public_refresh(&self) {
        self.net_dirty.store(true, Ordering::SeqCst);
        self.force_public_refresh.store(true, Ordering::SeqCst);
        self.wake_fast.notify();
        self.wake_pub.notify();
    }

    pub fn trigger_watchlist_refresh(&self) {
        self.force_watchlist_refresh.store(true, Ordering::SeqCst);
        self.wake_watch.notify();
    }

    pub fn reset_session_quota(&self) {
        self.reset_session_flag.store(true, Ordering::SeqCst);
        self.wake_fast.notify();
    }

    pub fn set_selected_nic(&self, nic: String) {
        if let Ok(mut w) = self.selected_nic.write() {
            *w = nic;
        }
        self.wake_fast.notify();
    }

    pub fn set_custom_ping(&self, target: String) {
        if let Ok(mut w) = self.custom_ping_target.write() {
            *w = target;
        }
    }

    pub fn set_watchlist(&self, list: Vec<String>) {
        if let Ok(mut w) = self.watchlist.write() {
            *w = list;
        }
        self.trigger_watchlist_refresh();
    }

    pub fn set_alert_prefs(&self, ip: bool, port: bool, usb: bool, startup: bool, persist: bool, os_toast: bool, spike_mbps: f32) {
        self.alert_ip.store(ip, Ordering::Relaxed);
        self.alert_port.store(port, Ordering::Relaxed);
        self.alert_usb.store(usb, Ordering::Relaxed);
        self.alert_startup.store(startup, Ordering::Relaxed);
        self.persist_log.store(persist, Ordering::Relaxed);
        self.os_toast.store(os_toast, Ordering::Relaxed);
        self.spike_mbps
            .store((spike_mbps.max(1.0) * 100.0) as u64, Ordering::Relaxed);
    }

    pub fn set_context_paths(&self, egress: String, git_repo: String, watch_proc: String, watch_log: String) {
        if let Ok(mut w) = self.expected_egress.write() { *w = egress; }
        if let Ok(mut w) = self.git_repo_path.write() { *w = git_repo; }
        if let Ok(mut w) = self.watch_proc_name.write() { *w = watch_proc; }
        if let Ok(mut w) = self.watch_log_path.write() { *w = watch_log; }
        self.wake_fast.notify();
    }

    pub fn trigger_flush_dns(&self) -> bool {
        win_native::run_hidden_cmd("ipconfig", &["/flushdns"]).is_some()
    }

    pub fn trigger_speed_test(&self) {
        let store = Arc::clone(&self.store);
        thread::spawn(move || {
            if let Ok(mut w) = store.write() {
                let mut next = (*w.data).clone();
                next.speed_test_running = true;
                w.version = w.version.wrapping_add(1);
                w.data = Arc::new(next);
            }
            let mbps = win_native::speed_test_download_mbps();
            if let Ok(mut w) = store.write() {
                let mut next = (*w.data).clone();
                next.speed_test_running = false;
                next.speed_test_mbps = mbps;
                w.version = w.version.wrapping_add(1);
                w.data = Arc::new(next);
            }
        });
    }

    pub fn trigger_dns_bench(&self) {
        let store = Arc::clone(&self.store);
        thread::spawn(move || {
            let sys_dns = store
                .read()
                .ok()
                .and_then(|s| s.data.dns_servers.iter().find(|d| is_ipv4(d)).cloned());
            let mut targets: Vec<(String, String)> = Vec::new();
            if let Some(d) = sys_dns {
                targets.push((format!("Sys {}", d), d));
            }
            targets.push(("CF 1.1.1.1".to_string(), "1.1.1.1".to_string()));
            targets.push(("GG 8.8.8.8".to_string(), "8.8.8.8".to_string()));
            targets.push(("Q9 9.9.9.9".to_string(), "9.9.9.9".to_string()));

            let results: Vec<(String, Option<f32>)> = targets
                .into_iter()
                .map(|(lbl, ip)| (lbl, dns_udp_rtt_ms(&ip)))
                .collect();

            if let Ok(mut w) = store.write() {
                let mut next = (*w.data).clone();
                next.dns_bench = results;
                w.version = w.version.wrapping_add(1);
                w.data = Arc::new(next);
            }
        });
    }

    pub fn trigger_traceroute(&self, target: String) {
        let store = Arc::clone(&self.store);
        let host = target
            .split(':')
            .next()
            .unwrap_or("1.1.1.1")
            .trim()
            .to_string();
        let host = if host.is_empty() { "1.1.1.1".to_string() } else { host };
        thread::spawn(move || {
            if let Ok(mut w) = store.write() {
                let mut next = (*w.data).clone();
                next.trace_running = true;
                next.trace_lines = vec![format!("Tracing {}...", host)];
                w.version = w.version.wrapping_add(1);
                w.data = Arc::new(next);
            }
            let out = win_native::run_hidden_cmd("tracert", &["-d", "-h", "12", "-w", "400", &host]);
            let lines: Vec<String> = match out {
                Some(txt) => txt
                    .lines()
                    .map(str::trim)
                    .filter(|l| l.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
                    .map(|l| shorten(l, 42))
                    .collect(),
                None => vec!["tracert unavailable".to_string()],
            };
            if let Ok(mut w) = store.write() {
                let mut next = (*w.data).clone();
                next.trace_running = false;
                next.trace_lines = if lines.is_empty() {
                    vec!["No hops returned".to_string()]
                } else {
                    lines
                };
                w.version = w.version.wrapping_add(1);
                w.data = Arc::new(next);
            }
        });
    }

    pub fn set_intervals(&self, refresh_secs: u64, pub_refresh_secs: u64) {
        let ms = match refresh_secs {
            1 => 500,
            2 => 1000,
            _ => refresh_secs.max(1) * 500,
        };
        self.refresh_ms.store(ms.clamp(400, 2500), Ordering::Relaxed);
        self.pub_refresh_secs
            .store(pub_refresh_secs.max(15), Ordering::Relaxed);
        self.wake_fast.notify();
        self.wake_pub.notify();
    }

    pub fn pop_alert(&self) -> Option<(String, bool)> {
        self.alert_queue.lock().ok()?.events.pop_front()
    }

    pub fn get_if_newer(&self, cached_ver: &mut u64, cached: &mut Arc<TelemetrySnapshot>) {
        if let Ok(r) = self.store.read() {
            if r.version != *cached_ver {
                *cached_ver = r.version;
                *cached = Arc::clone(&r.data);
            }
        }
    }
}

fn push_capped(buf: &mut VecDeque<f32>, val: f32, cap: usize) {
    if buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(val);
}

fn detect_local_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip().to_string();
    if ip == "0.0.0.0" { None } else { Some(ip) }
}

fn detect_local_ipv6() -> Option<String> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    let ip = sock.local_addr().ok()?.ip().to_string();
    if ip == "::" || ip.starts_with("fe80:") {
        None
    } else {
        Some(ip)
    }
}

fn tcp_rtt_ms(addr_str: &str, timeout_ms: u64) -> Option<f32> {
    let addr: SocketAddr = addr_str.parse().ok()?;
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
        Ok(stream) => {
            let ms = start.elapsed().as_secs_f32() * 1000.0;
            drop(stream);
            Some(ms)
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                Some(start.elapsed().as_secs_f32() * 1000.0)
            } else {
                None
            }
        }
    }
}

struct WifiInfo {
    signal_pct: Option<u8>,
    band: String,
    channel: String,
    ssid: String,
}

fn parse_wifi_info() -> Option<WifiInfo> {
    let out = win_native::run_hidden_cmd("netsh", &["wlan", "show", "interfaces"])?;
    let mut connected = false;
    let mut info = WifiInfo {
        signal_pct: None,
        band: "—".to_string(),
        channel: "—".to_string(),
        ssid: "—".to_string(),
    };
    for line in out.lines() {
        let t = line.trim();
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if kl == "state" && val.eq_ignore_ascii_case("connected") {
            connected = true;
        } else if kl == "ssid" && !val.is_empty() {
            info.ssid = val.to_string();
        } else if kl == "signal" {
            info.signal_pct = val.trim_end_matches('%').trim().parse::<u8>().ok();
        } else if kl == "channel" {
            info.channel = val.to_string();
        } else if kl == "band" || kl == "radio type" {
            if info.band == "—" || kl == "band" {
                info.band = val.to_string();
            }
        }
    }
    if connected { Some(info) } else { None }
}

fn append_event_log(line: &str) {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let dir = base.join("NetDialHUD");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("events.log"))
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", line);
    }
}

fn read_git_status(repo: &str) -> String {
    let Some(out) = win_native::run_hidden_cmd("git", &["-C", repo, "status", "--porcelain=v1", "-b"]) else {
        return String::new();
    };
    let mut lines = out.lines();
    let header = lines.next().unwrap_or("");
    if !header.starts_with("## ") {
        return String::new();
    }
    let branch = header[3..]
        .split("...")
        .next()
        .unwrap_or("?")
        .trim();
    let dirty = lines.filter(|l| !l.trim().is_empty()).count();
    if dirty > 0 {
        format!("{} (+{} dirty)", shorten(branch, 18), dirty)
    } else {
        format!("{} (clean)", shorten(branch, 20))
    }
}

fn count_log_errors(path: &str) -> (usize, usize) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return (0, 0);
    };
    let mut errs = 0usize;
    let mut warns = 0usize;
    for l in txt.lines().rev().take(400) {
        let up = l.to_ascii_uppercase();
        if up.contains("ERROR") || up.contains("FATAL") || up.contains("PANIC") {
            errs += 1;
        } else if up.contains("WARN") {
            warns += 1;
        }
    }
    (errs, warns)
}

fn read_power_plan() -> String {
    let Some(out) = win_native::run_hidden_cmd("powercfg", &["/getactivescheme"]) else {
        return "Balanced".to_string();
    };
    if let Some(start) = out.find('(') {
        if let Some(end) = out[start + 1..].find(')') {
            return out[start + 1..start + 1 + end].trim().to_string();
        }
    }
    "Balanced".to_string()
}

fn query_nvidia_gpu() -> Option<(String, f32, f32, f32, f32)> {
    let out = win_native::run_hidden_cmd(
        "nvidia-smi",
        &[
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ],
    )?;
    let line = out.lines().next()?.trim();
    let cols: Vec<&str> = line.split(',').map(str::trim).collect();
    if cols.len() < 5 {
        return None;
    }
    let name = cols[0].replace("NVIDIA GeForce ", "");
    let load = cols[1].parse::<f32>().ok()?;
    let used = cols[2].parse::<f32>().ok()?;
    let total = cols[3].parse::<f32>().ok()?;
    let temp = cols[4].parse::<f32>().ok()?;
    Some((name, load, used, total, temp))
}

/// Pure-Rust 29-byte UDP DNS A-record query benchmark (zero crates, zero subprocesses!).
fn dns_udp_rtt_ms(server_ip: &str) -> Option<f32> {
    let addr: SocketAddr = format!("{}:53", server_ip).parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok()?;
    // Minimal RFC 1035 query for example.com A IN
    let pkt: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        0x03, b'c', b'o', b'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    let mut recv = [0u8; 128];
    let start = Instant::now();
    sock.send_to(&pkt, addr).ok()?;
    let (n, _) = sock.recv_from(&mut recv).ok()?;
    if n >= 12 {
        Some(start.elapsed().as_secs_f32() * 1000.0)
    } else {
        None
    }
}

fn count_hosts_entries() -> usize {
    let Ok(txt) = std::fs::read_to_string(r"C:\Windows\System32\drivers\etc\hosts") else {
        return 0;
    };
    txt.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
}

fn check_firewall_posture() -> (String, bool) {
    let Some(out) = win_native::run_hidden_cmd("netsh", &["advfirewall", "show", "allprofiles", "state"]) else {
        return ("Unknown".to_string(), false);
    };
    let mut states = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.to_ascii_lowercase().starts_with("state") {
            let on = t.to_ascii_uppercase().contains("ON");
            states.push(on);
        }
    }
    if states.is_empty() {
        return ("Unknown".to_string(), false);
    }
    let on_cnt = states.iter().filter(|&&b| b).count();
    let all_on = on_cnt == states.len();
    (format!("FW {}/{} ON", on_cnt, states.len()), all_on)
}

struct AdapterInfo {
    adapter_name: String,
    mac: String,
    subnet_mask: String,
    gateway: String,
    dns_servers: Vec<String>,
    vpn_active: bool,
    vpn_name: String,
}

fn parse_ipconfig(active_ip: &str) -> AdapterInfo {
    let mut best = AdapterInfo {
        adapter_name: "Unknown".to_string(),
        mac: "—".to_string(),
        subnet_mask: "255.255.255.0".to_string(),
        gateway: "—".to_string(),
        dns_servers: Vec::new(),
        vpn_active: false,
        vpn_name: "Direct".to_string(),
    };
    let Some(text) = win_native::run_hidden_cmd("ipconfig", &["/all"]) else {
        return best;
    };

    #[derive(Default)]
    struct Section {
        name: String,
        desc: String,
        mac: String,
        ipv4: String,
        mask: String,
        gw: String,
        dns: Vec<String>,
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut cur: Option<Section> = None;
    let mut in_dns = false;
    let mut in_gw = false;

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && line.ends_with(':') {
            if let Some(s) = cur.take() {
                sections.push(s);
            }
            cur = Some(Section {
                name: line.trim_end_matches(':').to_string(),
                ..Default::default()
            });
            in_dns = false;
            in_gw = false;
            continue;
        }
        let Some(ref mut sec) = cur else { continue };
        let t = line.trim();
        if let Some((k, v)) = t.split_once(':') {
            let kl = k.to_ascii_lowercase();
            let val = v.trim().to_string();
            in_dns = false;
            in_gw = false;
            if kl.contains("description") {
                sec.desc = val;
            } else if kl.contains("physical address") {
                sec.mac = val;
            } else if kl.contains("ipv4 address") {
                let ip = val.split('(').next().unwrap_or("").trim().to_string();
                if is_ipv4(&ip) {
                    sec.ipv4 = ip;
                }
            } else if kl.contains("subnet mask") {
                if is_ipv4(&val) {
                    sec.mask = val;
                }
            } else if kl.contains("default gateway") {
                in_gw = true;
                if is_ipv4(&val) {
                    sec.gw = val;
                }
            } else if kl.contains("dns servers") {
                in_dns = true;
                if is_ipv4(&val) || val.contains(':') {
                    sec.dns.push(val);
                }
            }
        } else if in_gw && is_ipv4(t) {
            sec.gw = t.to_string();
        } else if in_dns && (is_ipv4(t) || t.contains(':')) {
            sec.dns.push(t.to_string());
        }
    }
    if let Some(s) = cur {
        sections.push(s);
    }

    let vpn_keywords = [
        "wireguard",
        "wintun",
        "openvpn",
        "tap-windows",
        "tailscale",
        "zerotier",
        "proton",
        "mullvad",
        "nordlynx",
        "warp",
        "cloudflare",
        "anyconnect",
        "vpn",
    ];
    for s in &sections {
        if s.ipv4.is_empty() {
            continue;
        }
        let hay = format!("{} {}", s.name, s.desc).to_ascii_lowercase();
        if let Some(kw) = vpn_keywords.iter().find(|k| hay.contains(**k)) {
            best.vpn_active = true;
            best.vpn_name = if !s.desc.is_empty() {
                shorten(&s.desc, 22)
            } else {
                kw.to_uppercase()
            };
            break;
        }
    }

    let chosen = sections
        .iter()
        .find(|s| !active_ip.is_empty() && s.ipv4 == active_ip)
        .or_else(|| sections.iter().find(|s| !s.ipv4.is_empty() && !s.gw.is_empty()));

    if let Some(s) = chosen {
        best.adapter_name = shorten(if !s.desc.is_empty() { &s.desc } else { &s.name }, 24);
        if !s.mac.is_empty() {
            best.mac = s.mac.clone();
        }
        if !s.mask.is_empty() {
            best.subnet_mask = s.mask.clone();
        }
        if !s.gw.is_empty() {
            best.gateway = s.gw.clone();
        }
        let mut ordered: Vec<String> = s.dns.iter().filter(|d| is_ipv4(d)).cloned().collect();
        for d in &s.dns {
            if !is_ipv4(d) {
                ordered.push(d.clone());
            }
        }
        best.dns_servers = ordered;
    }
    best
}

fn classify_dns(servers: &[String]) -> String {
    if servers.is_empty() {
        return "None".to_string();
    }
    let first = servers.iter().find(|s| is_ipv4(s)).unwrap_or(&servers[0]).as_str();
    match first {
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" => "Cloudflare".to_string(),
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" => "Google".to_string(),
        "9.9.9.9" | "149.112.112.112" => "Quad9".to_string(),
        "208.67.222.222" | "208.67.220.220" => "OpenDNS".to_string(),
        "94.140.14.14" | "94.140.15.15" => "AdGuard".to_string(),
        s if s.starts_with("192.168.") || s.starts_with("10.") || s.starts_with("172.") => {
            "Router/LAN".to_string()
        }
        _ => "ISP/Custom".to_string(),
    }
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn is_valid_ip_like(s: &str) -> bool {
    !s.is_empty() && s.len() <= 45 && (is_ipv4(s) || s.contains(':'))
}

fn mask_to_cidr(mask: &str) -> u8 {
    let octets: Vec<u8> = mask.split('.').filter_map(|p| p.parse().ok()).collect();
    if octets.len() != 4 {
        return 24;
    }
    octets.iter().map(|b| b.count_ones() as u8).sum()
}

pub fn shorten(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub fn format_rate(bps: f64) -> String {
    if bps < 1024.0 {
        format!("{:.0} B/s", bps)
    } else if bps < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else if bps < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} MB/s", bps / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB/s", bps / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_bytes_short(bytes: u64) -> String {
    let b = bytes as f64;
    if b < 1024.0 * 1024.0 {
        format!("{:.0} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_uptime(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{}d {}h {}m", d, h, m)
    } else {
        format!("{}h {:02}m", h, m)
    }
}

pub fn mask_ip(ip: &str, masked: bool) -> String {
    if !masked {
        return ip.to_string();
    }
    if is_ipv4(ip) {
        let parts: Vec<&str> = ip.split('.').collect();
        format!("{}.{}.•••.•••", parts[0], parts[1])
    } else if ip.contains(':') {
        let prefix = ip.split(':').take(2).collect::<Vec<_>>().join(":");
        format!("{}:••••:••••", prefix)
    } else {
        ip.to_string()
    }
}

pub fn mask_mac(mac: &str, masked: bool) -> String {
    if !masked || mac.len() < 8 {
        return mac.to_string();
    }
    let prefix: String = mac.chars().take(8).collect();
    format!("{}-••-••-••", prefix)
}
