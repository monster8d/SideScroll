//! Zero-dependency, zero-subprocess-spam Win32 v2.0 engine:
//! GetIfTable2 (per-NIC + totals), GetExtendedTcpTable (with cached PID→exe name),
//! NotifyAddrChange (0% CPU kernel event), WinHTTP (IP + Watchlist status),
//! GetSystemPowerStatus (battery), GetLogicalDrives (USB), EnumDisplayMonitors,
//! Fullscreen detection, RegisterHotKey (0% CPU), Shell_NotifyIconW system tray.

#[cfg(windows)]
mod imp {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::ptr;
    use std::sync::mpsc::Sender;
    use std::time::{Duration, Instant};

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_OPTION_SERVER_CERT_CONTEXT: u32 = 78;
    const CERT_CTX_PCERTINFO_OFF: usize = 24;
    const CERT_INFO_NOTAFTER_OFF: usize = 72;
    const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
    const CF_UNICODETEXT: u32 = 13;
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as isize;
    const KEY_READ: u32 = 0x20019;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const NIM_MODIFY: u32 = 1;
    const NIF_INFO: u32 = 0x0010;
    const NIIF_INFO: u32 = 0x0001;

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    // Compiler-verified x64 MIB_IF_ROW2 / MIB_IF_TABLE2 offsets
    const IF_TABLE2_TABLE_OFFSET: usize = 8;
    const IF_ROW2_SIZE: usize = 1352;
    const IF_ROW2_ALIAS: usize = 28;
    const IF_ROW2_DESC: usize = 542;
    const IF_ROW2_PHYS_LEN: usize = 1056;
    const IF_ROW2_TYPE: usize = 1128;
    const IF_ROW2_FLAGS: usize = 1152;
    const IF_ROW2_OPER_STATUS: usize = 1156;
    const IF_ROW2_TX_SPEED: usize = 1192;
    const IF_ROW2_IN_OCTETS: usize = 1208;
    const IF_ROW2_OUT_OCTETS: usize = 1280;
    const IF_TYPE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: u32 = 1;

    // Hotkey & Tray constants
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_HOTKEY: u32 = 0x0312;
    const WM_USER: u32 = 0x0400;
    const WM_TRAY: u32 = WM_USER + 42;
    const WM_RBUTTONUP: usize = 0x0205;
    const WM_LBUTTONUP: usize = 0x0202;
    const WM_LBUTTONDBLCLK: usize = 0x0203;
    #[allow(dead_code)]
    const NIM_ADD: u32 = 0;
    #[allow(dead_code)]
    const NIM_DELETE: u32 = 2;
    const NIF_MESSAGE: u32 = 0x0001;
    const NIF_ICON: u32 = 0x0002;
    const NIF_TIP: u32 = 0x0004;
    const IDI_APPLICATION: usize = 32512;
    const MF_STRING: u32 = 0x0000;
    const MF_SEPARATOR: u32 = 0x0800;
    const TPM_RETURNCMD: u32 = 0x0100;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RIGHTBUTTON: u32 = 0x0002;

    const HK_MASK: i32 = 1;
    const HK_HIDE: i32 = 2;
    const HK_PIN: i32 = 3;
    const HK_THEME: i32 = 4;
    const HK_LOCK: i32 = 5;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ShellEvent {
        ToggleMask,
        ToggleHide,
        TogglePin,
        CycleTheme,
        ToggleGhostLock,
        OpenSettings,
        Quit,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct MonitorRect {
        pub left: i32,
        pub top: i32,
        pub width: i32,
        pub height: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FILETIME {
        low: u32,
        high: u32,
    }

    impl FILETIME {
        fn as_u64(self) -> u64 {
            ((self.high as u64) << 32) | (self.low as u64)
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct MEMORYSTATUSEX {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct SYSTEM_POWER_STATUS {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[repr(C)]
    struct TIME_ZONE_INFORMATION {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: [u16; 8],
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: [u16; 8],
        daylight_bias: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MIB_TCPROW_OWNER_PID {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct MSG {
        hwnd: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: POINT,
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct NOTIFYICONDATAW {
        cb_size: u32,
        hwnd: isize,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: isize,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u8; 16],
        h_balloon_icon: isize,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetCursorPos(lp_point: *mut POINT) -> i32;
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn GetForegroundWindow() -> isize;
        fn GetWindowRect(hwnd: isize, rect: *mut RECT) -> i32;
        fn EnumDisplayMonitors(
            hdc: isize,
            lprc_clip: *const RECT,
            lpfn_enum: unsafe extern "system" fn(isize, isize, *mut RECT, isize) -> i32,
            dw_data: isize,
        ) -> i32;
        fn RegisterClassW(wc: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut core::ffi::c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
        fn GetMessageW(msg: *mut MSG, hwnd: isize, min: u32, max: u32) -> i32;
        fn RegisterHotKey(hwnd: isize, id: i32, modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: isize, id: i32) -> i32;
        fn LoadIconW(instance: isize, icon_name: *const u16) -> isize;
        fn CreatePopupMenu() -> isize;
        fn AppendMenuW(hmenu: isize, flags: u32, id_new: usize, text: *const u16) -> i32;
        fn TrackPopupMenu(
            hmenu: isize,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: isize,
            rect: *const RECT,
        ) -> i32;
        fn DestroyMenu(hmenu: isize) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn PostQuitMessage(code: i32);
        fn GetClipboardSequenceNumber() -> u32;
        fn OpenClipboard(hwnd: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> isize;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertFreeCertificateContext(ctx: *const u8) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegEnumValueW(
            hkey: isize,
            index: u32,
            value_name: *mut u16,
            value_name_len: *mut u32,
            reserved: *mut u32,
            val_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
        fn RegEnumKeyExW(
            hkey: isize,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            cls: *mut u16,
            cls_len: *mut u32,
            last_write: *mut FILETIME,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: *mut u32,
            val_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(hproc: isize, counters: *mut u8, cb: u32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NOTIFYICONDATAW) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(
            lp_idle_time: *mut FILETIME,
            lp_kernel_time: *mut FILETIME,
            lp_user_time: *mut FILETIME,
        ) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MEMORYSTATUSEX) -> i32;
        fn GetSystemPowerStatus(lp_system_power_status: *mut SYSTEM_POWER_STATUS) -> i32;
        fn GetTimeZoneInformation(lp_tz: *mut TIME_ZONE_INFORMATION) -> u32;
        fn GetComputerNameW(lp_buffer: *mut u16, n_size: *mut u32) -> i32;
        fn GetTickCount64() -> u64;
        fn GetLogicalDrives() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn QueryFullProcessImageNameW(
            h_proc: isize,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(h: isize) -> i32;
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn GetDiskFreeSpaceExW(
            dir_name: *const u16,
            free_avail: *mut u64,
            total_bytes: *mut u64,
            total_free: *mut u64,
        ) -> i32;
        fn GlobalLock(hmem: isize) -> *const u16;
        fn GlobalUnlock(hmem: isize) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
        fn Process32FirstW(snap: isize, entry: *mut u8) -> i32;
        fn Process32NextW(snap: isize, entry: *mut u8) -> i32;
    }

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            psz_agent: *const u16,
            dw_access_type: u32,
            psz_proxy: *const u16,
            psz_proxy_bypass: *const u16,
            dw_flags: u32,
        ) -> *mut core::ffi::c_void;
        fn WinHttpConnect(
            h_session: *mut core::ffi::c_void,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> *mut core::ffi::c_void;
        fn WinHttpOpenRequest(
            h_connect: *mut core::ffi::c_void,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> *mut core::ffi::c_void;
        fn WinHttpSendRequest(
            h_request: *mut core::ffi::c_void,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *const core::ffi::c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(
            h_request: *mut core::ffi::c_void,
            lp_reserved: *mut core::ffi::c_void,
        ) -> i32;
        fn WinHttpQueryHeaders(
            h_request: *mut core::ffi::c_void,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut core::ffi::c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(
            h_request: *mut core::ffi::c_void,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        fn WinHttpQueryOption(
            h_internet: *mut core::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut core::ffi::c_void,
            lpdw_buffer_length: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            h_request: *mut core::ffi::c_void,
            lp_buffer: *mut core::ffi::c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpSetTimeouts(
            h_internet: *mut core::ffi::c_void,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: *mut core::ffi::c_void) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
        fn GetIfTable2(table: *mut *mut u8) -> u32;
        fn FreeMibTable(memory: *mut u8);
        fn NotifyAddrChange(handle: *mut isize, overlapped: *mut core::ffi::c_void) -> u32;
        fn GetIpNetTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn mon_enum_cb(
        _hmon: isize,
        _hdc: isize,
        rc: *mut RECT,
        data: isize,
    ) -> i32 {
        if !rc.is_null() {
            let list = &mut *(data as *mut Vec<MonitorRect>);
            let r = *rc;
            list.push(MonitorRect {
                left: r.left,
                top: r.top,
                width: r.right - r.left,
                height: r.bottom - r.top,
            });
        }
        1
    }

    pub fn list_monitors() -> Vec<MonitorRect> {
        let mut out: Vec<MonitorRect> = Vec::new();
        unsafe {
            EnumDisplayMonitors(0, ptr::null(), mon_enum_cb, (&mut out as *mut Vec<MonitorRect>) as isize);
        }
        if out.is_empty() {
            out.push(MonitorRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            });
        }
        out
    }

    pub fn is_foreground_fullscreen(mon: MonitorRect, own_hwnd: isize) -> bool {
        unsafe {
            let fg = GetForegroundWindow();
            if fg == 0 || fg == own_hwnd {
                return false;
            }
            let mut r = RECT::default();
            if GetWindowRect(fg, &mut r) == 0 {
                return false;
            }
            let w = r.right - r.left;
            let h = r.bottom - r.top;
            r.left <= mon.left + 2
                && r.top <= mon.top + 2
                && w >= mon.width - 4
                && h >= mon.height - 4
        }
    }

    pub fn cursor_pos() -> Option<(i32, i32)> {
        let mut pt = POINT::default();
        if unsafe { GetCursorPos(&mut pt) } != 0 {
            Some((pt.x, pt.y))
        } else {
            None
        }
    }

    pub fn find_window(title: &str) -> isize {
        let w = to_wide(title);
        unsafe { FindWindowW(ptr::null(), w.as_ptr()) }
    }

    pub fn configure_overlay_window(hwnd: isize, passthrough: bool) {
        if hwnd == 0 {
            return;
        }
        unsafe {
            let mut ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            ex |= WS_EX_LAYERED | WS_EX_TOOLWINDOW;
            if passthrough {
                ex |= WS_EX_TRANSPARENT;
            } else {
                ex &= !WS_EX_TRANSPARENT;
            }
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }

    pub fn set_window_passthrough(hwnd: isize, passthrough: bool) {
        if hwnd == 0 {
            return;
        }
        unsafe {
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let want = if passthrough {
                ex | WS_EX_TRANSPARENT
            } else {
                ex & !WS_EX_TRANSPARENT
            };
            if want != ex {
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, want);
            }
        }
    }

    pub fn set_window_visible(hwnd: isize, visible: bool) {
        if hwnd == 0 {
            return;
        }
        unsafe {
            ShowWindow(hwnd, if visible { SW_SHOWNOACTIVATE } else { SW_HIDE });
        }
    }

    pub fn position_window(hwnd: isize, x: i32, y: i32) {
        if hwnd == 0 {
            return;
        }
        unsafe {
            SetWindowPos(hwnd, HWND_TOPMOST, x, y, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }

    pub fn logical_drives_mask() -> u32 {
        unsafe { GetLogicalDrives() }
    }

    pub fn wait_for_network_change() -> bool {
        let mut handle: isize = 0;
        let ret = unsafe { NotifyAddrChange(&mut handle, ptr::null_mut()) };
        ret == 0
    }

    #[derive(Debug, Clone)]
    pub struct NicEntry {
        pub name: String,
    }

    pub struct NetIfTotals {
        pub rx_bytes: u64,
        pub tx_bytes: u64,
        pub link_mbps: u64,
        pub vpn_active: bool,
        pub vpn_name: String,
        pub nics: Vec<NicEntry>,
    }

    pub fn query_if_totals(filter_nic: &str) -> Option<NetIfTotals> {
        let mut table_ptr: *mut u8 = ptr::null_mut();
        if unsafe { GetIfTable2(&mut table_ptr) } != 0 || table_ptr.is_null() {
            return None;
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

        let mut rx_all = 0u64;
        let mut tx_all = 0u64;
        let mut link_all = 0u64;
        let mut vpn_active = false;
        let mut vpn_name = String::new();
        let mut nics: Vec<NicEntry> = Vec::new();
        let use_filter = !filter_nic.is_empty() && filter_nic != "ALL";

        unsafe {
            let count = ptr::read_unaligned(table_ptr as *const u32) as usize;
            let base = table_ptr.add(IF_TABLE2_TABLE_OFFSET);

            for i in 0..count {
                let row = base.add(i * IF_ROW2_SIZE);
                let if_type = ptr::read_unaligned(row.add(IF_ROW2_TYPE) as *const u32);
                let oper = ptr::read_unaligned(row.add(IF_ROW2_OPER_STATUS) as *const u32);
                if oper != IF_OPER_STATUS_UP || if_type == IF_TYPE_LOOPBACK {
                    continue;
                }
                let flags = ptr::read_unaligned(row.add(IF_ROW2_FLAGS));
                if (flags & 0x02) != 0 {
                    continue; // Skip NDIS filter pseudo-interfaces
                }
                let is_hw = (flags & 0x01) != 0;
                let in_oct = ptr::read_unaligned(row.add(IF_ROW2_IN_OCTETS) as *const u64);
                let out_oct = ptr::read_unaligned(row.add(IF_ROW2_OUT_OCTETS) as *const u64);
                let tx_spd = ptr::read_unaligned(row.add(IF_ROW2_TX_SPEED) as *const u64);
                let phys_len = ptr::read_unaligned(row.add(IF_ROW2_PHYS_LEN) as *const u32);
                let desc = read_utf16_z(row.add(IF_ROW2_DESC) as *const u16, 256);
                let alias = read_utf16_z(row.add(IF_ROW2_ALIAS) as *const u16, 256);
                let dl = desc.to_ascii_lowercase();
                let al = alias.to_ascii_lowercase();
                let label = if !alias.is_empty() {
                    alias.clone()
                } else {
                    desc.clone()
                };
                let mbps = {
                    let m = tx_spd / 1_000_000;
                    if m < 100_000 { m } else { 0 }
                };

                if is_hw && phys_len == 6 {
                    nics.push(NicEntry {
                        name: label.clone(),
                    });
                    if !use_filter || label == filter_nic {
                        rx_all = rx_all.saturating_add(in_oct);
                        tx_all = tx_all.saturating_add(out_oct);
                        if mbps > link_all {
                            link_all = mbps;
                        }
                    }
                } else if vpn_keywords
                    .iter()
                    .any(|k| dl.contains(k) || al.contains(k))
                {
                    vpn_active = true;
                    if vpn_name.is_empty() {
                        vpn_name = label.clone();
                    }
                    nics.push(NicEntry {
                        name: label.clone(),
                    });
                    if use_filter && label == filter_nic {
                        rx_all = rx_all.saturating_add(in_oct);
                        tx_all = tx_all.saturating_add(out_oct);
                        if mbps > link_all {
                            link_all = mbps;
                        }
                    }
                }
            }
            FreeMibTable(table_ptr);
        }

        Some(NetIfTotals {
            rx_bytes: rx_all,
            tx_bytes: tx_all,
            link_mbps: link_all,
            vpn_active,
            vpn_name: if vpn_active {
                vpn_name
            } else {
                "Direct".to_string()
            },
            nics,
        })
    }

    unsafe fn read_utf16_z(ptr: *const u16, max_chars: usize) -> String {
        let mut len = 0usize;
        while len < max_chars && ptr::read_unaligned(ptr.add(len)) != 0 {
            len += 1;
        }
        if len == 0 {
            return String::new();
        }
        let mut buf = Vec::with_capacity(len);
        for i in 0..len {
            buf.push(ptr::read_unaligned(ptr.add(i)));
        }
        String::from_utf16_lossy(&buf)
    }

    pub fn https_get(host: &str, path: &str, timeout_ms: i32) -> Option<String> {
        let (_, _, body) = https_probe(host, path, timeout_ms, true);
        body
    }

    /// Probes HTTPS or plain HTTP (for localhost / Ollama / MCP servers) with optional TLS cert expiry.
    pub fn endpoint_probe(
        raw_target: &str,
        timeout_ms: i32,
    ) -> (Option<u32>, Option<i64>, f32) {
        let t = raw_target.trim();
        let is_plain_http = t.starts_with("http://")
            || t.starts_with("localhost")
            || t.starts_with("127.0.0.1");
        let stripped = t
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, p)) => (hp, format!("/{}", p)),
            None => (stripped, "/".to_string()),
        };
        let (host, port) = match host_port.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap_or(if is_plain_http { 80 } else { 443 })),
            None => (host_port, if is_plain_http { 80 } else { 443 }),
        };
        let start = Instant::now();
        let (code, days, _) = http_req_full(host, port, !is_plain_http, "HEAD", &path, timeout_ms, false);
        (code, days, start.elapsed().as_secs_f32() * 1000.0)
    }

    /// Fetches HTTP response security headers for a single URL (no crawling/scanning).
    pub fn fetch_security_headers(raw_url: &str) -> String {
        let t = raw_url.trim();
        if t.is_empty() {
            return "Enter URL (e.g. https://example.com)".to_string();
        }
        let use_tls = !t.starts_with("http://");
        let stripped = t.trim_start_matches("https://").trim_start_matches("http://");
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, p)) => (hp, format!("/{}", p)),
            None => (stripped, "/".to_string()),
        };
        let (host, port) = match host_port.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap_or(if use_tls { 443 } else { 80 })),
            None => (host_port, if use_tls { 443 } else { 80 }),
        };
        let (code, cert_days, raw_hdrs) = http_req_headers(host, port, use_tls, &path, 3000);
        let Some(hdrs) = raw_hdrs else {
            return "Request failed / timeout".to_string();
        };
        let interesting = [
            "server",
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "set-cookie",
        ];
        let mut out = format!(
            "HTTP {}\n{}",
            code.map(|c| c.to_string()).unwrap_or_else(|| "?".to_string()),
            cert_days.map(|d| format!("TLS Expiry: {} days\n", d)).unwrap_or_default()
        );
        for key in interesting {
            if let Some(line) = hdrs.lines().find(|l| l.to_ascii_lowercase().starts_with(&format!("{}:", key))) {
                let clipped: String = line.trim().chars().take(76).collect();
                out.push_str(&format!("{}\n", clipped));
            } else if key != "server" && key != "set-cookie" {
                out.push_str(&format!("MISSING: {}\n", key));
            }
        }
        out
    }

    /// Single 5 MB HTTPS download throughput test (on-demand only).
    pub fn speed_test_download_mbps() -> Option<f32> {
        let start = Instant::now();
        let (_, _, len) = http_download_count("speed.cloudflare.com", 443, true, "/__down?bytes=5000000", 8000);
        let secs = start.elapsed().as_secs_f64();
        if len > 100_000 && secs > 0.05 {
            Some(((len as f64 * 8.0) / (secs * 1_000_000.0)) as f32)
        } else {
            None
        }
    }

    /// Returns (HTTP status code, TLS certificate days left, optional body text).
    pub fn https_probe(
        host: &str,
        path: &str,
        timeout_ms: i32,
        read_body: bool,
    ) -> (Option<u32>, Option<i64>, Option<String>) {
        http_req_full(host, 443, true, if read_body { "GET" } else { "HEAD" }, path, timeout_ms, read_body)
    }

    fn http_req_full(
        host: &str,
        port: u16,
        use_tls: bool,
        verb: &str,
        path: &str,
        timeout_ms: i32,
        read_body: bool,
    ) -> (Option<u32>, Option<i64>, Option<String>) {
        let (code, days, body, _) = http_core(host, port, use_tls, verb, path, timeout_ms, read_body, false, false);
        (code, days, body)
    }

    fn http_req_headers(
        host: &str,
        port: u16,
        use_tls: bool,
        path: &str,
        timeout_ms: i32,
    ) -> (Option<u32>, Option<i64>, Option<String>) {
        let (code, days, raw, _) = http_core(host, port, use_tls, "HEAD", path, timeout_ms, false, true, false);
        (code, days, raw)
    }

    fn http_download_count(
        host: &str,
        port: u16,
        use_tls: bool,
        path: &str,
        timeout_ms: i32,
    ) -> (Option<u32>, Option<i64>, usize) {
        let (code, days, _, total) = http_core(host, port, use_tls, "GET", path, timeout_ms, true, false, true);
        (code, days, total)
    }

    #[allow(clippy::too_many_arguments)]
    fn http_core(
        host: &str,
        port: u16,
        use_tls: bool,
        verb: &str,
        path: &str,
        timeout_ms: i32,
        read_body: bool,
        read_headers: bool,
        count_only: bool,
    ) -> (Option<u32>, Option<i64>, Option<String>, usize) {
        let agent = to_wide("NetDialHUD/4.0");
        let w_host = to_wide(host);
        let w_verb = to_wide(verb);
        let w_path = to_wide(path);

        unsafe {
            let session = WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, ptr::null(), ptr::null(), 0);
            if session.is_null() { return (None, None, None, 0); }
            WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
            let connect = WinHttpConnect(session, w_host.as_ptr(), port, 0);
            if connect.is_null() { WinHttpCloseHandle(session); return (None, None, None, 0); }
            let flags = if use_tls { WINHTTP_FLAG_SECURE } else { 0 };
            let request = WinHttpOpenRequest(connect, w_verb.as_ptr(), w_path.as_ptr(), ptr::null(), ptr::null(), ptr::null(), flags);
            if request.is_null() {
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
                return (None, None, None, 0);
            }

            let mut status_code: Option<u32> = None;
            let mut cert_days: Option<i64> = None;
            let mut out_str: Option<String> = None;
            let mut total_read = 0usize;

            if WinHttpSendRequest(request, ptr::null(), 0, ptr::null(), 0, 0, 0) != 0
                && WinHttpReceiveResponse(request, ptr::null_mut()) != 0
            {
                let mut code: u32 = 0;
                let mut sz: u32 = std::mem::size_of::<u32>() as u32;
                if WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&mut code as *mut u32) as *mut core::ffi::c_void, &mut sz, ptr::null_mut()) != 0 {
                    status_code = Some(code);
                }
                if use_tls {
                    let mut cert_ctx: *const u8 = ptr::null();
                    let mut ctx_sz: u32 = std::mem::size_of::<*const u8>() as u32;
                    if WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, (&mut cert_ctx as *mut *const u8) as *mut core::ffi::c_void, &mut ctx_sz) != 0 && !cert_ctx.is_null() {
                        let info_ptr = ptr::read_unaligned(cert_ctx.add(CERT_CTX_PCERTINFO_OFF) as *const *const u8);
                        if !info_ptr.is_null() {
                            let ft = ptr::read_unaligned(info_ptr.add(CERT_INFO_NOTAFTER_OFF) as *const FILETIME);
                            let ft100ns = ft.as_u64() as i64;
                            if ft100ns > FILETIME_UNIX_EPOCH {
                                let not_after_unix = (ft100ns - FILETIME_UNIX_EPOCH) / 10_000_000;
                                let now_unix = crate::tools::now_unix_secs() as i64;
                                cert_days = Some((not_after_unix - now_unix) / 86_400);
                            }
                        }
                        CertFreeCertificateContext(cert_ctx);
                    }
                }
                if read_headers {
                    let mut buf = vec![0u16; 4096];
                    let mut bytes = (buf.len() * 2) as u32;
                    if WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, ptr::null(), buf.as_mut_ptr() as *mut core::ffi::c_void, &mut bytes, ptr::null_mut()) != 0 {
                        let chars = (bytes as usize) / 2;
                        out_str = Some(String::from_utf16_lossy(&buf[..chars.min(buf.len())]));
                    }
                } else if read_body {
                    let mut out = Vec::new();
                    let mut chunk_buf = [0u8; 8192];
                    loop {
                        let mut avail: u32 = 0;
                        if WinHttpQueryDataAvailable(request, &mut avail) == 0 || avail == 0 { break; }
                        let want = (avail as usize).min(chunk_buf.len()) as u32;
                        let mut read: u32 = 0;
                        if WinHttpReadData(request, chunk_buf.as_mut_ptr() as *mut core::ffi::c_void, want, &mut read) == 0 || read == 0 { break; }
                        total_read += read as usize;
                        if !count_only {
                            out.extend_from_slice(&chunk_buf[..read as usize]);
                            if out.len() > 32768 { break; }
                        } else if total_read > 6_000_000 {
                            break;
                        }
                    }
                    if !count_only && !out.is_empty() {
                        out_str = String::from_utf8(out).ok();
                    }
                }
            }

            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            (status_code, cert_days, out_str, total_read)
        }
    }

    /// Read-only OS ARP neighbor table via Win32 GetIpNetTable (0 scanning, 0 subprocesses).
    pub fn arp_neighbors() -> Vec<(String, String, &'static str)> {
        let mut size: u32 = 0;
        unsafe { GetIpNetTable(ptr::null_mut(), &mut size, 1); }
        if size == 0 || size > 512 * 1024 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut size, 1) } != 0 || buf.len() < 4 {
            return Vec::new();
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let max_rows = (buf.len() - 4) / 24;
        let mut out = Vec::new();
        for i in 0..count.min(max_rows) {
            let off = 4 + i * 24;
            let phys_len = u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]) as usize;
            let dtype = u32::from_ne_bytes([buf[off + 20], buf[off + 21], buf[off + 22], buf[off + 23]]);
            if (dtype != 3 && dtype != 4) || phys_len != 6 {
                continue;
            }
            let ip = format!("{}.{}.{}.{}", buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]);
            if ip.starts_with("224.") || ip.starts_with("239.") || ip == "255.255.255.255" {
                continue;
            }
            let mac = format!(
                "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
                buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11], buf[off + 12], buf[off + 13]
            );
            out.push((ip, mac, if dtype == 3 { "DYN" } else { "STA" }));
            if out.len() >= 20 { break; }
        }
        out
    }

    /// Single lightweight Toolhelp32 snapshot returning:
    /// (top_5_ram_procs, active_dev_agent_procs, call_app_running, running_lowercase_names)
    pub fn snapshot_processes() -> (Vec<(String, f32)>, Vec<(String, f32)>, bool, HashSet<String>) {
        let mut all_ram: Vec<(String, f32)> = Vec::new();
        let mut dev_map: HashMap<String, f32> = HashMap::new();
        let mut call_active = false;
        let mut names = HashSet::new();

        let dev_kws = ["opencode", "node.exe", "bun.exe", "python", "cargo.exe", "rustc.exe", "vite", "uvicorn", "ollama"];
        let call_kws = ["obs64.exe", "obs32.exe", "zoom.exe", "teams.exe", "ms-teams.exe"];

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == -1 || snap == 0 {
                return (Vec::new(), Vec::new(), false, names);
            }
            let mut pe = [0u8; 568];
            pe[0..4].copy_from_slice(&568u32.to_le_bytes());
            let mut ok = Process32FirstW(snap, pe.as_mut_ptr());
            while ok != 0 {
                let pid = u32::from_ne_bytes([pe[8], pe[9], pe[10], pe[11]]);
                let exe = read_utf16_z(pe.as_ptr().add(44) as *const u16, 260);
                let exel = exe.to_ascii_lowercase();
                names.insert(exel.clone());

                if call_kws.iter().any(|k| exel == *k) {
                    call_active = true;
                }

                let mut mb = 0.0f32;
                if pid > 4 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if h != 0 {
                        let mut pmc = [0u8; 72];
                        pmc[0..4].copy_from_slice(&72u32.to_le_bytes());
                        if GetProcessMemoryInfo(h, pmc.as_mut_ptr(), 72) != 0 {
                            let ws = u64::from_ne_bytes([
                                pmc[16], pmc[17], pmc[18], pmc[19],
                                pmc[20], pmc[21], pmc[22], pmc[23],
                            ]);
                            mb = ws as f32 / (1024.0 * 1024.0);
                        }
                        CloseHandle(h);
                    }
                }
                if mb > 1.0 {
                    all_ram.push((exe.clone(), mb));
                }
                if dev_kws.iter().any(|k| exel.contains(k)) {
                    *dev_map.entry(exe).or_insert(0.0) += mb;
                }

                ok = Process32NextW(snap, pe.as_mut_ptr());
            }
            CloseHandle(snap);
        }

        // Aggregate top RAM by exe name
        let mut agg: HashMap<String, f32> = HashMap::new();
        for (n, m) in all_ram {
            *agg.entry(n).or_insert(0.0) += m;
        }
        let mut top: Vec<(String, f32)> = agg.into_iter().collect();
        top.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        top.truncate(5);

        let mut dev: Vec<(String, f32)> = dev_map.into_iter().collect();
        dev.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        dev.truncate(6);

        (top, dev, call_active, names)
    }

    /// Checks Windows CapabilityAccessManager registry timestamps (LastUsedTimeStop == 0 means IN USE).
    pub fn check_cam_mic_active() -> (bool, bool) {
        (is_cap_in_use("webcam"), is_cap_in_use("microphone"))
    }

    fn is_cap_in_use(cap: &str) -> bool {
        let base_path = format!(
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}\NonPackaged",
            cap
        );
        let w_base = to_wide(&base_path);
        let w_stop = to_wide("LastUsedTimeStop");
        let w_start = to_wide("LastUsedTimeStart");
        unsafe {
            let mut hroot: isize = 0;
            if RegOpenKeyExW(HKEY_CURRENT_USER, w_base.as_ptr(), 0, KEY_READ, &mut hroot) != 0 {
                return false;
            }
            let mut found = false;
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 260];
                let mut name_len = name_buf.len() as u32;
                if RegEnumKeyExW(hroot, idx, name_buf.as_mut_ptr(), &mut name_len, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) != 0 {
                    break;
                }
                let mut hsub: isize = 0;
                if RegOpenKeyExW(hroot, name_buf.as_ptr(), 0, KEY_READ, &mut hsub) == 0 {
                    let mut start_v: u64 = 0;
                    let mut stop_v: u64 = 1;
                    let mut sz: u32 = 8;
                    let mut vt: u32 = 0;
                    let ok1 = RegQueryValueExW(hsub, w_start.as_ptr(), ptr::null_mut(), &mut vt, (&mut start_v as *mut u64) as *mut u8, &mut sz);
                    sz = 8;
                    let ok2 = RegQueryValueExW(hsub, w_stop.as_ptr(), ptr::null_mut(), &mut vt, (&mut stop_v as *mut u64) as *mut u8, &mut sz);
                    RegCloseKey(hsub);
                    if ok1 == 0 && ok2 == 0 && start_v > 0 && stop_v == 0 {
                        found = true;
                        break;
                    }
                }
                idx += 1;
                if idx >= 40 { break; }
            }
            RegCloseKey(hroot);
            found
        }
    }

    pub fn disk_free_list() -> Vec<(String, f32, f32)> {
        let mask = logical_drives_mask();
        let mut out = Vec::new();
        for i in 0..26u8 {
            if (mask & (1 << i)) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let root = format!("{}:\\", letter);
            let w = to_wide(&root);
            let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
            if unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) } != 0
                && total > 0
            {
                let gb = 1024.0 * 1024.0 * 1024.0;
                out.push((
                    format!("{}:", letter),
                    avail as f32 / gb as f32,
                    total as f32 / gb as f32,
                ));
            }
        }
        out
    }

    pub fn startup_run_entries() -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        let sub = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        for (hive, scope) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
            unsafe {
                let mut hkey: isize = 0;
                if RegOpenKeyExW(hive, sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                    continue;
                }
                let mut idx = 0u32;
                loop {
                    let mut name_buf = [0u16; 128];
                    let mut name_len = name_buf.len() as u32;
                    let mut val_buf = [0u8; 512];
                    let mut val_len = val_buf.len() as u32;
                    let mut vtype = 0u32;
                    let ret = RegEnumValueW(
                        hkey,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        ptr::null_mut(),
                        &mut vtype,
                        val_buf.as_mut_ptr(),
                        &mut val_len,
                    );
                    if ret != 0 {
                        break;
                    }
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let val = if vtype == 1 || vtype == 2 {
                        let u16s: Vec<u16> = val_buf[..val_len as usize]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .take_while(|&x| x != 0)
                            .collect();
                        String::from_utf16_lossy(&u16s)
                    } else {
                        String::new()
                    };
                    out.push((scope.to_string(), name, val));
                    idx += 1;
                    if idx >= 48 {
                        break;
                    }
                }
                RegCloseKey(hkey);
            }
        }
        out
    }

    pub fn clipboard_seq() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    pub fn read_clipboard_text() -> Option<String> {
        unsafe {
            if OpenClipboard(0) == 0 {
                return None;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            let mut res = None;
            if h != 0 {
                let p = GlobalLock(h);
                if !p.is_null() {
                    let s = read_utf16_z(p, 512);
                    GlobalUnlock(h);
                    if !s.trim().is_empty() {
                        res = Some(s);
                    }
                }
            }
            CloseClipboard();
            res
        }
    }

    pub fn system_times() -> Option<(u64, u64, u64)> {
        let (mut idle, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } != 0 {
            Some((idle.as_u64(), kernel.as_u64(), user.as_u64()))
        } else {
            None
        }
    }

    pub fn memory_usage() -> Option<(f32, f32, u32)> {
        let mut ms = MEMORYSTATUSEX {
            dw_length: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
            let total_gb = ms.ull_total_phys as f64 / (1024.0 * 1024.0 * 1024.0);
            let used_gb = (ms.ull_total_phys.saturating_sub(ms.ull_avail_phys)) as f64
                / (1024.0 * 1024.0 * 1024.0);
            Some((used_gb as f32, total_gb as f32, ms.dw_memory_load))
        } else {
            None
        }
    }

    pub struct BatteryInfo {
        pub present: bool,
        pub pct: u8,
        pub charging: bool,
        pub on_ac: bool,
        pub mins_left: Option<u32>,
    }

    pub fn battery_status() -> BatteryInfo {
        let mut sps = SYSTEM_POWER_STATUS::default();
        if unsafe { GetSystemPowerStatus(&mut sps) } == 0 {
            return BatteryInfo {
                present: false,
                pct: 0,
                charging: false,
                on_ac: true,
                mins_left: None,
            };
        }
        let no_bat = (sps.battery_flag & 128) != 0 || sps.battery_life_percent == 255;
        let on_ac = sps.ac_line_status == 1;
        let charging = (sps.battery_flag & 8) != 0;
        let mins = if sps.battery_life_time != u32::MAX && sps.battery_life_time > 0 {
            Some(sps.battery_life_time / 60)
        } else {
            None
        };
        BatteryInfo {
            present: !no_bat,
            pct: sps.battery_life_percent.min(100),
            charging,
            on_ac,
            mins_left: mins,
        }
    }

    /// Current local timezone offset from UTC in seconds (e.g. +19800 for IST +05:30).
    pub fn local_tz_offset_secs() -> i32 {
        let mut tzi = unsafe { std::mem::zeroed::<TIME_ZONE_INFORMATION>() };
        let mode = unsafe { GetTimeZoneInformation(&mut tzi) };
        let active_bias = match mode {
            2 => tzi.bias + tzi.daylight_bias,
            1 => tzi.bias + tzi.standard_bias,
            _ => tzi.bias,
        };
        -active_bias * 60
    }

    pub fn hostname() -> String {
        let mut buf = [0u16; 64];
        let mut len = buf.len() as u32;
        if unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) } != 0 && len > 0 {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            "HOST".to_string()
        }
    }

    pub fn uptime_secs() -> u64 {
        unsafe { GetTickCount64() / 1000 }
    }

    fn resolve_pid_name(pid: u32) -> String {
        if pid == 0 {
            return "Idle".to_string();
        }
        if pid == 4 {
            return "System".to_string();
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                return format!("pid:{}", pid);
            }
            let mut buf = [0u16; 260];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok != 0 && len > 0 {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                full.rsplit('\\')
                    .next()
                    .unwrap_or(&full)
                    .to_string()
            } else {
                format!("pid:{}", pid)
            }
        }
    }

    /// Reusable scratch buffer + 15s PID→exe cache for near-zero-allocation GetExtendedTcpTable.
    pub struct TcpScanner {
        buf: Vec<u8>,
        ports: BTreeSet<u16>,
        port_pids: BTreeMap<u16, u32>,
        peers: HashSet<u32>,
        pid_counts: HashMap<u32, usize>,
        pid_names: HashMap<u32, (String, Instant)>,
    }

    pub struct TcpSnapshot {
        pub listening_ports: Vec<(u16, u32, String, bool)>, // (port, pid, exe, is_lan_exposed)
        pub top_procs: Vec<(String, usize)>,
        pub established: usize,
        pub time_wait: usize,
        pub listen_count: usize,
        pub unique_remote_peers: usize,
    }

    impl TcpScanner {
        pub fn new() -> Self {
            Self {
                buf: vec![0u8; 32 * 1024],
                ports: BTreeSet::new(),
                port_pids: BTreeMap::new(),
                peers: HashSet::with_capacity(64),
                pid_counts: HashMap::with_capacity(32),
                pid_names: HashMap::with_capacity(64),
            }
        }

        fn proc_name(&mut self, pid: u32, now: Instant) -> String {
            if let Some((name, ts)) = self.pid_names.get(&pid) {
                if now.duration_since(*ts) < Duration::from_secs(15) {
                    return name.clone();
                }
            }
            let name = resolve_pid_name(pid);
            self.pid_names.insert(pid, (name.clone(), now));
            name
        }

        pub fn scan(&mut self) -> TcpSnapshot {
            let mut size = self.buf.len() as u32;
            let mut ret = unsafe {
                GetExtendedTcpTable(
                    self.buf.as_mut_ptr(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if ret == 122 && size > 0 && size <= 4 * 1024 * 1024 {
                self.buf.resize(size as usize + 4096, 0);
                size = self.buf.len() as u32;
                ret = unsafe {
                    GetExtendedTcpTable(
                        self.buf.as_mut_ptr(),
                        &mut size,
                        0,
                        AF_INET,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                };
            }
            if ret != 0 || self.buf.len() < 4 {
                return TcpSnapshot {
                    listening_ports: Vec::new(),
                    top_procs: Vec::new(),
                    established: 0,
                    time_wait: 0,
                    listen_count: 0,
                    unique_remote_peers: 0,
                };
            }

            let count =
                u32::from_ne_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let max_rows = (self.buf.len() - 4) / row_size;
            let actual = count.min(max_rows);

            self.ports.clear();
            self.port_pids.clear();
            self.peers.clear();
            self.pid_counts.clear();
            let mut port_exposed: HashMap<u16, bool> = HashMap::new();
            let mut established = 0usize;
            let mut time_wait = 0usize;
            let mut listen_count = 0usize;

            for i in 0..actual {
                let off = 4 + i * row_size;
                let row = unsafe {
                    ptr::read_unaligned(self.buf.as_ptr().add(off) as *const MIB_TCPROW_OWNER_PID)
                };
                match row.dw_state {
                    2 => {
                        listen_count += 1;
                        let port =
                            ((row.dw_local_port & 0xFF) << 8) | ((row.dw_local_port >> 8) & 0xFF);
                        if port > 0 {
                            let p16 = port as u16;
                            self.ports.insert(p16);
                            self.port_pids.entry(p16).or_insert(row.dw_owning_pid);
                            let is_lan = row.dw_local_addr != 0x0100_007F; // != 127.0.0.1
                            let entry = port_exposed.entry(p16).or_insert(false);
                            if is_lan {
                                *entry = true;
                            }
                        }
                    }
                    5 => {
                        established += 1;
                        if row.dw_remote_addr != 0 && row.dw_remote_addr != 0x0100_007F {
                            self.peers.insert(row.dw_remote_addr);
                        }
                        *self.pid_counts.entry(row.dw_owning_pid).or_insert(0) += 1;
                    }
                    11 => time_wait += 1,
                    _ => {}
                }
            }

            let now = Instant::now();
            let listening_ports: Vec<(u16, u32, String, bool)> = self
                .ports
                .clone()
                .into_iter()
                .map(|p| {
                    let pid = self.port_pids.get(&p).copied().unwrap_or(0);
                    let lan = port_exposed.get(&p).copied().unwrap_or(false);
                    (p, pid, self.proc_name(pid, now), lan)
                })
                .collect();

            let mut by_name: HashMap<String, usize> = HashMap::new();
            let counts_copy: Vec<(u32, usize)> =
                self.pid_counts.iter().map(|(&k, &v)| (k, v)).collect();
            for (pid, cnt) in counts_copy {
                let name = self.proc_name(pid, now);
                *by_name.entry(name).or_insert(0) += cnt;
            }
            let mut top_procs: Vec<(String, usize)> = by_name.into_iter().collect();
            top_procs.sort_by(|a, b| b.1.cmp(&a.1));
            top_procs.truncate(5);

            TcpSnapshot {
                listening_ports,
                top_procs,
                established,
                time_wait,
                listen_count,
                unique_remote_peers: self.peers.len(),
            }
        }
    }

    pub fn run_hidden_cmd(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    // ---- Zero-CPU System Tray + Global Hotkeys + Native Toast Notifications ----
    static mut SHELL_TX: Option<Sender<ShellEvent>> = None;
    static mut TRAY_HWND: isize = 0;

    pub fn show_tray_toast(_title: &str, _body: &str) {
        // Tray icon disabled per user preference; alerts show inside the HUD.
    }

    #[allow(dead_code)]
    fn _unused_tray_toast() {
        unsafe {
            if TRAY_HWND == 0 {
                return;
            }
            let mut sz_title = [0u16; 64];
            let tw = to_wide("n");
            let tl = tw.len().min(63);
            sz_title[..tl].copy_from_slice(&tw[..tl]);

            let mut sz_info = [0u16; 256];
            let bw = to_wide("b");
            let bl = bw.len().min(255);
            sz_info[..bl].copy_from_slice(&bw[..bl]);

            let nid = NOTIFYICONDATAW {
                cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hwnd: TRAY_HWND,
                u_id: 1,
                u_flags: NIF_INFO,
                u_callback_message: WM_TRAY,
                h_icon: 0,
                sz_tip: [0u16; 128],
                dw_state: 0,
                dw_state_mask: 0,
                sz_info,
                u_version: 0,
                sz_info_title: sz_title,
                dw_info_flags: NIIF_INFO,
                guid_item: [0u8; 16],
                h_balloon_icon: 0,
            };
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: isize,
        msg: u32,
        wp: usize,
        lp: isize,
    ) -> isize {
        match msg {
            WM_HOTKEY => {
                if let Some(ref tx) = SHELL_TX {
                    match wp as i32 {
                        HK_MASK => { let _ = tx.send(ShellEvent::ToggleMask); }
                        HK_HIDE => { let _ = tx.send(ShellEvent::ToggleHide); }
                        HK_PIN => { let _ = tx.send(ShellEvent::TogglePin); }
                        HK_THEME => { let _ = tx.send(ShellEvent::CycleTheme); }
                        HK_LOCK => { let _ = tx.send(ShellEvent::ToggleGhostLock); }
                        _ => {}
                    }
                }
                0
            }
            WM_TRAY => {
                let ev = lp as usize;
                if ev == WM_RBUTTONUP {
                    let menu = CreatePopupMenu();
                    if menu != 0 {
                        let add = |id: usize, txt: &str| {
                            let w = to_wide(txt);
                            AppendMenuW(menu, MF_STRING, id, w.as_ptr());
                        };
                        add(1, "Show / Hide HUD  (Ctrl+Alt+H)");
                        add(2, "Toggle Privacy Mask  (Ctrl+Alt+M)");
                        add(3, "Toggle Pin Open  (Ctrl+Alt+P)");
                        add(6, "Cycle Color Theme  (Ctrl+Alt+T)");
                        add(7, "Toggle Ghost Lock  (Ctrl+Alt+L)");
                        add(4, "Open Settings / Tools");
                        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
                        add(5, "Quit NetDial HUD");
                        let mut pt = POINT::default();
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        let cmd = TrackPopupMenu(
                            menu,
                            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            ptr::null(),
                        );
                        DestroyMenu(menu);
                        if let Some(ref tx) = SHELL_TX {
                            match cmd {
                                1 => { let _ = tx.send(ShellEvent::ToggleHide); }
                                2 => { let _ = tx.send(ShellEvent::ToggleMask); }
                                3 => { let _ = tx.send(ShellEvent::TogglePin); }
                                6 => { let _ = tx.send(ShellEvent::CycleTheme); }
                                7 => { let _ = tx.send(ShellEvent::ToggleGhostLock); }
                                4 => { let _ = tx.send(ShellEvent::OpenSettings); }
                                5 => { let _ = tx.send(ShellEvent::Quit); }
                                _ => {}
                            }
                        }
                    }
                } else if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    if let Some(ref tx) = SHELL_TX {
                        let _ = tx.send(ShellEvent::ToggleHide);
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    pub fn spawn_tray_and_hotkeys(tx: Sender<ShellEvent>) {
        std::thread::spawn(move || unsafe {
            SHELL_TX = Some(tx);
            let hinst = GetModuleHandleW(ptr::null());
            let cls = to_wide("NetDialHUD_TrayMsg");
            let wc = WNDCLASSW {
                style: 0,
                lpfn_wnd_proc: Some(tray_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: 0,
                hbr_background: 0,
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: cls.as_ptr(),
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                cls.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                ptr::null_mut(),
            );
            if hwnd == 0 {
                return;
            }
            TRAY_HWND = hwnd;

            // Global hotkeys: Ctrl+Alt+M (Mask), H (Hide), P (Pin), T (Theme), L (Ghost Lock)
            RegisterHotKey(hwnd, HK_MASK, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'M' as u32);
            RegisterHotKey(hwnd, HK_HIDE, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'H' as u32);
            RegisterHotKey(hwnd, HK_PIN, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'P' as u32);
            RegisterHotKey(hwnd, HK_THEME, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'T' as u32);
            RegisterHotKey(hwnd, HK_LOCK, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'L' as u32);

            // System tray icon
            let mut tip = [0u16; 128];
            let tip_w = to_wide("NetDial HUD (Right-click for menu)");
            let copy_len = tip_w.len().min(127);
            tip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
            let nid = NOTIFYICONDATAW {
                cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hwnd,
                u_id: 1,
                u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                u_callback_message: WM_TRAY,
                h_icon: LoadIconW(0, IDI_APPLICATION as *const u16),
                sz_tip: tip,
                dw_state: 0,
                dw_state_mask: 0,
                sz_info: [0u16; 256],
                u_version: 0,
                sz_info_title: [0u16; 64],
                dw_info_flags: 0,
                guid_item: [0u8; 16],
                h_balloon_icon: 0,
            };
            // System tray icon intentionally disabled per user preference (hotkeys remain active).
            let _ = &nid;

            // Blocking 0.00% CPU message loop
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {}

            UnregisterHotKey(hwnd, HK_MASK);
            UnregisterHotKey(hwnd, HK_HIDE);
            UnregisterHotKey(hwnd, HK_PIN);
            UnregisterHotKey(hwnd, HK_THEME);
            UnregisterHotKey(hwnd, HK_LOCK);
        });
    }
}

#[cfg(windows)]
pub use imp::*;
