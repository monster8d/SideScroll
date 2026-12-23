#![windows_subsystem = "windows"]

mod audio;
mod config;
mod hud;
mod icons;
mod telemetry;
mod tools;
mod win_native;

use eframe::egui;
use hud::{NetDialApp, WINDOW_LOGICAL_H, WINDOW_LOGICAL_W, WINDOW_TITLE};
use std::io::Write;
use std::os::windows::process::CommandExt;

fn install_crash_recovery_hook() {
    std::panic::set_hook(Box::new(|info| {
        let base = std::env::var_os("APPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = base.join("NetDialHUD");
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("crash.log"))
        {
            let _ = writeln!(f, "[{}] PANIC: {}", tools::format_utc_full(tools::now_unix_secs() as i64), info);
        }
        // Automatically relaunch cleanly on unexpected panic
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .creation_flags(0x0800_0000)
                .spawn();
        }
    }));
}

fn main() -> eframe::Result<()> {
    install_crash_recovery_hook();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_inner_size([WINDOW_LOGICAL_W, WINDOW_LOGICAL_H])
            .with_transparent(true)
            .with_decorations(false)
            .with_always_on_top()
            .with_resizable(false)
            .with_taskbar(false),
        renderer: eframe::Renderer::Glow,
        vsync: true,
        multisampling: 0,
        ..Default::default()
    };

    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(|cc| Ok(Box::new(NetDialApp::new(cc)))),
    )
}
