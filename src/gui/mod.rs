//! Graphical user interface (egui/eframe), modelled on KeePassXC's Qt interface.

pub mod app;
pub mod dbsettings;
pub mod dbview;
pub mod dialogs;
pub mod editors;
pub mod filedialog;
pub mod generator;
pub mod html;
pub mod icon_data;
pub mod icons;
pub mod reports;
pub mod settings;
pub mod theme;
pub mod widgets;

use std::path::PathBuf;

pub fn run(files: Vec<PathBuf>) -> eframe::Result<()> {
    let cfg = keerust::config::Config::load();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("KeeRust")
            .with_app_id(keerust::install::APP_ID)
            .with_inner_size([cfg.window.width, cfg.window.height])
            .with_maximized(cfg.window.maximized)
            .with_min_inner_size([760.0, 480.0])
            .with_icon(std::sync::Arc::new(icons::window_icon()))
            .with_drag_and_drop(true),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native("KeeRust", options, Box::new(move |cc| Ok(Box::new(app::KpApp::new(cc, cfg, files)))))
}
