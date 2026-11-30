#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("MeduWire — by Heretic City")
            .with_inner_size([1040.0, 720.0])
            .with_min_inner_size([800.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "MeduWire — by Heretic City",
        native_options,
        Box::new(|cc| Ok(Box::new(app::MeduWireApp::new(cc)))),
    )
}
