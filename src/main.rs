#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bus;
mod config;
mod db;
mod fastops;
mod lang;
mod vault;

use bus::{Bus5Message, BusFabric};
use config::Config;
use eframe::egui;
use lang::TextKey;

const OCHRE_STONE: egui::Color32 = egui::Color32::from_rgb(0xD6, 0xCF, 0xC2);
const CHARCOAL_SLATE: egui::Color32 = egui::Color32::from_rgb(0x2B, 0x29, 0x26);
const DUSTY_UMBER: egui::Color32 = egui::Color32::from_rgb(0x6E, 0x68, 0x5F);

struct OortApp {
    config: Config,
    fabric: BusFabric,
}

impl OortApp {
    fn new(cc: &eframe::CreationContext<'_>, config: Config, fabric: BusFabric) -> Self {
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = OCHRE_STONE;
        visuals.window_fill = OCHRE_STONE;
        visuals.override_text_color = Some(CHARCOAL_SLATE);
        cc.egui_ctx.set_visuals(visuals);

        Self { config, fabric }
    }
}

impl eframe::App for OortApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        OCHRE_STONE.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(_message) = self.fabric.receivers.bus5.try_recv() {}

        let language = self.config.language;

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(OCHRE_STONE))
            .show(ui, |ui| {
                let top_space = (ui.available_height() - 64.0).max(0.0) * 0.5;
                ui.add_space(top_space);
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(language.text(TextKey::AppName))
                            .size(30.0)
                            .color(CHARCOAL_SLATE),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(language.text(TextKey::Tagline))
                            .size(16.0)
                            .color(DUSTY_UMBER),
                    );
                });
            });
    }
}

fn main() -> eframe::Result {
    let config = Config::load_or_create();
    let window_title = config.language.text(TextKey::WindowTitle);

    let fabric = BusFabric::new();
    let _ = fabric.senders.bus5.try_send(Bus5Message::Ready);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("oort")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([480.0, 320.0]),
        ..Default::default()
    };

    eframe::run_native(
        window_title,
        options,
        Box::new(move |cc| Ok(Box::new(OortApp::new(cc, config, fabric)))),
    )
}
