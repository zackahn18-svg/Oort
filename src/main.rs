#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bus;
mod config;
mod db;
mod fastops;
mod lang;
mod sync;
mod transport;
mod ui;
mod vault;

use bus::{Bus5Message, BusFabric};
use config::Config;
use eframe::egui;
use lang::TextKey;
use ui::{ChatUi, OCHRE_STONE};

struct OortApp {
    config: Config,
    fabric: BusFabric,
    chat_ui: ChatUi,
}

impl OortApp {
    fn new(cc: &eframe::CreationContext<'_>, config: Config, fabric: BusFabric) -> Self {
        ChatUi::apply_theme(&cc.egui_ctx);

        Self {
            config,
            fabric,
            chat_ui: ChatUi::default(),
        }
    }
}

impl eframe::App for OortApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        OCHRE_STONE.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(message) = self.fabric.receivers.bus5.try_recv() {
            match message {
                Bus5Message::Ready => {}
                Bus5Message::ShowTamperPrompt { reason } => {
                    self.chat_ui.set_tamper_banner(reason);
                }
                Bus5Message::NewEncryptedMessageAvailable { .. } => {
                    ui.ctx().request_repaint();
                }
            }
        }

        self.chat_ui.show(ui, &mut self.config);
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
            .with_inner_size([1040.0, 680.0])
            .with_min_inner_size([680.0, 440.0]),
        ..Default::default()
    };

    eframe::run_native(
        window_title,
        options,
        Box::new(move |cc| Ok(Box::new(OortApp::new(cc, config, fabric)))),
    )
}
