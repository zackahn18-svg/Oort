#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bus;
mod config;
mod db;
mod engine;
mod fastops;
mod guard;
mod intro;
mod ipc;
mod lang;
mod sync;
mod transport;
mod ui;
mod vault;

use bus::Bus5Message;
use config::Config;
use eframe::egui;
use intro::StartupIntro;
use ipc::{ProcessRole, ScreenBridge};
use lang::TextKey;
use ui::{ChatUi, OCHRE_STONE};

/// Isolated `Screen` process (Bus 5).
/// Holds zero secret keys, zero network sockets, and zero direct vault file access;
/// communicates strictly over OS pipes with `Vault` and `Launcher`.
struct OortApp {
    config: Config,
    bridge: ScreenBridge,
    intro: StartupIntro,
    chat_ui: ChatUi,
}

impl OortApp {
    fn new(cc: &eframe::CreationContext<'_>, config: Config, bridge: ScreenBridge) -> Self {
        ChatUi::apply_theme(&cc.egui_ctx);
        let intro = StartupIntro::new(config.ui.animation_intensity);

        Self {
            config,
            bridge,
            intro,
            chat_ui: ChatUi::default(),
        }
    }
}

impl Drop for OortApp {
    fn drop(&mut self) {
        self.bridge.send_closing();
    }
}

impl eframe::App for OortApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        OCHRE_STONE.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        while let Some(message) = self.bridge.try_recv_control() {
            match message {
                Bus5Message::Ready => {}
                Bus5Message::ShowTamperPrompt { reason, keys_wiped } => {
                    // If a tamper alert fires during the intro, immediately release intro GPU/RAM
                    // resources so the urgent Pillar 2 owner-confirmation modal is never obscured.
                    self.intro.skip_and_free(frame.wgpu_render_state());
                    self.chat_ui.set_tamper_banner(reason, keys_wiped);
                }
                Bus5Message::NewEncryptedMessageAvailable { .. } => {
                    ui.ctx().request_repaint();
                }
            }
        }

        if !self.chat_ui.has_pending_tamper_modal()
            && self.intro.show(
                ui,
                frame.wgpu_render_state(),
                self.config.language,
                self.config.ui.animation_intensity,
            )
        {
            return;
        }

        if let Some(decision) = self.chat_ui.show(ui, &mut self.config) {
            let _ = self.bridge.send_owner_decision(decision);
        }
    }
}

fn main() -> eframe::Result {
    let role_args = match ipc::parse_role_args(std::env::args()) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("oort: {err}");
            std::process::exit(2);
        }
    };

    match role_args.role {
        ProcessRole::Launcher => {
            if let Err(err) = ipc::run_launcher() {
                eprintln!("oort launcher error: {err}");
                std::process::exit(1);
            }
            Ok(())
        }
        ProcessRole::Vault => {
            if let Err(err) = ipc::run_vault_process(&role_args) {
                eprintln!("oort vault error: {err}");
                std::process::exit(1);
            }
            Ok(())
        }
        ProcessRole::Network => {
            if let Err(err) = ipc::run_network_process() {
                eprintln!("oort network error: {err}");
                std::process::exit(1);
            }
            Ok(())
        }
        ProcessRole::Screen => {
            let bridge = match ScreenBridge::init(&role_args) {
                Ok(bridge) => bridge,
                Err(err) => {
                    eprintln!("oort screen init error: {err}");
                    std::process::exit(1);
                }
            };
            let config = Config::load_or_create();
            let window_title = config.language.text(TextKey::WindowTitle);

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
                Box::new(move |cc| Ok(Box::new(OortApp::new(cc, config, bridge)))),
            )
        }
    }
}
