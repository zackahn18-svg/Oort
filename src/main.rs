#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bus;
mod config;
mod db;
mod fastops;
mod guard;
mod intro;
mod lang;
mod sync;
mod transport;
mod ui;
mod vault;

use bus::{Bus0Message, Bus5Message, BusFabric, BusSenders};
use config::Config;
use eframe::egui;
use guard::GuardSupervisor;
use intro::StartupIntro;
use lang::TextKey;
use tokio::sync::mpsc;
use ui::{ChatUi, OCHRE_STONE};
use vault::{TarpitPolicy, VaultHandle, VaultWorker};

struct OortApp {
    config: Config,
    senders: BusSenders,
    bus0_rx: mpsc::Receiver<Bus0Message>,
    bus5_rx: mpsc::Receiver<Bus5Message>,
    _vault: VaultHandle,
    guard: GuardSupervisor,
    intro: StartupIntro,
    chat_ui: ChatUi,
}

impl OortApp {
    fn new(cc: &eframe::CreationContext<'_>, config: Config, fabric: BusFabric) -> Self {
        ChatUi::apply_theme(&cc.egui_ctx);

        let BusFabric { senders, receivers } = fabric;
        // Start the dedicated Bus 1 vault listener immediately so GuardSupervisor
        // shutdown/zeroize commands are never dropped on an unlistened channel.
        let (vault_handle, vault_kill) =
            VaultWorker::spawn(receivers.bus1, TarpitPolicy::default());

        let mut guard = GuardSupervisor::new(
            senders.bus1.clone(),
            senders.bus2.clone(),
            senders.bus3.clone(),
            senders.bus5.clone(),
        )
        .with_vault_kill_switch(vault_kill);
        let _ = guard.run_audit_once();

        let intro = StartupIntro::new(config.ui.animation_intensity);

        Self {
            config,
            senders,
            bus0_rx: receivers.bus0,
            bus5_rx: receivers.bus5,
            _vault: vault_handle,
            guard,
            intro,
            chat_ui: ChatUi::default(),
        }
    }
}

impl eframe::App for OortApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        OCHRE_STONE.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        while let Ok(bus0_msg) = self.bus0_rx.try_recv() {
            let _ = self.guard.handle_bus_message_now(bus0_msg);
        }

        while let Ok(message) = self.bus5_rx.try_recv() {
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
            let _ = self
                .senders
                .bus0
                .try_send(Bus0Message::OwnerDecision(decision));
        }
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
