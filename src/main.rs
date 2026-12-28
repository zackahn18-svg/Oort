#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bus;
mod config;
mod db;
mod engine;
mod fastops;
mod guard;
mod intro;
mod invitation;
mod ipc;
mod lang;
mod qubes;
mod sign;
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
use std::io::Write;
use ui::{ChatUi, OCHRE_STONE};

/// Isolated `Screen` process (Bus 5).
/// Holds zero secret keys, zero network sockets, and zero direct vault file access;
/// communicates strictly over OS pipes (or Qubes `qrexec`) with `Vault` and `Launcher`.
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
                    self.chat_ui.mark_messages_dirty();
                    ui.ctx().request_repaint();
                }
            }
        }

        ui.ctx().request_repaint_after(std::time::Duration::from_millis(450));
        if !self.chat_ui.has_pending_tamper_modal() && self.chat_ui.can_open_link()
            && let Some(uri) = self.bridge.next_invite() {
            self.intro.skip_and_free(frame.wgpu_render_state());
            self.chat_ui.open_link(uri);
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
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

        if let Some(decision) = self
            .chat_ui
            .show_with_bridge(ui, &mut self.config, &self.bridge)
        {
            let _ = self.bridge.send_owner_decision(decision);
        }
    }
}

fn run_screen(bridge: ScreenBridge, config: Config) -> eframe::Result {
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

fn verify_release_cli(file_path: &str, sig_path: &str, pubkey_arg: &str) -> Result<String, String> {
    let payload = std::fs::read(file_path).map_err(|err| format!("read {file_path}: {err}"))?;
    let sig_text =
        std::fs::read_to_string(sig_path).map_err(|err| format!("read {sig_path}: {err}"))?;
    let pubkey_trimmed = pubkey_arg.trim();
    let pubkey =
        if pubkey_trimmed.len() == 64 && pubkey_trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            sign::decode_hex_array::<32>(pubkey_trimmed).map_err(|err| err.to_string())?
        } else {
            let contents = std::fs::read_to_string(pubkey_arg)
                .map_err(|err| format!("read {pubkey_arg}: {err}"))?;
            sign::decode_hex_array::<32>(contents.trim()).map_err(|err| err.to_string())?
        };

    let verified = sign::verify_release_signature(&payload, &sig_text, &pubkey)
        .map_err(|err| err.to_string())?;
    Ok(format!(
        "VALID label={} blake3={}\n",
        verified.label,
        sign::encode_hex(&verified.blake3)
    ))
}

fn main() -> eframe::Result {
    let role_args = match ipc::parse_role_args(std::env::args_os().map(|v| v.to_string_lossy().into_owned())) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("oort: {err}");
            std::process::exit(2);
        }
    };

    if let Some((file_path, sig_path, pubkey_arg)) = role_args.verify_release.as_ref() {
        match verify_release_cli(file_path, sig_path, pubkey_arg) {
            Ok(msg) => {
                let _ = std::io::stdout().write_all(msg.as_bytes());
                return Ok(());
            }
            Err(err) => {
                eprintln!("oort verify failed: {err}");
                std::process::exit(1);
            }
        }
    }

    let config = Config::load_or_create();

    if role_args.print_qubes_policy {
        match qubes::render_qubes_policy(&config.qubes) {
            Ok(policy) => {
                let _ = std::io::stdout().write_all(policy.as_bytes());
                return Ok(());
            }
            Err(err) => {
                eprintln!("oort qubes policy error: {err}");
                std::process::exit(1);
            }
        }
    }

    let use_qubes = role_args.qubes
        || role_args.qubes_caller.is_some()
        || (!role_args.role_explicit && config.qubes.enabled);

    match role_args.role {
        ProcessRole::Launcher => {
            if use_qubes {
                let bridge = match ScreenBridge::init_qubes(&role_args, &config) {
                    Ok(bridge) => bridge,
                    Err(err) => {
                        eprintln!("oort qubes screen init error: {err}");
                        std::process::exit(1);
                    }
                };
                run_screen(bridge, config)
            } else {
                if let Err(err) = ipc::run_launcher() {
                    eprintln!("oort launcher error: {err}");
                    std::process::exit(1);
                }
                Ok(())
            }
        }
        ProcessRole::Vault => {
            let result = if use_qubes {
                ipc::run_vault_qubes_process(&role_args, &config)
            } else {
                ipc::run_vault_process(&role_args)
            };
            if let Err(err) = result {
                eprintln!("oort vault error: {err}");
                std::process::exit(1);
            }
            Ok(())
        }
        ProcessRole::Network => {
            let result = if use_qubes {
                ipc::run_network_qubes_process(&role_args, &config)
            } else {
                ipc::run_network_process()
            };
            if let Err(err) = result {
                eprintln!("oort network error: {err}");
                std::process::exit(1);
            }
            Ok(())
        }
        ProcessRole::Screen => {
            let bridge = if use_qubes {
                ScreenBridge::init_qubes(&role_args, &config)
            } else {
                ScreenBridge::init(&role_args)
            };
            let bridge = match bridge {
                Ok(bridge) => bridge,
                Err(err) => {
                    eprintln!("oort screen init error: {err}");
                    std::process::exit(1);
                }
            };
            run_screen(bridge, config)
        }
    }
}
