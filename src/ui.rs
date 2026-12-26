use crate::config::Config;
use crate::db::DeliveryStatus;
use crate::guard::TamperDecision;
use crate::lang::{Language, TextKey};
use crate::sync::{emoji_fingerprint_string, safety_number};
use eframe::egui;
use std::time::Duration;

// Ochre-Tinted Stone color palette (SPEC.md Section 5).
pub const OCHRE_STONE: egui::Color32 = egui::Color32::from_rgb(0xD6, 0xCF, 0xC2);
pub const WEATHERED_SANDSTONE: egui::Color32 = egui::Color32::from_rgb(0xC8, 0xC0, 0xB2);
pub const CHALK_PEBBLE: egui::Color32 = egui::Color32::from_rgb(0xEA, 0xE5, 0xDC);
pub const MUTED_CLAY_OCHRE: egui::Color32 = egui::Color32::from_rgb(0x8F, 0x7A, 0x5B);
pub const CLAY_OCHRE_WARM: egui::Color32 = egui::Color32::from_rgb(0xA3, 0x8D, 0x6B);
pub const WARM_CREAM: egui::Color32 = egui::Color32::from_rgb(0xFA, 0xF8, 0xF5);
pub const CHARCOAL_SLATE: egui::Color32 = egui::Color32::from_rgb(0x2B, 0x29, 0x26);
pub const DUSTY_UMBER: egui::Color32 = egui::Color32::from_rgb(0x6E, 0x68, 0x5F);
pub const DESATURATED_SAGE: egui::Color32 = egui::Color32::from_rgb(0x5E, 0x7D, 0x68);
pub const SAGE_SOFT: egui::Color32 = egui::Color32::from_rgb(0x6D, 0x8E, 0x77);
pub const MUTED_TERRACOTTA: egui::Color32 = egui::Color32::from_rgb(0xB8, 0x5D, 0x4F);

const SPRING_STIFFNESS: f32 = 220.0;
const SPRING_DAMPING: f32 = 18.0;
const SPRING_EPSILON: f32 = 0.002;
const GRADIENT_FRAME_MS: u64 = 33;

/// Damped Hooke's Law spring (`F = -k*(x - target) - c*v`) for tactile UI motion.
#[derive(Debug, Clone, Copy)]
pub struct Spring {
    pub position: f32,
    pub velocity: f32,
    pub target: f32,
}

impl Spring {
    pub fn settled(value: f32) -> Self {
        Self {
            position: value,
            velocity: 0.0,
            target: value,
        }
    }

    pub fn from_to(start: f32, target: f32) -> Self {
        Self {
            position: start,
            velocity: 0.0,
            target,
        }
    }

    /// Advances the spring by `dt` seconds. Returns `true` while still in motion.
    pub fn step(&mut self, dt: f32, intensity: f32) -> bool {
        if intensity <= 0.0 {
            self.position = self.target;
            self.velocity = 0.0;
            return false;
        }

        let clamped_dt = dt.clamp(0.001, 0.05);
        // Higher intensity gives livelier spring bounce; lower intensity damps faster.
        let damping = SPRING_DAMPING + (1.0 - intensity) * 14.0;
        let force = -SPRING_STIFFNESS * (self.position - self.target) - damping * self.velocity;
        self.velocity += force * clamped_dt;
        self.position += self.velocity * clamped_dt;

        if (self.position - self.target).abs() < SPRING_EPSILON
            && self.velocity.abs() < SPRING_EPSILON
        {
            self.position = self.target;
            self.velocity = 0.0;
            false
        } else {
            true
        }
    }
}

/// Blends two colors smoothly along a slow living wave scaled by `intensity`.
pub fn living_color(
    base: egui::Color32,
    accent: egui::Color32,
    time_secs: f64,
    phase: f32,
    intensity: f32,
) -> egui::Color32 {
    if intensity <= 0.0 {
        return base;
    }
    let wave = ((time_secs as f32 * 0.9 + phase).sin() * 0.5 + 0.5) * intensity.clamp(0.0, 1.0);
    lerp_color(base, accent, wave)
}

fn lerp_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    egui::Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Chat,
    Pantheon,
    Settings,
}

struct PeerItem {
    nickname: String,
    destination_short: String,
    signing_public: [u8; 32],
    verified: bool,
}

struct BubbleItem {
    outgoing: bool,
    body: String,
    timestamp: String,
    status: DeliveryStatus,
    spring: Spring,
}

#[derive(Debug, Clone)]
struct TamperModalState {
    reason: String,
    keys_wiped: bool,
    wipe_armed: bool,
}

/// Bus 5 — Presentation & Motion state.
/// Isolated from cryptography (Bus 1), database handles (Bus 2), and networking (Bus 3).
pub struct ChatUi {
    active_view: ActiveView,
    peers: Vec<PeerItem>,
    selected_peer: usize,
    messages: Vec<Vec<BubbleItem>>,
    draft: String,
    send_spring: Spring,
    show_verification_code: bool,
    tamper_banner: Option<String>,
    tamper_modal: Option<TamperModalState>,
}

impl Default for ChatUi {
    fn default() -> Self {
        let peers = vec![
            PeerItem {
                nickname: "Ada".to_owned(),
                destination_short: "7x4k...9m2p.b32.i2p".to_owned(),
                signing_public: *blake3::hash(b"oort.preview.ada").as_bytes(),
                verified: true,
            },
            PeerItem {
                nickname: "Soren".to_owned(),
                destination_short: "3q8v...5n1c.b32.i2p".to_owned(),
                signing_public: *blake3::hash(b"oort.preview.soren").as_bytes(),
                verified: false,
            },
        ];

        let messages = vec![
            vec![
                BubbleItem {
                    outgoing: false,
                    body: "Quiet tunnel up. Nothing personal leaves your computer.".to_owned(),
                    timestamp: "09:14".to_owned(),
                    status: DeliveryStatus::Delivered,
                    spring: Spring::settled(1.0),
                },
                BubbleItem {
                    outgoing: true,
                    body: "Verified. Privacy is natural.".to_owned(),
                    timestamp: "09:15".to_owned(),
                    status: DeliveryStatus::Delivered,
                    spring: Spring::settled(1.0),
                },
            ],
            vec![BubbleItem {
                outgoing: false,
                body: "Waiting on our first direct peer handshake.".to_owned(),
                timestamp: "Yesterday".to_owned(),
                status: DeliveryStatus::Waiting,
                spring: Spring::settled(1.0),
            }],
        ];

        Self {
            active_view: ActiveView::Chat,
            peers,
            selected_peer: 0,
            messages,
            draft: String::new(),
            send_spring: Spring::settled(0.0),
            show_verification_code: false,
            tamper_banner: None,
            tamper_modal: None,
        }
    }
}

impl ChatUi {
    /// Installs the Ochre-Tinted Stone base visuals on the egui context.
    pub fn apply_theme(ctx: &egui::Context) {
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = OCHRE_STONE;
        visuals.window_fill = OCHRE_STONE;
        visuals.override_text_color = Some(CHARCOAL_SLATE);
        visuals.widgets.noninteractive.bg_fill = WEATHERED_SANDSTONE;
        visuals.widgets.inactive.bg_fill = CHALK_PEBBLE;
        visuals.widgets.hovered.bg_fill = CHALK_PEBBLE;
        visuals.widgets.active.bg_fill = MUTED_CLAY_OCHRE;
        visuals.selection.bg_fill = MUTED_CLAY_OCHRE;
        visuals.selection.stroke = egui::Stroke::new(1.0, WARM_CREAM);
        ctx.set_visuals(visuals);
    }

    /// Opens the urgent Bus 5 tamper-confirmation modal and top banner (Pillar 2: never auto-wipes).
    /// Claims keys were wiped only when `keys_wiped` is confirmed `true` by Bus 0.
    pub fn set_tamper_banner(&mut self, reason: String, keys_wiped: bool) {
        self.tamper_banner = Some(reason.clone());
        self.tamper_modal = Some(TamperModalState {
            reason,
            keys_wiped,
            wipe_armed: false,
        });
    }

    /// Returns `true` when the urgent tamper-confirmation modal is awaiting human input.
    pub fn has_pending_tamper_modal(&self) -> bool {
        self.tamper_modal.is_some()
    }

    /// Renders the complete Bus 5 interface, drives event-driven spring/gradient motion,
    /// and returns `Some(TamperDecision)` if the human owner acted on an active tamper modal.
    pub fn show(&mut self, ui: &mut egui::Ui, config: &mut Config) -> Option<TamperDecision> {
        let intensity = f32::from(config.ui.animation_intensity) / 100.0;
        let (time_secs, dt) = ui.input(|i| (i.time, i.stable_dt));

        let mut springs_active = self.send_spring.step(dt, intensity);
        if let Some(thread) = self.messages.get_mut(self.selected_peer) {
            for msg in thread.iter_mut() {
                if msg.spring.step(dt, intensity) {
                    springs_active = true;
                }
            }
        }

        let lang = config.language;

        self.render_sidebar(ui, lang, time_secs, intensity);

        if let Some(reason) = self.tamper_banner.clone() {
            self.render_tamper_banner(ui, &reason);
        }

        match self.active_view {
            ActiveView::Chat => self.render_chat_area(ui, lang, time_secs, intensity),
            ActiveView::Pantheon => self.render_pantheon_view(ui, lang),
            ActiveView::Settings => self.render_settings_view(ui, config, time_secs, intensity),
        }

        let owner_decision = self.render_tamper_modal(ui.ctx(), lang);

        // Event-driven repaint scheduling: 0% intensity requests zero idle repaints.
        if springs_active {
            ui.request_repaint();
        } else if intensity > 0.0 {
            ui.request_repaint_after(Duration::from_millis(GRADIENT_FRAME_MS));
        }

        owner_decision
    }

    fn render_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        time_secs: f64,
        intensity: f32,
    ) {
        egui::Panel::left("sidebar")
            .default_size(240.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(WEATHERED_SANDSTONE)
                    .inner_margin(egui::Margin::symmetric(14, 16)),
            )
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(lang.text(TextKey::AppName))
                        .size(24.0)
                        .strong()
                        .color(CHARCOAL_SLATE),
                );
                ui.label(
                    egui::RichText::new(lang.text(TextKey::Tagline))
                        .size(12.5)
                        .color(DUSTY_UMBER),
                );

                ui.add_space(16.0);
                ui.label(
                    egui::RichText::new(lang.text(TextKey::ContactsHeading))
                        .size(12.0)
                        .strong()
                        .color(DUSTY_UMBER),
                );
                ui.add_space(6.0);

                for idx in 0..self.peers.len() {
                    let selected =
                        self.active_view == ActiveView::Chat && self.selected_peer == idx;
                    let fill = if selected {
                        living_color(
                            MUTED_CLAY_OCHRE,
                            CLAY_OCHRE_WARM,
                            time_secs,
                            idx as f32,
                            intensity,
                        )
                    } else {
                        CHALK_PEBBLE
                    };
                    let name_color = if selected { WARM_CREAM } else { CHARCOAL_SLATE };
                    let sub_color = if selected { WARM_CREAM } else { DUSTY_UMBER };

                    let card = egui::Frame::NONE
                        .fill(fill)
                        .corner_radius(egui::CornerRadius::same(12))
                        .inner_margin(egui::Margin::symmetric(12, 9));

                    let response = card
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&self.peers[idx].nickname)
                                        .size(14.5)
                                        .strong()
                                        .color(name_color),
                                );
                                if self.peers[idx].verified {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let dot_color = if selected {
                                                WARM_CREAM
                                            } else {
                                                DESATURATED_SAGE
                                            };
                                            ui.label(
                                                egui::RichText::new("●")
                                                    .size(10.0)
                                                    .color(dot_color),
                                            );
                                        },
                                    );
                                }
                            });
                            ui.label(
                                egui::RichText::new(&self.peers[idx].destination_short)
                                    .size(11.0)
                                    .color(sub_color),
                            );
                        })
                        .response
                        .interact(egui::Sense::click());

                    if response.clicked() {
                        self.selected_peer = idx;
                        self.active_view = ActiveView::Chat;
                    }
                    ui.add_space(6.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    self.nav_pill(
                        ui,
                        lang.text(TextKey::NavSettings),
                        ActiveView::Settings,
                        time_secs,
                        intensity,
                        1.0,
                    );
                    ui.add_space(6.0);
                    self.nav_pill(
                        ui,
                        lang.text(TextKey::NavPantheon),
                        ActiveView::Pantheon,
                        time_secs,
                        intensity,
                        2.0,
                    );
                    ui.add_space(6.0);
                    self.nav_pill(
                        ui,
                        lang.text(TextKey::NavChat),
                        ActiveView::Chat,
                        time_secs,
                        intensity,
                        3.0,
                    );
                });
            });
    }

    fn nav_pill(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        target: ActiveView,
        time_secs: f64,
        intensity: f32,
        phase: f32,
    ) {
        let active = self.active_view == target;
        let fill = if active {
            living_color(
                MUTED_CLAY_OCHRE,
                CLAY_OCHRE_WARM,
                time_secs,
                phase,
                intensity,
            )
        } else {
            CHALK_PEBBLE
        };
        let text_color = if active { WARM_CREAM } else { CHARCOAL_SLATE };

        let button = egui::Button::new(egui::RichText::new(label).size(13.5).color(text_color))
            .fill(fill)
            .corner_radius(egui::CornerRadius::same(10))
            .min_size(egui::vec2(ui.available_width(), 32.0));

        if ui.add(button).clicked() {
            self.active_view = target;
        }
    }

    fn render_tamper_banner(&mut self, ui: &mut egui::Ui, reason: &str) {
        egui::Panel::top("tamperbanner")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(MUTED_TERRACOTTA)
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(reason)
                        .size(13.5)
                        .strong()
                        .color(WARM_CREAM),
                );
            });
    }

    /// Renders the urgent centered Bus 5 tamper modal (`SPEC.md` Pillar 2 & Section 4).
    /// Blocks background clicks and requires an explicit two-step owner confirmation before
    /// emitting `TamperDecision::ConfirmEmergencyWipe`.
    pub fn render_tamper_modal(
        &mut self,
        ctx: &egui::Context,
        lang: Language,
    ) -> Option<TamperDecision> {
        let state = self.tamper_modal.as_ref()?.clone();
        let mut wipe_armed = state.wipe_armed;
        let mut chosen: Option<TamperDecision> = None;

        let modal_frame = egui::Frame::NONE
            .fill(CHALK_PEBBLE)
            .stroke(egui::Stroke::new(2.5, MUTED_TERRACOTTA))
            .corner_radius(egui::CornerRadius::same(18))
            .inner_margin(egui::Margin::symmetric(24, 22));

        egui::Modal::new(egui::Id::unique("oorttampermodal"))
            .backdrop_color(egui::Color32::from_black_alpha(150))
            .frame(modal_frame)
            .show(ctx, |ui| {
                ui.set_max_width(480.0);

                egui::Frame::NONE
                    .fill(MUTED_TERRACOTTA)
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::TamperModalTitle))
                                .size(17.0)
                                .strong()
                                .color(WARM_CREAM),
                        );
                    });

                ui.add_space(12.0);
                ui.label(
                    egui::RichText::new(&state.reason)
                        .size(13.5)
                        .strong()
                        .color(CHARCOAL_SLATE),
                );
                ui.add_space(8.0);
                let body_key = if state.keys_wiped {
                    TextKey::TamperModalBody
                } else {
                    TextKey::TamperModalBodyUnconfirmed
                };
                ui.label(
                    egui::RichText::new(lang.text(body_key))
                        .size(13.0)
                        .color(DUSTY_UMBER),
                );

                ui.add_space(16.0);

                // Safe default action: keep all encrypted local files untouched while locked.
                let keep_btn = egui::Button::new(
                    egui::RichText::new(lang.text(TextKey::TamperKeepLockedButton))
                        .size(14.0)
                        .strong()
                        .color(WARM_CREAM),
                )
                .fill(DESATURATED_SAGE)
                .corner_radius(egui::CornerRadius::same(10))
                .min_size(egui::vec2(ui.available_width(), 38.0));

                if ui.add(keep_btn).clicked() {
                    chosen = Some(TamperDecision::KeepEncryptedFilesLocked);
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                // Explicit two-step hardware-owner confirmation before enabling destructive wipe.
                ui.checkbox(
                    &mut wipe_armed,
                    egui::RichText::new(lang.text(TextKey::TamperArmWipeCheck))
                        .size(12.5)
                        .color(CHARCOAL_SLATE),
                );
                ui.add_space(8.0);

                let wipe_fill = if wipe_armed {
                    MUTED_TERRACOTTA
                } else {
                    WEATHERED_SANDSTONE
                };
                let wipe_fg = if wipe_armed { WARM_CREAM } else { DUSTY_UMBER };
                let wipe_btn = egui::Button::new(
                    egui::RichText::new(lang.text(TextKey::TamperConfirmWipeButton))
                        .size(13.5)
                        .strong()
                        .color(wipe_fg),
                )
                .fill(wipe_fill)
                .corner_radius(egui::CornerRadius::same(10))
                .min_size(egui::vec2(ui.available_width(), 36.0));

                if ui.add_enabled(wipe_armed, wipe_btn).clicked() {
                    chosen = Some(TamperDecision::ConfirmEmergencyWipe);
                }
            });

        if let Some(decision) = chosen {
            let keys_wiped = state.keys_wiped;
            self.tamper_modal = None;
            self.tamper_banner = Some(match decision {
                TamperDecision::KeepEncryptedFilesLocked if keys_wiped => {
                    lang.text(TextKey::TamperLockedBanner).to_owned()
                }
                TamperDecision::KeepEncryptedFilesLocked => {
                    lang.text(TextKey::TamperLockedBannerUnconfirmed).to_owned()
                }
                TamperDecision::ConfirmEmergencyWipe => {
                    lang.text(TextKey::TamperWipedBanner).to_owned()
                }
            });
            Some(decision)
        } else {
            if let Some(ref mut modal) = self.tamper_modal {
                modal.wipe_armed = wipe_armed;
            }
            None
        }
    }

    fn render_chat_area(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        time_secs: f64,
        intensity: f32,
    ) {
        let peer = &self.peers[self.selected_peer];
        let peer_name = peer.nickname.clone();
        let peer_dest = peer.destination_short.clone();
        let peer_signing_pk = peer.signing_public;
        let peer_verified = peer.verified;

        egui::Panel::top("topbar")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(WEATHERED_SANDSTONE)
                    .inner_margin(egui::Margin::symmetric(20, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(&peer_name)
                                .size(17.0)
                                .strong()
                                .color(CHARCOAL_SLATE),
                        );
                        ui.label(
                            egui::RichText::new(&peer_dest)
                                .size(11.5)
                                .color(DUSTY_UMBER),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (base_color, accent_color, label) = if peer_verified {
                            (
                                DESATURATED_SAGE,
                                SAGE_SOFT,
                                lang.text(TextKey::VerifiedBadge),
                            )
                        } else {
                            (
                                MUTED_CLAY_OCHRE,
                                CLAY_OCHRE_WARM,
                                lang.text(TextKey::VerificationCodeLabel),
                            )
                        };
                        let badge_fill =
                            living_color(base_color, accent_color, time_secs, 0.5, intensity);
                        let toggle_btn = egui::Button::new(
                            egui::RichText::new(label)
                                .size(12.0)
                                .strong()
                                .color(WARM_CREAM),
                        )
                        .fill(badge_fill)
                        .corner_radius(egui::CornerRadius::same(12));
                        if ui.add(toggle_btn).clicked() {
                            self.show_verification_code = !self.show_verification_code;
                        }
                    });
                });

                if self.show_verification_code {
                    ui.add_space(10.0);
                    egui::Frame::NONE
                        .fill(CHALK_PEBBLE)
                        .corner_radius(egui::CornerRadius::same(12))
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::VerificationCodeLabel))
                                    .size(11.5)
                                    .strong()
                                    .color(DUSTY_UMBER),
                            );
                            ui.label(
                                egui::RichText::new(emoji_fingerprint_string(&peer_signing_pk))
                                    .size(14.5)
                                    .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::SafetyNumberLabel))
                                    .size(11.5)
                                    .strong()
                                    .color(DUSTY_UMBER),
                            );
                            ui.label(
                                egui::RichText::new(safety_number(&peer_signing_pk))
                                    .size(12.0)
                                    .monospace()
                                    .color(CHARCOAL_SLATE),
                            );
                        });
                }
            });

        let mut should_send = false;
        egui::Panel::bottom("composer")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(WEATHERED_SANDSTONE)
                    .inner_margin(egui::Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let input_width = (ui.available_width() - 96.0).max(120.0);
                    let edit = egui::TextEdit::singleline(&mut self.draft)
                        .hint_text(lang.text(TextKey::MessagePlaceholder))
                        .desired_width(input_width)
                        .margin(egui::Margin::symmetric(12, 8));
                    let response = ui.add(edit);
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        should_send = true;
                        response.request_focus();
                    }

                    ui.add_space(8.0);
                    let bounce = self.send_spring.position * 4.0;
                    let send_fill =
                        living_color(MUTED_CLAY_OCHRE, CLAY_OCHRE_WARM, time_secs, 1.4, intensity);
                    let send_btn = egui::Button::new(
                        egui::RichText::new(lang.text(TextKey::SendButton))
                            .size(14.0)
                            .strong()
                            .color(WARM_CREAM),
                    )
                    .fill(send_fill)
                    .corner_radius(egui::CornerRadius::same(14))
                    .min_size(egui::vec2(78.0 + bounce, 34.0));

                    if ui.add(send_btn).clicked() {
                        should_send = true;
                    }
                });
            });

        if should_send {
            self.push_draft_message(intensity);
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(20, 16)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        let max_bubble_w = (ui.available_width() * 0.68).clamp(200.0, 520.0);
                        if let Some(thread) = self.messages.get(self.selected_peer) {
                            for (idx, msg) in thread.iter().enumerate() {
                                let slide_px = (1.0 - msg.spring.position).max(0.0) * 18.0;
                                if slide_px > 0.1 {
                                    ui.add_space(slide_px);
                                }

                                let layout = if msg.outgoing {
                                    egui::Layout::right_to_left(egui::Align::TOP)
                                } else {
                                    egui::Layout::left_to_right(egui::Align::TOP)
                                };

                                ui.with_layout(layout, |ui| {
                                    let bubble_fill = if msg.outgoing {
                                        living_color(
                                            MUTED_CLAY_OCHRE,
                                            CLAY_OCHRE_WARM,
                                            time_secs,
                                            idx as f32 * 0.7,
                                            intensity,
                                        )
                                    } else {
                                        CHALK_PEBBLE
                                    };
                                    let body_color = if msg.outgoing {
                                        WARM_CREAM
                                    } else {
                                        CHARCOAL_SLATE
                                    };
                                    let meta_color = if msg.outgoing {
                                        WARM_CREAM
                                    } else {
                                        DUSTY_UMBER
                                    };

                                    egui::Frame::NONE
                                        .fill(bubble_fill)
                                        .corner_radius(egui::CornerRadius::same(16))
                                        .inner_margin(egui::Margin::symmetric(14, 10))
                                        .show(ui, |ui| {
                                            ui.set_max_width(max_bubble_w);
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&msg.body)
                                                        .size(14.5)
                                                        .color(body_color),
                                                );
                                                ui.add_space(4.0);
                                                let meta = if msg.outgoing {
                                                    format!(
                                                        "{} · {}",
                                                        msg.timestamp,
                                                        delivery_label(lang, msg.status)
                                                    )
                                                } else {
                                                    msg.timestamp.clone()
                                                };
                                                ui.label(
                                                    egui::RichText::new(meta)
                                                        .size(11.0)
                                                        .color(meta_color),
                                                );
                                            });
                                        });
                                });
                                ui.add_space(10.0);
                            }
                        }
                    });
            });
    }

    fn push_draft_message(&mut self, intensity: f32) {
        let trimmed = self.draft.trim();
        if trimmed.is_empty() {
            return;
        }
        let body = trimmed.to_owned();
        self.draft.clear();

        let spring = if intensity > 0.0 {
            Spring::from_to(0.0, 1.0)
        } else {
            Spring::settled(1.0)
        };
        if intensity > 0.0 {
            self.send_spring = Spring::from_to(1.0, 0.0);
        }

        if let Some(thread) = self.messages.get_mut(self.selected_peer) {
            thread.push(BubbleItem {
                outgoing: true,
                body,
                timestamp: "Now".to_owned(),
                status: DeliveryStatus::Saved,
                spring,
            });
        }
    }

    fn render_pantheon_view(&self, ui: &mut egui::Ui, lang: Language) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(24, 24)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(lang.text(TextKey::PantheonHeading))
                            .size(24.0)
                            .strong()
                            .color(CHARCOAL_SLATE),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(lang.text(TextKey::PantheonSubtitle))
                            .size(14.0)
                            .color(DUSTY_UMBER),
                    );
                });

                ui.add_space(20.0);

                let pillars = [
                    ("I", TextKey::Pillar1Title, TextKey::Pillar1Body),
                    ("II", TextKey::Pillar2Title, TextKey::Pillar2Body),
                    ("III", TextKey::Pillar3Title, TextKey::Pillar3Body),
                    ("IV", TextKey::Pillar4Title, TextKey::Pillar4Body),
                ];

                ui.columns(4, |cols| {
                    for (idx, (numeral, title_key, body_key)) in pillars.iter().enumerate() {
                        egui::Frame::NONE
                            .fill(CHALK_PEBBLE)
                            .stroke(egui::Stroke::new(1.0, WEATHERED_SANDSTONE))
                            .corner_radius(egui::CornerRadius::same(16))
                            .inner_margin(egui::Margin::symmetric(14, 16))
                            .show(&mut cols[idx], |ui| {
                                ui.set_min_height(220.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new(*numeral)
                                            .size(20.0)
                                            .strong()
                                            .color(MUTED_CLAY_OCHRE),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new(lang.text(*title_key))
                                            .size(14.5)
                                            .strong()
                                            .color(CHARCOAL_SLATE),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new(lang.text(*body_key))
                                            .size(13.0)
                                            .color(DUSTY_UMBER),
                                    );
                                });
                            });
                    }
                });
            });
    }

    fn render_settings_view(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        time_secs: f64,
        intensity: f32,
    ) {
        let lang = config.language;
        let mut changed = false;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(28, 24)),
            )
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(lang.text(TextKey::SettingsHeading))
                        .size(24.0)
                        .strong()
                        .color(CHARCOAL_SLATE),
                );
                ui.add_space(16.0);

                egui::Frame::NONE
                    .fill(CHALK_PEBBLE)
                    .corner_radius(egui::CornerRadius::same(16))
                    .inner_margin(egui::Margin::symmetric(20, 18))
                    .show(ui, |ui| {
                        ui.set_max_width(540.0);

                        // Language selector (en / es / zh).
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::LanguageLabel))
                                .size(14.5)
                                .strong()
                                .color(CHARCOAL_SLATE),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            for candidate in Language::ALL {
                                let selected = config.language == candidate;
                                let fill = if selected {
                                    living_color(
                                        MUTED_CLAY_OCHRE,
                                        CLAY_OCHRE_WARM,
                                        time_secs,
                                        0.3,
                                        intensity,
                                    )
                                } else {
                                    WEATHERED_SANDSTONE
                                };
                                let fg = if selected { WARM_CREAM } else { CHARCOAL_SLATE };
                                let btn = egui::Button::new(
                                    egui::RichText::new(candidate.native_name())
                                        .size(13.5)
                                        .color(fg),
                                )
                                .fill(fill)
                                .corner_radius(egui::CornerRadius::same(10));
                                if ui.add(btn).clicked() && !selected {
                                    config.language = candidate;
                                    changed = true;
                                }
                            }
                        });

                        ui.add_space(18.0);

                        // Continuous Animation Intensity slider (0% to 100%).
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::AnimationIntensityLabel))
                                .size(14.5)
                                .strong()
                                .color(CHARCOAL_SLATE),
                        );
                        ui.add_space(6.0);
                        let mut pct = config.ui.animation_intensity;
                        let slider = egui::Slider::new(&mut pct, 0..=100).suffix("%");
                        if ui.add(slider).changed() {
                            config.ui.animation_intensity = pct;
                            changed = true;
                        }
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::AnimationFrozenHint))
                                .size(12.0)
                                .color(DUSTY_UMBER),
                        );

                        ui.add_space(18.0);

                        // Fail-closed kill switch status.
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::FailClosedLabel))
                                    .size(14.0)
                                    .strong()
                                    .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(8.0);
                            let badge = if config.transport.fail_closed {
                                DESATURATED_SAGE
                            } else {
                                MUTED_TERRACOTTA
                            };
                            egui::Frame::NONE
                                .fill(badge)
                                .corner_radius(egui::CornerRadius::same(10))
                                .inner_margin(egui::Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(lang.text(TextKey::FailClosedActive))
                                            .size(12.0)
                                            .color(WARM_CREAM),
                                    );
                                });
                        });
                    });
            });

        if changed && let Some(path) = Config::config_path() {
            let _ = config.save_to_path(&path);
        }
    }
}

fn delivery_label(lang: Language, status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Saved => lang.text(TextKey::DeliverySaved),
        DeliveryStatus::Waiting => lang.text(TextKey::DeliveryWaiting),
        DeliveryStatus::Delivered => lang.text(TextKey::DeliveryDelivered),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_freezes_immediately_at_zero_intensity() {
        let mut spring = Spring::from_to(0.0, 1.0);
        let active = spring.step(0.016, 0.0);
        assert!(!active);
        assert_eq!(spring.position, 1.0);
        assert_eq!(spring.velocity, 0.0);
    }

    #[test]
    fn spring_converges_to_target_with_damping() {
        let mut spring = Spring::from_to(0.0, 1.0);
        let mut active = true;
        for _ in 0..240 {
            active = spring.step(1.0 / 60.0, 1.0);
            if !active {
                break;
            }
        }
        assert!(!active);
        assert!((spring.position - 1.0).abs() < SPRING_EPSILON);
    }

    #[test]
    fn living_color_is_static_at_zero_intensity() {
        let c0 = living_color(MUTED_CLAY_OCHRE, CLAY_OCHRE_WARM, 12.3, 0.7, 0.0);
        assert_eq!(c0, MUTED_CLAY_OCHRE);
    }
}
