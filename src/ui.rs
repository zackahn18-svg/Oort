use crate::config::Config;
use crate::db::DeliveryStatus;
use crate::fastops::securezero;
use crate::guard::TamperDecision;
use crate::ipc::{DecryptedContact, ScreenBridge, VaultRequest, VaultResponse, dm_conversation_id};
use crate::lang::{Language, TextKey};
use crate::sync::{FriendInvite, pairwise_emoji_fingerprint_string, pairwise_safety_number};
use crate::vault::PeerIdentity;
use eframe::egui;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
const MESSAGE_POLL_SECS: u64 = 2;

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

fn short_destination(dest: &str) -> String {
    if let Some(stem) = dest.strip_suffix(".b32.i2p")
        && stem.len() > 12
    {
        return format!("{}...{}.b32.i2p", &stem[..4], &stem[stem.len() - 4..]);
    }
    dest.to_owned()
}

fn encode_base32_grouped(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut raw = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            raw.push(char::from(ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        raw.push(char::from(ALPHABET[idx]));
    }
    let mut grouped = String::with_capacity(raw.len() + raw.len() / 4);
    for (i, ch) in raw.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push(' ');
        }
        grouped.push(ch);
    }
    grouped
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn zeroize_string(s: &mut String) {
    // SAFETY: Writing zero bytes leaves valid UTF-8 NULs before `clear()` truncates to 0.
    unsafe {
        securezero(s.as_bytes_mut());
    }
    s.clear();
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_timestamp(ts: i64) -> String {
    let day_secs = ts.rem_euclid(86_400);
    let hour = day_secs / 3_600;
    let min = (day_secs % 3_600) / 60;
    format!("{hour:02}:{min:02} UTC")
}

fn contact_id_from_signing_key(signing_public: &[u8; 32]) -> String {
    encode_hex(&signing_public[..16])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Chat,
    Pantheon,
    Settings,
}

enum VaultUiState {
    Checking,
    NeedsSetup,
    Locked,
    TotpBackup {
        secret: [u8; 32],
        signing_public: [u8; 32],
        x25519_public: [u8; 32],
    },
    Unlocked {
        signing_public: [u8; 32],
        x25519_public: [u8; 32],
    },
}

struct PeerItem {
    id: String,
    nickname: String,
    destination: String,
    destination_short: String,
    route_override: Option<String>,
    signing_public: [u8; 32],
    x25519_public: [u8; 32],
    verified: bool,
    created_at: i64,
}

impl PeerItem {
    fn from_contact(c: DecryptedContact) -> Self {
        let destination_short = short_destination(&c.destination);
        Self {
            id: c.id,
            nickname: c.nickname,
            destination: c.destination,
            destination_short,
            route_override: c.route_override,
            signing_public: c.signing_public,
            x25519_public: c.x25519_public,
            verified: c.verified,
            created_at: c.created_at,
        }
    }

    fn identity(&self) -> PeerIdentity {
        PeerIdentity {
            signing_public: self.signing_public,
            x25519_public: self.x25519_public,
        }
    }

    fn to_decrypted(&self) -> DecryptedContact {
        DecryptedContact {
            id: self.id.clone(),
            nickname: self.nickname.clone(),
            destination: self.destination.clone(),
            signing_public: self.signing_public,
            x25519_public: self.x25519_public,
            route_override: self.route_override.clone(),
            verified: self.verified,
            created_at: self.created_at,
        }
    }
}

struct BubbleItem {
    msg_id: [u8; 32],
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
    vault_state: VaultUiState,
    passphrase_input: String,
    confirm_passphrase_input: String,
    enable_totp: bool,
    totp_input: String,
    status_error: Option<String>,
    peers: Vec<PeerItem>,
    selected_peer: Option<usize>,
    messages: Vec<BubbleItem>,
    messages_dirty: bool,
    last_message_poll: Instant,
    draft: String,
    send_spring: Spring,
    show_verification_code: bool,
    show_add_peer: bool,
    add_peer_uri: String,
    add_peer_nickname: String,
    show_my_invite: bool,
    my_destination: String,
    my_nickname: String,
    local_destination: Option<String>,
    last_status_poll: Instant,
    generated_invite: Option<String>,
    tamper_banner: Option<String>,
    tamper_modal: Option<TamperModalState>,
}

impl Default for ChatUi {
    fn default() -> Self {
        Self {
            active_view: ActiveView::Chat,
            vault_state: VaultUiState::Checking,
            passphrase_input: String::new(),
            confirm_passphrase_input: String::new(),
            enable_totp: false,
            totp_input: String::new(),
            status_error: None,
            peers: Vec::new(),
            selected_peer: None,
            messages: Vec::new(),
            messages_dirty: false,
            last_message_poll: Instant::now(),
            draft: String::new(),
            send_spring: Spring::settled(0.0),
            show_verification_code: false,
            show_add_peer: false,
            add_peer_uri: String::new(),
            add_peer_nickname: String::new(),
            show_my_invite: false,
            my_destination: String::new(),
            my_nickname: String::new(),
            local_destination: None,
            last_status_poll: Instant::now(),
            generated_invite: None,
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

    /// Marks the active chat message list stale so it refreshes from the Vault on the next frame.
    pub fn mark_messages_dirty(&mut self) {
        self.messages_dirty = true;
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

    /// Renders the live Bus 5 interface connected to the isolated `Vault` process over
    /// `bridge`, drives event-driven spring/gradient motion, and returns `Some(TamperDecision)`
    /// if the human owner acted on an active tamper modal.
    pub fn show_with_bridge(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        bridge: &ScreenBridge,
    ) -> Option<TamperDecision> {
        let intensity = f32::from(config.ui.animation_intensity) / 100.0;
        let (time_secs, dt) = ui.input(|i| (i.time, i.stable_dt));

        let mut springs_active = self.send_spring.step(dt, intensity);
        for msg in &mut self.messages {
            if msg.spring.step(dt, intensity) {
                springs_active = true;
            }
        }

        if matches!(self.vault_state, VaultUiState::Checking) {
            self.sync_vault_status(bridge);
        }

        if matches!(self.vault_state, VaultUiState::Unlocked { .. })
            && self.local_destination.is_none()
            && self.last_status_poll.elapsed() >= Duration::from_secs(MESSAGE_POLL_SECS)
        {
            self.refresh_local_destination(bridge);
        }

        if matches!(self.vault_state, VaultUiState::Unlocked { .. })
            && self.selected_peer.is_some()
            && (self.messages_dirty
                || self.last_message_poll.elapsed() >= Duration::from_secs(MESSAGE_POLL_SECS))
        {
            self.refresh_messages(bridge, intensity);
        }

        let lang = config.language;

        self.render_sidebar(ui, lang, time_secs, intensity, bridge);

        if let Some(reason) = self.tamper_banner.clone() {
            self.render_tamper_banner(ui, &reason);
        }

        match self.active_view {
            ActiveView::Chat => match self.vault_state {
                VaultUiState::Checking | VaultUiState::NeedsSetup => {
                    self.render_vault_setup_view(ui, lang, bridge);
                }
                VaultUiState::Locked => {
                    self.render_vault_unlock_view(ui, lang, bridge);
                }
                VaultUiState::TotpBackup { .. } => {
                    self.render_totp_backup_view(ui, lang, bridge);
                }
                VaultUiState::Unlocked { .. } => {
                    self.render_chat_area(ui, lang, time_secs, intensity, bridge);
                }
            },
            ActiveView::Pantheon => self.render_pantheon_view(ui, lang),
            ActiveView::Settings => self.render_settings_view(ui, config, time_secs, intensity),
        }

        let owner_decision = self.render_tamper_modal(ui.ctx(), lang);

        if springs_active {
            ui.request_repaint();
        } else if intensity > 0.0 {
            ui.request_repaint_after(Duration::from_millis(GRADIENT_FRAME_MS));
        } else if matches!(self.vault_state, VaultUiState::Unlocked { .. }) {
            ui.request_repaint_after(Duration::from_secs(MESSAGE_POLL_SECS));
        }

        owner_decision
    }

    fn apply_local_destination(&mut self, dest: Option<String>) {
        if let Some(addr) = dest {
            self.local_destination = Some(addr.clone());
            if self.my_destination.trim().is_empty() {
                self.my_destination = addr;
            }
        }
    }

    fn refresh_local_destination(&mut self, bridge: &ScreenBridge) {
        self.last_status_poll = Instant::now();
        if let Ok(VaultResponse::Status {
            local_destination, ..
        }) = bridge.vault_request(VaultRequest::Status)
        {
            self.apply_local_destination(local_destination);
        }
    }

    fn sync_vault_status(&mut self, bridge: &ScreenBridge) {
        self.last_status_poll = Instant::now();
        match bridge.vault_request(VaultRequest::Status) {
            Ok(VaultResponse::Status {
                has_vault,
                unlocked,
                signing_public,
                x25519_public,
                local_destination,
                ..
            }) => {
                self.apply_local_destination(local_destination);
                if unlocked && let (Some(sig), Some(x)) = (signing_public, x25519_public) {
                    self.vault_state = VaultUiState::Unlocked {
                        signing_public: sig,
                        x25519_public: x,
                    };
                    self.refresh_contacts(bridge);
                } else if has_vault {
                    self.vault_state = VaultUiState::Locked;
                } else {
                    self.vault_state = VaultUiState::NeedsSetup;
                }
            }
            Ok(VaultResponse::Error(err)) => {
                self.status_error = Some(err);
                self.vault_state = VaultUiState::Locked;
            }
            Ok(_) => {
                self.vault_state = VaultUiState::NeedsSetup;
            }
            Err(err) => {
                self.status_error = Some(err.to_string());
                self.vault_state = VaultUiState::Locked;
            }
        }
    }

    fn refresh_contacts(&mut self, bridge: &ScreenBridge) {
        match bridge.vault_request(VaultRequest::ListContacts) {
            Ok(VaultResponse::Contacts(list)) => {
                let prev_id = self
                    .selected_peer
                    .and_then(|idx| self.peers.get(idx))
                    .map(|p| p.id.clone());
                self.peers = list.into_iter().map(PeerItem::from_contact).collect();
                self.selected_peer = if let Some(id) = prev_id {
                    self.peers
                        .iter()
                        .position(|p| p.id == id)
                        .or_else(|| (!self.peers.is_empty()).then_some(0))
                } else {
                    (!self.peers.is_empty()).then_some(0)
                };
                self.messages_dirty = true;
            }
            Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
            Err(err) => self.status_error = Some(err.to_string()),
            _ => {}
        }
    }

    fn refresh_messages(&mut self, bridge: &ScreenBridge, intensity: f32) {
        self.messages_dirty = false;
        self.last_message_poll = Instant::now();
        let VaultUiState::Unlocked {
            signing_public: local_sig,
            ..
        } = self.vault_state
        else {
            return;
        };
        let Some(peer) = self.selected_peer.and_then(|i| self.peers.get(i)) else {
            self.messages.clear();
            return;
        };
        let conv_id = dm_conversation_id(&local_sig, &peer.signing_public);
        match bridge.vault_request(VaultRequest::ListMessages {
            conversation_id: conv_id,
            peer_id: Some(peer.id.clone()),
            peer: Some(peer.identity()),
            limit: 100,
        }) {
            Ok(VaultResponse::Messages(rows)) => {
                let existing_ids: Vec<[u8; 32]> = self.messages.iter().map(|m| m.msg_id).collect();
                self.messages = rows
                    .into_iter()
                    .map(|m| {
                        let is_new = !existing_ids.contains(&m.msg_id);
                        let spring = if is_new && !existing_ids.is_empty() && intensity > 0.0 {
                            Spring::from_to(0.0, 1.0)
                        } else {
                            Spring::settled(1.0)
                        };
                        BubbleItem {
                            msg_id: m.msg_id,
                            outgoing: m.outgoing,
                            body: m.body,
                            timestamp: format_timestamp(m.timestamp),
                            status: m.status,
                            spring,
                        }
                    })
                    .collect();
            }
            Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
            Err(err) => self.status_error = Some(err.to_string()),
            _ => {}
        }
    }

    fn clear_unlocked_state(&mut self) {
        self.peers.clear();
        self.selected_peer = None;
        self.messages.clear();
        self.messages_dirty = false;
        self.local_destination = None;
        zeroize_string(&mut self.draft);
        self.show_verification_code = false;
        self.show_add_peer = false;
        self.show_my_invite = false;
        self.add_peer_uri.clear();
        self.add_peer_nickname.clear();
        self.generated_invite = None;
    }

    fn render_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        time_secs: f64,
        intensity: f32,
        bridge: &ScreenBridge,
    ) {
        let is_unlocked = matches!(self.vault_state, VaultUiState::Unlocked { .. });
        let mut lock_clicked = false;

        egui::Panel::left("sidebar")
            .default_size(248.0)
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

                ui.add_space(14.0);
                if is_unlocked {
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - 6.0) * 0.5;
                        let add_btn = egui::Button::new(
                            egui::RichText::new(lang.text(TextKey::AddPeerButton))
                                .size(12.0)
                                .color(if self.show_add_peer {
                                    WARM_CREAM
                                } else {
                                    CHARCOAL_SLATE
                                }),
                        )
                        .fill(if self.show_add_peer {
                            MUTED_CLAY_OCHRE
                        } else {
                            CHALK_PEBBLE
                        })
                        .corner_radius(egui::CornerRadius::same(8))
                        .min_size(egui::vec2(half, 28.0));
                        if ui.add(add_btn).clicked() {
                            self.show_add_peer = !self.show_add_peer;
                            if self.show_add_peer {
                                self.show_my_invite = false;
                            }
                        }

                        let inv_btn = egui::Button::new(
                            egui::RichText::new(lang.text(TextKey::MyInviteButton))
                                .size(12.0)
                                .color(if self.show_my_invite {
                                    WARM_CREAM
                                } else {
                                    CHARCOAL_SLATE
                                }),
                        )
                        .fill(if self.show_my_invite {
                            MUTED_CLAY_OCHRE
                        } else {
                            CHALK_PEBBLE
                        })
                        .corner_radius(egui::CornerRadius::same(8))
                        .min_size(egui::vec2(half, 28.0));
                        if ui.add(inv_btn).clicked() {
                            self.show_my_invite = !self.show_my_invite;
                            if self.show_my_invite {
                                self.show_add_peer = false;
                            }
                        }
                    });
                    ui.add_space(8.0);
                    if let Some(ref dest) = self.local_destination {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("●").size(9.5).color(DESATURATED_SAGE));
                            ui.label(
                                egui::RichText::new(format!(
                                    "{}: {}",
                                    lang.text(TextKey::TunnelReadyPrefix),
                                    short_destination(dest)
                                ))
                                .size(11.0)
                                .color(CHARCOAL_SLATE),
                            );
                        });
                    } else {
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::TunnelWaitingStatus))
                                .size(11.0)
                                .color(DUSTY_UMBER),
                        );
                    }
                    ui.add_space(10.0);
                }

                ui.label(
                    egui::RichText::new(lang.text(TextKey::ContactsHeading))
                        .size(12.0)
                        .strong()
                        .color(DUSTY_UMBER),
                );
                ui.add_space(6.0);

                if !is_unlocked || self.peers.is_empty() {
                    if is_unlocked {
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::EmptyPeersHint))
                                .size(12.0)
                                .color(DUSTY_UMBER),
                        );
                    }
                } else {
                    for idx in 0..self.peers.len() {
                        let selected =
                            self.active_view == ActiveView::Chat && self.selected_peer == Some(idx);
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
                            if self.selected_peer != Some(idx) {
                                self.selected_peer = Some(idx);
                                self.show_verification_code = false;
                                self.messages_dirty = true;
                            }
                            self.active_view = ActiveView::Chat;
                        }
                        ui.add_space(6.0);
                    }
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    if is_unlocked {
                        let lock_btn = egui::Button::new(
                            egui::RichText::new(lang.text(TextKey::LockVaultButton))
                                .size(12.5)
                                .color(CHARCOAL_SLATE),
                        )
                        .fill(CHALK_PEBBLE)
                        .corner_radius(egui::CornerRadius::same(10))
                        .min_size(egui::vec2(ui.available_width(), 30.0));
                        if ui.add(lock_btn).clicked() {
                            lock_clicked = true;
                        }
                        ui.add_space(6.0);
                    }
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

        if lock_clicked {
            let _ = bridge.vault_request(VaultRequest::LockVault);
            self.clear_unlocked_state();
            self.status_error = None;
            self.vault_state = VaultUiState::Locked;
        }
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

    fn render_vault_setup_view(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        bridge: &ScreenBridge,
    ) {
        let mut submit = false;
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(28, 28)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(48.0);
                    egui::Frame::NONE
                        .fill(CHALK_PEBBLE)
                        .corner_radius(egui::CornerRadius::same(16))
                        .inner_margin(egui::Margin::symmetric(24, 22))
                        .show(ui, |ui| {
                            ui.set_max_width(400.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::VaultCreateTitle))
                                    .size(20.0)
                                    .strong()
                                    .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(12.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::PassphraseLabel))
                                    .size(12.5)
                                    .color(DUSTY_UMBER),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.passphrase_input)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::ConfirmPassphraseLabel))
                                    .size(12.5)
                                    .color(DUSTY_UMBER),
                            );
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.confirm_passphrase_input)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                submit = true;
                            }
                            ui.add_space(8.0);
                            ui.checkbox(&mut self.enable_totp, lang.text(TextKey::EnableTotpLabel));
                            if let Some(ref err) = self.status_error {
                                ui.add_space(8.0);
                                ui.label(
                                    egui::RichText::new(err).size(12.0).color(MUTED_TERRACOTTA),
                                );
                            }
                            ui.add_space(12.0);
                            let btn = egui::Button::new(
                                egui::RichText::new(lang.text(TextKey::CreateVaultButton))
                                    .size(14.0)
                                    .strong()
                                    .color(WARM_CREAM),
                            )
                            .fill(MUTED_CLAY_OCHRE)
                            .corner_radius(egui::CornerRadius::same(10))
                            .min_size(egui::vec2(ui.available_width(), 34.0));
                            if ui.add(btn).clicked() {
                                submit = true;
                            }
                        });
                });
            });

        if submit {
            if self.passphrase_input.is_empty() {
                self.status_error = Some("Passphrase cannot be empty.".to_owned());
                return;
            }
            if self.passphrase_input != self.confirm_passphrase_input {
                self.status_error = Some("Passphrases do not match.".to_owned());
                zeroize_string(&mut self.confirm_passphrase_input);
                return;
            }
            let passphrase = self.passphrase_input.as_bytes().to_vec();
            zeroize_string(&mut self.passphrase_input);
            zeroize_string(&mut self.confirm_passphrase_input);

            match bridge.vault_request(VaultRequest::CreateVault {
                passphrase,
                keyfile: None,
                enable_totp: self.enable_totp,
            }) {
                Ok(VaultResponse::VaultIdentity {
                    signing_public,
                    x25519_public,
                    totp_setup_secret,
                    ..
                }) => {
                    self.status_error = None;
                    if let Some(secret) = totp_setup_secret {
                        self.vault_state = VaultUiState::TotpBackup {
                            secret,
                            signing_public,
                            x25519_public,
                        };
                    } else {
                        self.vault_state = VaultUiState::Unlocked {
                            signing_public,
                            x25519_public,
                        };
                        self.refresh_contacts(bridge);
                    }
                }
                Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
                Err(err) => self.status_error = Some(err.to_string()),
                _ => self.status_error = Some("Unexpected vault response.".to_owned()),
            }
        }
    }

    fn render_vault_unlock_view(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        bridge: &ScreenBridge,
    ) {
        let mut submit = false;
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(28, 28)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(48.0);
                    egui::Frame::NONE
                        .fill(CHALK_PEBBLE)
                        .corner_radius(egui::CornerRadius::same(16))
                        .inner_margin(egui::Margin::symmetric(24, 22))
                        .show(ui, |ui| {
                            ui.set_max_width(400.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::VaultUnlockTitle))
                                    .size(20.0)
                                    .strong()
                                    .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(12.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::PassphraseLabel))
                                    .size(12.5)
                                    .color(DUSTY_UMBER),
                            );
                            let pw_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.passphrase_input)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            if pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submit = true;
                            }
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::TotpCodeLabel))
                                    .size(12.5)
                                    .color(DUSTY_UMBER),
                            );
                            let totp_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.totp_input)
                                    .desired_width(f32::INFINITY),
                            );
                            if totp_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submit = true;
                            }
                            if let Some(ref err) = self.status_error {
                                ui.add_space(8.0);
                                ui.label(
                                    egui::RichText::new(err).size(12.0).color(MUTED_TERRACOTTA),
                                );
                            }
                            ui.add_space(12.0);
                            let btn = egui::Button::new(
                                egui::RichText::new(lang.text(TextKey::UnlockVaultButton))
                                    .size(14.0)
                                    .strong()
                                    .color(WARM_CREAM),
                            )
                            .fill(MUTED_CLAY_OCHRE)
                            .corner_radius(egui::CornerRadius::same(10))
                            .min_size(egui::vec2(ui.available_width(), 34.0));
                            if ui.add(btn).clicked() {
                                submit = true;
                            }
                        });
                });
            });

        if submit {
            let trimmed_totp = self.totp_input.trim().to_owned();
            let totp_code = if trimmed_totp.is_empty() {
                None
            } else if trimmed_totp.len() == 6 && trimmed_totp.bytes().all(|b| b.is_ascii_digit()) {
                trimmed_totp.parse::<u32>().ok()
            } else {
                self.status_error = Some("Two-step code must be exactly 6 digits.".to_owned());
                zeroize_string(&mut self.totp_input);
                return;
            };
            let passphrase = self.passphrase_input.as_bytes().to_vec();
            zeroize_string(&mut self.passphrase_input);
            zeroize_string(&mut self.totp_input);

            match bridge.vault_request(VaultRequest::UnlockVault {
                passphrase,
                keyfile: None,
                totp_code,
                unix_secs: unix_now_secs(),
            }) {
                Ok(VaultResponse::VaultIdentity {
                    signing_public,
                    x25519_public,
                    ..
                }) => {
                    self.status_error = None;
                    self.vault_state = VaultUiState::Unlocked {
                        signing_public,
                        x25519_public,
                    };
                    self.refresh_contacts(bridge);
                    self.refresh_local_destination(bridge);
                }
                Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
                Err(err) => self.status_error = Some(err.to_string()),
                _ => self.status_error = Some("Unexpected vault response.".to_owned()),
            }
        }
    }

    fn render_totp_backup_view(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        bridge: &ScreenBridge,
    ) {
        let (secret, signing_public, x25519_public) = match self.vault_state {
            VaultUiState::TotpBackup {
                secret,
                signing_public,
                x25519_public,
            } => (secret, signing_public, x25519_public),
            _ => return,
        };
        let mut confirmed = false;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(OCHRE_STONE)
                    .inner_margin(egui::Margin::symmetric(28, 28)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(40.0);
                    egui::Frame::NONE
                        .fill(CHALK_PEBBLE)
                        .stroke(egui::Stroke::new(1.5, MUTED_CLAY_OCHRE))
                        .corner_radius(egui::CornerRadius::same(16))
                        .inner_margin(egui::Margin::symmetric(24, 22))
                        .show(ui, |ui| {
                            ui.set_max_width(480.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::TotpBackupTitle))
                                    .size(20.0)
                                    .strong()
                                    .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(lang.text(TextKey::TotpBackupBody))
                                    .size(13.0)
                                    .color(DUSTY_UMBER),
                            );
                            ui.add_space(12.0);
                            let mut b32 = encode_base32_grouped(&secret);
                            ui.label(
                                egui::RichText::new("Base32:")
                                    .size(11.5)
                                    .strong()
                                    .color(DUSTY_UMBER),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut b32)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(8.0);
                            let mut hex = encode_hex(&secret);
                            ui.label(
                                egui::RichText::new("Hex:")
                                    .size(11.5)
                                    .strong()
                                    .color(DUSTY_UMBER),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut hex)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(14.0);
                            let btn = egui::Button::new(
                                egui::RichText::new(lang.text(TextKey::TotpBackupConfirmButton))
                                    .size(14.0)
                                    .strong()
                                    .color(WARM_CREAM),
                            )
                            .fill(DESATURATED_SAGE)
                            .corner_radius(egui::CornerRadius::same(10))
                            .min_size(egui::vec2(ui.available_width(), 36.0));
                            if ui.add(btn).clicked() {
                                confirmed = true;
                            }
                        });
                });
            });

        if confirmed {
            if let VaultUiState::TotpBackup { ref mut secret, .. } = self.vault_state {
                securezero(secret);
            }
            self.vault_state = VaultUiState::Unlocked {
                signing_public,
                x25519_public,
            };
            self.refresh_contacts(bridge);
            self.refresh_local_destination(bridge);
        }
    }

    fn render_add_peer_panel(&mut self, ui: &mut egui::Ui, lang: Language, bridge: &ScreenBridge) {
        let mut save_clicked = false;
        egui::Frame::NONE
            .fill(CHALK_PEBBLE)
            .corner_radius(egui::CornerRadius::same(12))
            .inner_margin(egui::Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(lang.text(TextKey::AddPeerHeading))
                        .size(13.0)
                        .strong()
                        .color(CHARCOAL_SLATE),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.add_peer_uri)
                        .hint_text(lang.text(TextKey::InviteUriPlaceholder))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.add_peer_nickname)
                        .hint_text(lang.text(TextKey::NicknamePlaceholder))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                let btn = egui::Button::new(
                    egui::RichText::new(lang.text(TextKey::AddPeerConfirmButton))
                        .size(12.5)
                        .strong()
                        .color(WARM_CREAM),
                )
                .fill(MUTED_CLAY_OCHRE)
                .corner_radius(egui::CornerRadius::same(8));
                if ui.add(btn).clicked() {
                    save_clicked = true;
                }
            });

        if save_clicked {
            match FriendInvite::from_uri(self.add_peer_uri.trim()) {
                Ok(invite) => {
                    let nickname = if !self.add_peer_nickname.trim().is_empty() {
                        self.add_peer_nickname.trim().to_owned()
                    } else if let Some(hint) = invite.nickname_hint {
                        hint
                    } else {
                        short_destination(&invite.destination)
                    };
                    let contact = DecryptedContact {
                        id: contact_id_from_signing_key(&invite.signing_public),
                        nickname,
                        destination: invite.destination,
                        signing_public: invite.signing_public,
                        x25519_public: invite.x25519_public,
                        route_override: invite.route_override,
                        verified: false,
                        created_at: unix_now_secs() as i64,
                    };
                    match bridge.vault_request(VaultRequest::SaveContact(contact)) {
                        Ok(VaultResponse::Ok) => {
                            self.status_error = None;
                            self.add_peer_uri.clear();
                            self.add_peer_nickname.clear();
                            self.show_add_peer = false;
                            self.refresh_contacts(bridge);
                        }
                        Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
                        Err(err) => self.status_error = Some(err.to_string()),
                        _ => {}
                    }
                }
                Err(err) => self.status_error = Some(err.to_string()),
            }
        }
    }

    fn render_my_invite_panel(&mut self, ui: &mut egui::Ui, lang: Language, bridge: &ScreenBridge) {
        let mut gen_clicked = false;
        egui::Frame::NONE
            .fill(CHALK_PEBBLE)
            .corner_radius(egui::CornerRadius::same(12))
            .inner_margin(egui::Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(lang.text(TextKey::MyInviteHeading))
                        .size(13.0)
                        .strong()
                        .color(CHARCOAL_SLATE),
                );
                if let Some(ref dest) = self.local_destination {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {}",
                            lang.text(TextKey::TunnelReadyPrefix),
                            short_destination(dest)
                        ))
                        .size(11.5)
                        .color(DESATURATED_SAGE),
                    );
                }
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.my_destination)
                        .hint_text(lang.text(TextKey::LocalDestinationPlaceholder))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.my_nickname)
                        .hint_text(lang.text(TextKey::NicknamePlaceholder))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                let btn = egui::Button::new(
                    egui::RichText::new(lang.text(TextKey::GenerateInviteButton))
                        .size(12.5)
                        .strong()
                        .color(WARM_CREAM),
                )
                .fill(MUTED_CLAY_OCHRE)
                .corner_radius(egui::CornerRadius::same(8));
                if ui.add(btn).clicked() {
                    gen_clicked = true;
                }
                if let Some(ref mut uri) = self.generated_invite {
                    ui.add_space(6.0);
                    ui.add(
                        egui::TextEdit::singleline(uri)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                }
            });

        if gen_clicked {
            let destination = self.my_destination.trim().to_owned();
            let nickname_hint = {
                let t = self.my_nickname.trim();
                (!t.is_empty()).then(|| t.to_owned())
            };
            match bridge.vault_request(VaultRequest::SignInvite {
                destination,
                nickname_hint,
                route_override: None,
            }) {
                Ok(VaultResponse::SignedInviteUri(uri)) => {
                    self.status_error = None;
                    self.generated_invite = Some(uri);
                }
                Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
                Err(err) => self.status_error = Some(err.to_string()),
                _ => {}
            }
        }
    }

    fn render_chat_area(
        &mut self,
        ui: &mut egui::Ui,
        lang: Language,
        time_secs: f64,
        intensity: f32,
        bridge: &ScreenBridge,
    ) {
        let VaultUiState::Unlocked {
            signing_public: local_sig,
            x25519_public: local_x,
        } = self.vault_state
        else {
            return;
        };
        let local_id = PeerIdentity {
            signing_public: local_sig,
            x25519_public: local_x,
        };

        if self.show_add_peer || self.show_my_invite {
            egui::Panel::top("peertools")
                .show_separator_line(false)
                .frame(
                    egui::Frame::NONE
                        .fill(WEATHERED_SANDSTONE)
                        .inner_margin(egui::Margin::symmetric(18, 10)),
                )
                .show(ui, |ui| {
                    if self.show_add_peer {
                        self.render_add_peer_panel(ui, lang, bridge);
                    }
                    if self.show_my_invite {
                        self.render_my_invite_panel(ui, lang, bridge);
                    }
                });
        }

        let Some(selected_idx) = self.selected_peer.filter(|&i| i < self.peers.len()) else {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(OCHRE_STONE)
                        .inner_margin(egui::Margin::symmetric(28, 28)),
                )
                .show(ui, |ui| {
                    if let Some(ref err) = self.status_error {
                        ui.label(egui::RichText::new(err).size(12.5).color(MUTED_TERRACOTTA));
                        ui.add_space(12.0);
                    }
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            egui::RichText::new(lang.text(TextKey::EmptyChatHint))
                                .size(14.5)
                                .color(DUSTY_UMBER),
                        );
                    });
                });
            return;
        };

        let peer_name = self.peers[selected_idx].nickname.clone();
        let peer_dest = self.peers[selected_idx].destination_short.clone();
        let peer_identity = self.peers[selected_idx].identity();
        let peer_verified = self.peers[selected_idx].verified;
        let mut toggle_verified = false;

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
                                lang.text(TextKey::UnverifiedBadge),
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
                                egui::RichText::new(pairwise_emoji_fingerprint_string(
                                    &local_id,
                                    &peer_identity,
                                ))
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
                                egui::RichText::new(pairwise_safety_number(
                                    &local_id,
                                    &peer_identity,
                                ))
                                .size(12.0)
                                .monospace()
                                .color(CHARCOAL_SLATE),
                            );
                            ui.add_space(8.0);
                            let verify_label = if peer_verified {
                                lang.text(TextKey::MarkUnverifiedButton)
                            } else {
                                lang.text(TextKey::MarkVerifiedButton)
                            };
                            let verify_fill = if peer_verified {
                                MUTED_TERRACOTTA
                            } else {
                                DESATURATED_SAGE
                            };
                            let vbtn = egui::Button::new(
                                egui::RichText::new(verify_label)
                                    .size(12.0)
                                    .strong()
                                    .color(WARM_CREAM),
                            )
                            .fill(verify_fill)
                            .corner_radius(egui::CornerRadius::same(8));
                            if ui.add(vbtn).clicked() {
                                toggle_verified = true;
                            }
                        });
                }
            });

        if toggle_verified {
            let mut updated = self.peers[selected_idx].to_decrypted();
            updated.verified = !updated.verified;
            match bridge.vault_request(VaultRequest::SaveContact(updated)) {
                Ok(VaultResponse::Ok) => {
                    self.status_error = None;
                    self.peers[selected_idx].verified = !self.peers[selected_idx].verified;
                }
                Ok(VaultResponse::Error(err)) => self.status_error = Some(err),
                Err(err) => self.status_error = Some(err.to_string()),
                _ => {}
            }
        }

        let mut should_send = false;
        egui::Panel::bottom("composer")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(WEATHERED_SANDSTONE)
                    .inner_margin(egui::Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| {
                if let Some(ref err) = self.status_error {
                    ui.label(egui::RichText::new(err).size(11.5).color(MUTED_TERRACOTTA));
                    ui.add_space(4.0);
                }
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
            self.send_draft_message(bridge, local_sig, selected_idx, intensity);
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
                        for (idx, msg) in self.messages.iter().enumerate() {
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
                    });
            });
    }

    fn send_draft_message(
        &mut self,
        bridge: &ScreenBridge,
        local_signing_pk: [u8; 32],
        peer_idx: usize,
        intensity: f32,
    ) {
        let trimmed = self.draft.trim();
        if trimmed.is_empty() {
            return;
        }
        let plaintext = trimmed.as_bytes().to_vec();
        let peer = &self.peers[peer_idx];
        let conv_id = dm_conversation_id(&local_signing_pk, &peer.signing_public);
        let timestamp = unix_now_secs() as i64;

        let resp = bridge.vault_request(VaultRequest::SendDirectMessage {
            peer_id: peer.id.clone(),
            peer: peer.identity(),
            destination: peer.destination.clone(),
            route_override: peer.route_override.clone(),
            conversation_id: conv_id,
            timestamp,
            plaintext,
        });

        match resp {
            Ok(VaultResponse::MessageSaved { .. }) => {
                zeroize_string(&mut self.draft);
                self.status_error = None;
                if intensity > 0.0 {
                    self.send_spring = Spring::from_to(1.0, 0.0);
                }
                self.refresh_messages(bridge, intensity);
            }
            Ok(VaultResponse::Error(err)) => {
                self.status_error = Some(err);
            }
            Err(err) => {
                self.status_error = Some(err.to_string());
            }
            _ => {
                self.status_error = Some("Unexpected vault response.".to_owned());
            }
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

    #[test]
    fn base32_grouped_matches_rfc4648_vectors() {
        assert_eq!(encode_base32_grouped(b""), "");
        assert_eq!(encode_base32_grouped(b"f"), "MY");
        assert_eq!(encode_base32_grouped(b"foo"), "MZXW 6");
        assert_eq!(encode_base32_grouped(b"foobar"), "MZXW 6YTB OI");
        assert_eq!(
            short_destination("abcdefghijklmnopqrstuvwxyz.b32.i2p"),
            "abcd...wxyz.b32.i2p"
        );
    }
}
