use crate::ipc::links::Action as LinkAction;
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

// Riverbank palette: parchment, mist, evergreen and apricot.
pub const OCHRE_STONE: egui::Color32 = egui::Color32::from_rgb(0xfa, 0xf8, 0xf0);
pub const WEATHERED_SANDSTONE: egui::Color32 = egui::Color32::from_rgb(0xe4, 0xf1, 0xe9);
pub const CHALK_PEBBLE: egui::Color32 = egui::Color32::from_rgb(0xff, 0xff, 0xff);
pub const MUTED_CLAY_OCHRE: egui::Color32 = egui::Color32::from_rgb(0x12, 0x64, 0x5a);
pub const CLAY_OCHRE_WARM: egui::Color32 = egui::Color32::from_rgb(0x22, 0x78, 0x68);
pub const WARM_CREAM: egui::Color32 = egui::Color32::from_rgb(0xff, 0xfd, 0xf7);
pub const CHARCOAL_SLATE: egui::Color32 = egui::Color32::from_rgb(0x16, 0x39, 0x34);
pub const DUSTY_UMBER: egui::Color32 = egui::Color32::from_rgb(0x45, 0x67, 0x5f);
pub const DESATURATED_SAGE: egui::Color32 = egui::Color32::from_rgb(0x35, 0x62, 0x45);
pub const SAGE_SOFT: egui::Color32 = egui::Color32::from_rgb(0x42, 0x72, 0x56);
pub const MUTED_TERRACOTTA: egui::Color32 = egui::Color32::from_rgb(0xa4, 0x38, 0x31);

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

fn words(lang: Language, en: &'static str, es: &'static str, zh: &'static str) -> &'static str {
    match lang {
        Language::En => en,
        Language::Es => es,
        Language::Zh => zh,
    }
}

// A small illustrated riverbank. Draw at the actual panel size, including on HiDPI displays.
fn river(ui: &mut egui::Ui, height: f32, motion: f32) {
    use egui::{Color32 as C, Stroke, pos2, vec2};
    let w = ui.available_width();
    let (r, _) = ui.allocate_exact_size(vec2(w, height), egui::Sense::hover());
    let p = ui.painter_at(r);
    let t = ui.input(|i| i.time) as f32 * motion;
    let at = |x: f32, y: f32| pos2(r.left() + x * w, r.top() + y * height);
    let sun = C::from_rgb(255, 181, 92);
    let teal = C::from_rgb(29, 106, 99);
    let deep = C::from_rgb(22, 73, 71);
    p.rect_filled(r, 18.0, C::from_rgb(255, 234, 205));
    let center = at(0.66, 0.40 + 0.016 * (t * 0.7).sin());
    p.circle_filled(center, height * 0.32, C::from_rgb(255, 220, 170));
    p.circle_filled(center, height * 0.24, sun);
    for (x,y,rad,col) in [(0.12,1.46,1.2,C::from_rgb(144,195,161)),
        (0.87,1.39,1.06,C::from_rgb(107,180,157)),(0.25,1.34,0.92,teal)] {
        p.circle_filled(at(x,y), height * rad, col);
    }
    p.rect_filled(egui::Rect::from_min_max(at(0.0,0.61),r.max), 0.0, C::from_rgb(168,222,211));
    for i in 0..14 {
        let k = i as f32;
        let point = at(0.66 + 0.024 * (k * 2.1 + t).sin(), 0.63 + k * 0.027);
        let dx = vec2((0.15 - k * 0.009) * height, 0.0);
        p.line_segment([point-dx,point+dx],Stroke::new(2.1, C::from_rgb(255,242,192)));
    }
    for side in [0.0,1.0] {
        for j in 0..17 {
            let k = j as f32;
            let x = side + (1.0 - 2.0 * side) * k * 0.011;
            let a = at(x,1.04);
            let b = at(x + 0.04*(2.4*k).sin() + 0.009*(t+k).cos(),
                0.53 + k*0.025 + 0.13*(k*1.7).cos());
            p.line_segment([a,b], Stroke::new(4.0, if j%2==0 {deep} else {teal}));
            if j%4==0 { p.circle_filled(b,4.0,sun); }
        }
    }
    // A pair of bobbing birds with independent phases and occasional blinks.
    for (x,scale,d) in [(0.36,1.0,1.0),(0.48,0.72,-1.0)] {
        let u = height * scale;
        let c = at(x,0.73 + 0.016*(t*2.1+d).sin());
        let q = |a:f32,b:f32| c + vec2(d*a*u,b*u);
        p.line_segment([q(-0.15,0.09),q(0.12,0.09)],Stroke::new(2.0,teal));
        p.circle_filled(q(0.0,-0.01),0.093*u,WARM_CREAM);
        p.circle_filled(q(0.056,-0.1),0.068*u,deep);
        p.line_segment([q(0.116,-0.092),q(0.16,-0.084)],Stroke::new(u*0.035,sun));
        if (t+d).rem_euclid(4.0)>0.12 {
            p.circle_filled(q(0.084,-0.114),0.012*u,C::WHITE);
        }
        p.line_segment([q(-0.09,-0.037),q(-0.01,0.0)],Stroke::new(u*0.067,teal));
    }
}

// Some integrations deliver the key event without a corresponding paste event.
// Only read on a fresh user gesture, with a focused editor. Prefer native events.
#[cfg(any(target_os = "macos", test))]
fn paste_fallback(events: &mut Vec<egui::Event>, read: impl FnOnce() -> Option<String>) {
    if events.iter().any(|e| matches!(e, egui::Event::Paste(_))) { return; }
    let Some(slot) = events.iter_mut().find(|e| matches!(e,
        egui::Event::Key { key: egui::Key::V, pressed: true, repeat: false, modifiers, .. }
            if modifiers.command && !modifiers.alt && !modifiers.shift
    )) else { return; };
    if let Some(text) = read() {
        *slot = egui::Event::Paste(text);
    }
}

// Keep editing tied to the field that opened the menu. No background clipboard reads.
fn edit_menu(field: &egui::Response, lang: Language, secret: bool) {
    field.context_menu(|ui| {
        use egui::ViewportCommand;
        let mut action = None;
        if !secret {
            if ui.button(words(lang,"Cut","Cortar","剪切")).clicked() {
                action = Some(ViewportCommand::RequestCut);
            }
            if ui.button(words(lang,"Copy","Copiar","复制")).clicked() {
                action = Some(ViewportCommand::RequestCopy);
            }
        }
        if ui.button(words(lang,"Paste","Pegar","粘贴")).clicked() {
            action = Some(ViewportCommand::RequestPaste);
        }
        if let Some(cmd) = action {
            ui.close();
            field.request_focus();
            ui.ctx().send_viewport_cmd(cmd);
        }
    });
}

// Oort's signed links are ASCII with percent-encoded query values. Allow ample
// room for pasted formatting beyond the 4 KiB issued by the local vault.
const INVITE_INPUT_LIMIT: usize = 16_384;

fn join_invite_lines(input: &str) -> String {
    input.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn invitation_input(ui: &mut egui::Ui, lang: Language, value: &mut String) -> egui::Response {
    let response = egui::ScrollArea::vertical()
        .id_salt("friend_invitation_scroll")
        .max_height(82.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.add(egui::TextEdit::multiline(value)
                .id(egui::Id::new("friend_invitation_text"))
                .hint_text(lang.text(TextKey::InviteUriPlaceholder))
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                // A sentinel character prevents accepting a truncated prefix.
                .char_limit(INVITE_INPUT_LIMIT + 1))
        }).inner;
    edit_menu(&response, lang, false);
    let count = value.chars().count();
    ui.horizontal(|ui| {
        if count > INVITE_INPUT_LIMIT {
            ui.colored_label(MUTED_TERRACOTTA, words(lang,
                "Too long. Paste just the invitation link.",
                "Pega solo el enlace de invitación.", "请仅粘贴邀请链接。"));
        } else {
            ui.label(egui::RichText::new(format!("{count} / {INVITE_INPUT_LIMIT}"))
                .size(12.0).color(DUSTY_UMBER));
        }
        if count > 0 && ui.link(words(lang,"Clear","Borrar","清空")).clicked() {
            value.clear();
            response.request_focus();
        }
    });
    response
}

fn avatar(ui: &mut egui::Ui, name: &str) {
    let (r,_) = ui.allocate_exact_size(egui::vec2(32.0,32.0),egui::Sense::hover());
    let colors = [0xffd59d_u32, 0xb4ead5, 0xe3d7ff, 0xffcbbd];
    let [_,red,green,blue] = colors[name.bytes().fold(0usize,|a,b|a + b as usize)%4].to_be_bytes();
    ui.painter().circle_filled(r.center(),16.0,egui::Color32::from_rgb(red,green,blue));
    ui.painter().text(r.center(),egui::Align2::CENTER_CENTER,
        name.trim().chars().next().unwrap_or('•').to_uppercase().to_string(),
        egui::FontId::proportional(16.0),CHARCOAL_SLATE);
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
    link_review: Option<(String,bool)>,
    link_error: Option<String>,
    link_poll: Option<Instant>,
    waiting_for: Vec<[u8;32]>,
    profile_active: bool,
    remember_name: bool,
    focus_chat: bool,
    search: String,
    drafts: std::collections::HashMap<String,String>,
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
    contacts_dirty: bool,
    last_contact_poll: Instant,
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
    compact_invite: Option<String>,
    focus_invite: bool,
    copied_notice: Option<Instant>,
    tamper_banner: Option<String>,
    tamper_modal: Option<TamperModalState>,
}

impl Default for ChatUi {
    fn default() -> Self {
        Self {
            link_review: None, link_error: None, link_poll: None, waiting_for: Vec::new(),
            profile_active: false,
            remember_name: false,
            focus_chat: false,
            search: String::new(),
            drafts: Default::default(),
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
            contacts_dirty: false,
            last_contact_poll: Instant::now(),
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
            compact_invite: None,
            focus_invite: false,
            copied_notice: None,
            tamper_banner: None,
            tamper_modal: None,
        }
    }
}

impl ChatUi {
    pub fn can_open_link(&self) -> bool { self.link_review.is_none() }

    pub fn open_link(&mut self, uri: String) {
        self.link_error = None;
        self.link_review = Some((uri, false));
    }

    fn review_invite(&mut self, ui: &mut egui::Ui, bridge: &ScreenBridge) {
        let Some((uri, returning)) = self.link_review.clone() else { return; };
        let parsed = crate::ipc::links::parse(&uri);
        let mut decision = None;
        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(OCHRE_STONE).inner_margin(20))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(((ui.available_height()-390.0)*0.45).max(0.0));
                    ui.vertical_centered(|ui| {
                        egui::Frame::NONE.fill(CHALK_PEBBLE).corner_radius(24).inner_margin(24)
                            .show(ui, |ui| {
                                ui.set_max_width(380.0);
                                if let Ok(inv) = &parsed {
                                    let name = inv.nickname_hint.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("Someone");
                                    avatar(ui, name);
                                    ui.add_space(12.0);
                                    ui.heading(if returning { format!("{name} accepted your invitation") }
                                        else { format!("{name} wants to chat") });
                                    ui.add_space(10.0);
                                    ui.label(if returning { "Expecting this person? Confirm to save them and open your chat." }
                                        else { "Accept to save this friend and send them your name and Oort address. They’ll confirm on their end." });
                                    ui.add_space(10.0);
                                    ui.small("Names can be copied. Check the address with your friend.");
                                    ui.monospace(&inv.destination);
                                    ui.add_space(18.0);
                                    let label = if returning { "Confirm connection" } else { "Accept invitation" };
                                    if ui.add_sized([210.0,42.0], egui::Button::new(egui::RichText::new(label).color(WARM_CREAM))
                                        .fill(MUTED_CLAY_OCHRE)).clicked() { decision = Some(true); }
                                } else {
                                    ui.heading("This invitation didn’t open");
                                    ui.label("Ask your friend for a fresh link and try again.");
                                }
                                if let Some(err) = &self.link_error { ui.label(err.as_str()); }
                                if ui.button(if parsed.is_ok() { "Decline" } else { "Close" }).clicked() { decision = Some(false); }
                            });
                    });
                });
            });
        let Some(yes) = decision else { return; };
        if returning || yes {
            let action = if returning { LinkAction::Decide(uri,yes) } else { LinkAction::Accept(uri,self.my_nickname.clone()) };
            match bridge.vault_request(VaultRequest::Links(action)) {
                Ok(VaultResponse::Ok) => {}
                Ok(VaultResponse::Error(e)) => { self.link_error = Some(e); return; }
                _ => { self.link_error = Some("Couldn’t reach Oort. Try again.".into()); return; }
            }
        }
        self.link_review = None;
        self.link_error = None;
        self.link_poll = None;
        if yes && let Ok(inv) = parsed {
            if !returning { self.waiting_for.push(inv.signing_public); }
            self.add_peer_uri.clear();
            self.add_peer_nickname.clear();
            self.search.clear();
            self.refresh_contacts(bridge);
            if let Some(idx) = self.peers.iter().position(|p| p.signing_public == inv.signing_public) {
                self.switch_chat(idx);
            }
        }
        ui.ctx().request_repaint();
    }

    /// Installs the Ochre-Tinted Stone base visuals on the egui context.
    pub fn apply_theme(ctx: &egui::Context) {
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = OCHRE_STONE;
        visuals.window_fill = OCHRE_STONE;
        visuals.override_text_color = Some(CHARCOAL_SLATE);
        visuals.widgets.noninteractive.bg_fill = WEATHERED_SANDSTONE;
        visuals.widgets.inactive.bg_fill = CHALK_PEBBLE;
        visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(201,235,220);
        visuals.widgets.active.bg_fill = WEATHERED_SANDSTONE;

        visuals.selection.bg_fill = egui::Color32::from_rgb(255,198,112);
        visuals.selection.stroke = egui::Stroke::new(1.5, CHARCOAL_SLATE);
        ctx.set_visuals(visuals);
        #[cfg(target_os = "macos")]
        ctx.options_mut(|options| {
            // Allow modest trackpad movement and slower press/release gestures.
            options.input_options.max_click_dist = options.input_options.max_click_dist.max(10.0);
            options.input_options.max_click_duration = options.input_options.max_click_duration.max(0.95);
        });
    }

    /// Marks the active chat message list stale so it refreshes from the Vault on the next frame.
    pub fn mark_messages_dirty(&mut self) {
        self.contacts_dirty = true;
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
        #[cfg(target_os = "macos")]
        if !self.has_pending_tamper_modal() && ui.memory(|m| m.focused().is_some()) {
            // Do not enter AppKit while holding an egui input lock.
            let mut events = ui.input(|i| i.events.clone());
            let mut supplied = false;
            paste_fallback(&mut events, || {
                let text = arboard::Clipboard::new().and_then(|mut c| c.get_text()).ok()?;
                supplied = true;
                Some(text)
            });
            if supplied {
                ui.input_mut(|i| i.events = events);
            }
        }
        let intensity = f32::from(config.ui.animation_intensity) / 100.0;
        let (time_secs, dt) = ui.input(|i| (i.time, i.stable_dt));

        let mut springs_active = self.send_spring.step(dt, intensity);
        for msg in &mut self.messages {
            if msg.spring.step(dt, intensity) {
                springs_active = true;
            }
        }

        if matches!(self.vault_state, VaultUiState::Checking) {
            self.my_nickname = config.ui.display_name.clone();
            self.remember_name = !self.my_nickname.is_empty();
            self.sync_vault_status(bridge);
        }

        if matches!(self.vault_state, VaultUiState::Unlocked { .. })
            && self.local_destination.is_none()
            && self.last_status_poll.elapsed() >= Duration::from_secs(MESSAGE_POLL_SECS)
        {
            self.refresh_local_destination(bridge);
        }

        let lang = config.language;
        if !self.has_pending_tamper_modal() {
            if matches!(self.vault_state, VaultUiState::Unlocked { .. }) {
                if self.link_review.is_none() && self.link_poll.is_none_or(|p| p.elapsed() >= Duration::from_secs(3)) {
                    self.link_poll = Some(Instant::now());
                    if let Ok(VaultResponse::LinkStatus { request, waiting }) =
                        bridge.vault_request(VaultRequest::Links(LinkAction::Status)) {
                        self.waiting_for = waiting;
                        self.link_review = request.map(|uri| (uri,true));
                    }
                }
                if self.link_review.is_some() {
                    self.review_invite(ui,bridge);
                    return None;
                }
            } else if self.link_review.is_some() {
                egui::Panel::top("pending_link").show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Sign in or create your profile to review your invitation.");
                        if ui.button("Dismiss").clicked() { self.link_review = None; }
                    });
                });
            }
        }

        if matches!(self.vault_state, VaultUiState::Unlocked { .. }) {
            if self.contacts_dirty || (self.peers.is_empty() &&
                self.last_contact_poll.elapsed() >= Duration::from_secs(5)) {
                self.refresh_contacts(bridge);
            }
            self.render_sidebar(ui, lang, time_secs, intensity, bridge);
        }

        // Resolve the selected conversation after navigation, even at zero animation.
        if matches!(self.vault_state, VaultUiState::Unlocked { .. })
            && self.selected_peer.is_some()
            && (self.messages_dirty
                || self.last_message_poll.elapsed() >= Duration::from_secs(MESSAGE_POLL_SECS))
        {
            self.refresh_messages(bridge, intensity);
        }

        if let Some(reason) = self.tamper_banner.clone() {
            self.render_tamper_banner(ui, &reason);
        }

        match self.active_view {
            ActiveView::Chat => match self.vault_state {
                VaultUiState::Checking | VaultUiState::NeedsSetup => {
                    self.render_vault_setup_view(ui, lang, bridge, config, intensity);
                }
                VaultUiState::Locked => {
                    self.render_vault_unlock_view(ui, lang, bridge, config, intensity);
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
                if unlocked && let (Some(sig), Some(x)) = (signing_public, x25519_public) {
                    self.profile_active = true;
                    self.apply_local_destination(local_destination);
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
        self.contacts_dirty = false;
        self.last_contact_poll = Instant::now();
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

                } else {
                    (!self.peers.is_empty()).then_some(0)
                };
                if self.selected_peer.is_none() {
                    self.messages.clear();
                    zeroize_string(&mut self.draft);
                    self.show_verification_code = false;
                }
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
        self.link_review = None;
        self.link_error = None;
        self.link_poll = None;
        self.waiting_for.clear();
        for draft in self.drafts.values_mut() { zeroize_string(draft); }
        self.drafts.clear();
        self.search.clear();
        self.my_destination.clear();
        self.active_view = ActiveView::Chat;
        self.focus_chat = false;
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
        self.generated_invite = None; self.compact_invite = None; self.copied_notice = None;
        self.focus_invite = false;
    }

    fn friend_list(&mut self, ui: &mut egui::Ui, lang: Language) {
        let search_id = egui::Id::new("saved_friend_search");
        // Consume before TextEdit or the composer can handle Enter.
        let enter = ui.memory(|m| m.has_focus(search_id))
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
        let search = ui.add(egui::TextEdit::singleline(&mut self.search)
            .id(search_id)
            .hint_text(words(lang,"Search saved friends","Buscar en mis amigos","搜索已添加的好友"))
            .margin(egui::Margin::symmetric(10,7)).desired_width(f32::INFINITY));
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND,egui::Key::F)) {
            search.request_focus();
        }
        if search.gained_focus() { self.focus_chat = false; }
        let query = self.search.trim().to_lowercase();
        let matches: Vec<usize> = self.peers.iter().enumerate()
            .filter(|(_, p)| p.nickname.to_lowercase().contains(&query))
            .map(|(idx, _)| idx).collect();
        let mut open = if enter && matches.len() == 1 { Some(matches[0]) } else { None };
        ui.add_space(6.0);
        let h = (ui.available_height()-168.0).max(54.0);
        egui::ScrollArea::vertical().id_salt("saved_friends")
            .max_height(h).auto_shrink([false,false]).show(ui, |ui| {
                if matches.is_empty() {
                    let pasted = query.starts_with("oort://");
                    let label = if pasted {
                        words(lang,"Open invitation","Abrir invitación","打开邀请")
                    } else {
                        words(lang,"Add by invitation","Añadir por invitación","通过邀请添加")
                    };
                    let action = ui.add_sized([ui.available_width(), 36.0], egui::Button::new(label)
                        .fill(CHALK_PEBBLE).corner_radius(10));
                    if action.clicked() || (enter && !query.is_empty()) {
                        if pasted {
                            self.add_peer_uri = self.search.chars().take(INVITE_INPUT_LIMIT + 1).collect();
                            self.search.clear();
                        }
                        self.active_view = ActiveView::Chat;
                        self.show_my_invite = false;
                        self.show_add_peer = true;
                        self.focus_invite = true;
                        self.status_error = None;
                        ui.request_repaint();
                    }
                    ui.label(if self.peers.is_empty() {
                        words(lang,"No saved friends yet. Exchange invitations on both devices.",
                            "Intercambia invitaciones en ambos dispositivos.","请在两台设备上互相添加邀请。")
                    } else {
                        words(lang,"No saved friend matches. Check the name or use their invitation.",
                            "Sin resultados. Comprueba el nombre o usa la invitación.","没有匹配的好友，请检查昵称或使用邀请。")
                    });
                    if !query.is_empty() && ui.link(words(lang,"Clear search","Borrar búsqueda","清除搜索")).clicked() {
                        self.search.clear();
                    }
                }
                for idx in matches {
                    let peer = &self.peers[idx];
                    let selected = self.selected_peer == Some(idx) && self.active_view == ActiveView::Chat
                        && !self.show_add_peer && !self.show_my_invite;
                    let response = Self::friend_button(ui, peer, lang, selected);
                    if response.clicked() { open = Some(idx); }
                    ui.add_space(5.0);
                }
            });
        if let Some(idx) = open {
            self.switch_chat(idx);
            search.surrender_focus();
            self.search.clear();
            ui.request_repaint();
        }
    }

    fn friend_button(ui: &mut egui::Ui, peer: &PeerItem, lang: Language, selected: bool) -> egui::Response {
        // A single native egui button owns the entire row, including the nickname.
        // A stable contact ID keeps the press and release together across filtering.
        let fill = if selected { MUTED_CLAY_OCHRE } else { CHALK_PEBBLE };
        let ink = if selected { WARM_CREAM } else { CHARCOAL_SLATE };
        let badge = if peer.verified { TextKey::VerifiedBadge } else { TextKey::UnverifiedBadge };
        let title = format!("{}\n{}", peer.nickname, lang.text(badge));
        ui.push_id(("open_friend", &peer.id), |ui| {
            let width = ui.available_width();
            ui.add(egui::Button::new(egui::RichText::new(title).size(14.0).color(ink))
                .min_size(egui::vec2(width, 52.0)).fill(fill).corner_radius(12).wrap())
                .on_hover_cursor(egui::CursorIcon::PointingHand)
        }).inner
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
        let mut lock_clicked = !self.has_pending_tamper_modal() &&
            ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND,egui::Key::L));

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
                ui.horizontal(|ui| {
                    avatar(ui, &self.my_nickname);
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("Oort").size(21.0).strong());
                        let name = self.my_nickname.trim();
                        ui.label(egui::RichText::new(if name.is_empty() {lang.text(TextKey::Tagline)} else {name})
                            .size(13.0).color(DUSTY_UMBER));
                    });
                });
                ui.add_space(12.0);
                if is_unlocked {
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - ui.spacing().item_spacing.x) * 0.5;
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
                        .min_size(egui::vec2(half, 36.0));
                        if ui.add(add_btn).clicked() {
                            self.active_view = ActiveView::Chat;
                            self.show_add_peer = !self.show_add_peer;
                            self.focus_invite = self.show_add_peer;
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
                        .min_size(egui::vec2(half, 36.0));
                        if ui.add(inv_btn).clicked() {
                            self.active_view = ActiveView::Chat;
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

                self.friend_list(ui, lang);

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

                ui.label(words(lang, "Emergency deletion covers the original account and settings only. Named accounts are excluded.",
                    "El borrado solo afecta a la cuenta original y los ajustes.", "紧急删除仅适用于原始账号和设置。"));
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

    fn change_auth_mode(&mut self, signup: bool) {
        if self.profile_active { return; }
        zeroize_string(&mut self.passphrase_input);
        zeroize_string(&mut self.confirm_passphrase_input);
        zeroize_string(&mut self.totp_input);
        self.enable_totp = false;
        self.status_error = None;
        self.my_nickname.clear();
        self.remember_name = false;
        self.vault_state = if signup { VaultUiState::NeedsSetup } else { VaultUiState::Locked };
    }

    fn choose_profile(&mut self, bridge: &ScreenBridge, signup: bool) -> bool {
        if self.profile_active { return !signup; }
        let result = bridge.vault_request(VaultRequest::SelectProfile {
            username: self.my_nickname.trim().to_owned(),
            signup,
        });
        self.status_error = match result {
            Ok(VaultResponse::Ok) => None,
            Ok(VaultResponse::Error(e)) => Some(e),
            _ => Some("Oort lost contact with local storage. Quit and reopen the app.".into()),
        };
        self.status_error.is_none()
    }

    fn welcome(&mut self, ui: &mut egui::Ui, lang: Language, setup: bool, motion: f32) -> bool {
        let mut switch = false;
        let mut submit = false;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(OCHRE_STONE).inner_margin(16))
            .show(ui, |ui| {
                let width = (ui.available_width() - 48.0).min(410.0);
                let gap = ((ui.available_height() - if setup { 606.0 } else { 545.0 }) * 0.5).max(0.0);
                egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui, |ui| {
                    ui.add_space(gap);
                    ui.vertical_centered(|ui| {
                        egui::Frame::NONE.fill(CHALK_PEBBLE).corner_radius(24).inner_margin(22)
                            .show(ui, |ui| {
                                ui.set_width(width);
                                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                    let signup = words(lang, "Sign up", "Registrarse", "注册");
                                    let login = words(lang, "Log in", "Iniciar sesión", "登录");
                                    if !self.profile_active {
                                        ui.horizontal(|ui| {
                                            let half = (ui.available_width() - ui.spacing().item_spacing.x) * 0.5;
                                            for (mode, label) in [(false, login), (true, signup)] {
                                                let active = setup == mode;
                                                let ink = if active { WARM_CREAM } else { MUTED_CLAY_OCHRE };
                                                let fill = if active { MUTED_CLAY_OCHRE } else { WEATHERED_SANDSTONE };
                                                let button = egui::Button::new(egui::RichText::new(label)
                                                    .strong().size(15.0).color(ink))
                                                    .fill(fill).corner_radius(16)
                                                    .min_size(egui::vec2(half, 36.0));
                                                if ui.add(button).clicked() && !active {
                                                    switch = true;
                                                }
                                            }
                                        });
                                        ui.add_space(6.0);
                                    }
                                    if ui.available_width() > 300.0 && ui.ctx().content_rect().height() > 575.0 {
                                        river(ui, 78.0, motion);
                                    }
                                    ui.add_space(5.0);
                                    let title = if setup {
                                        words(lang,"Join Oort","Únete a Oort","加入 Oort")
                                    } else { lang.text(TextKey::VaultUnlockTitle) };
                                    ui.label(egui::RichText::new(title).size(25.0).strong());
                                    if self.profile_active {
                                        ui.label(words(lang,"Unlock this session. Reopen Oort to switch accounts.",
                                            "Vuelve a abrir Oort para cambiar de cuenta.","重新打开 Oort 可切换账号。"));
                                    } else {
                                        let hint = if setup {
                                            words(lang,"Create a separate account on this device. Your username will appear in invitations.",
                                                "Crea una cuenta local. Tu nombre aparecerá en las invitaciones.","创建独立的本地账号。用户名会出现在邀请中。")
                                        } else {
                                            words(lang,"Used Oort before usernames? Leave the username blank to open your original chats.",
                                                "Si usabas Oort sin nombre, deja el usuario vacío.","旧版账号请留空用户名。")
                                        };
                                        ui.label(egui::RichText::new(hint).color(DUSTY_UMBER));
                                        ui.add_space(5.0);
                                        ui.label(words(lang,"Username","Usuario","用户名"));
                                        let name = ui.add(egui::TextEdit::singleline(&mut self.my_nickname)
                                            .hint_text(if setup { words(lang,"Pick a username","Elige un nombre","选择用户名") }
                                                else { words(lang,"Your username","Tu usuario","用户名") })
                                            .char_limit(32).desired_width(f32::INFINITY));
                                        edit_menu(&name, lang, false);
                                        ui.checkbox(&mut self.remember_name,words(lang,
                                            "Remember username on this device (unencrypted)",
                                            "Guardar usuario sin cifrar en este dispositivo","在本机以明文记住用户名"));
                                    }
                                    ui.add_space(5.0);
                                    ui.label(lang.text(TextKey::PassphraseLabel));
                                    let pw = ui.add(egui::TextEdit::singleline(&mut self.passphrase_input)
                                        .password(true).desired_width(f32::INFINITY));
                                    edit_menu(&pw, lang, true);
                                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    if setup {
                                        ui.label(lang.text(TextKey::ConfirmPassphraseLabel));
                                        let confirm = ui.add(egui::TextEdit::singleline(&mut self.confirm_passphrase_input)
                                            .password(true).desired_width(f32::INFINITY));
                                        edit_menu(&confirm, lang, true);
                                        if pw.lost_focus() && enter { confirm.request_focus(); }
                                        submit = confirm.lost_focus() && enter;
                                        ui.label(egui::RichText::new(words(lang,
                                            "Keep this somewhere safe. Oort can’t reset it.",
                                            "Guárdala bien. Oort no puede restablecerla.","请妥善保管，Oort 无法重置口令。")).color(DUSTY_UMBER));
                                        ui.checkbox(&mut self.enable_totp,lang.text(TextKey::EnableTotpLabel));
                                    } else {
                                        ui.label(lang.text(TextKey::TotpCodeLabel));
                                        let code = ui.add(egui::TextEdit::singleline(&mut self.totp_input)
                                            .char_limit(6).desired_width(f32::INFINITY));
                                        edit_menu(&code, lang, true);
                                        submit = (pw.lost_focus() || code.lost_focus()) && enter;
                                    }
                                    if let Some(err) = &self.status_error {
                                        ui.colored_label(MUTED_TERRACOTTA,err.as_str());
                                    }
                                    ui.add_space(9.0);
                                    let label = if setup { words(lang,"Create account","Crear cuenta","创建账号") } else { login };
                                    if ui.add(egui::Button::new(egui::RichText::new(label)
                                        .size(16.0).strong().color(WARM_CREAM))
                                        .fill(MUTED_CLAY_OCHRE).corner_radius(20)
                                        .min_size(egui::vec2(width,42.0))).clicked() { submit = true; }
                                });
                            });
                    });
                });
            });
        if switch {
            self.change_auth_mode(!setup);
            return false;
        }
        if submit && self.passphrase_input.is_empty() {
            self.status_error = Some(words(lang,"Enter a passphrase.","Escribe una contraseña.","请输入口令。").into());
            return false;
        }
        if submit && setup && self.my_nickname.trim().is_empty() {
            self.status_error = Some(words(lang,"Choose a username first.","Elige un apodo.","请先输入昵称。").to_owned());
            return false;
        }
        submit
    }

    fn remember_profile(&mut self, config: &mut Config) {
        if self.profile_active { return; }
        self.profile_active = true;
        self.my_nickname = self.my_nickname.trim().to_owned();
        let name = if self.remember_name { self.my_nickname.clone() } else { String::new() };
        if config.ui.display_name != name {
            config.ui.display_name = name;
            if !Config::config_path().is_some_and(|path| config.save_to_path(&path).is_ok()) {
                self.status_error = Some(words(config.language,"Couldn’t save your name preference.",
                    "No se pudo guardar la preferencia.","未能保存昵称偏好。").to_owned());
            }
        }
    }

    fn switch_chat(&mut self, idx: usize) {
        if self.selected_peer != Some(idx) {
            if let Some(old) = self.selected_peer.and_then(|i| self.peers.get(i)) {
                self.drafts.insert(old.id.clone(),std::mem::take(&mut self.draft));
            }
            self.draft = self.drafts.remove(&self.peers[idx].id).unwrap_or_default();
            self.selected_peer = Some(idx);
            self.messages.clear();
            self.messages_dirty = true;
            self.show_verification_code = false;
            self.status_error = None;
        }
        self.active_view = ActiveView::Chat;
        self.show_add_peer = false;
        self.show_my_invite = false;
        self.focus_chat = true;
        self.messages_dirty = true;
    }

    fn render_vault_setup_view(&mut self, ui: &mut egui::Ui, lang: Language, bridge: &ScreenBridge, config: &mut Config, motion:f32) {
        if self.welcome(ui,lang,true,motion) {

            if self.passphrase_input != self.confirm_passphrase_input {
                self.status_error = Some("Passphrases do not match.".to_owned());
                zeroize_string(&mut self.confirm_passphrase_input);
                return;
            }
            if !self.choose_profile(bridge, true) { return; }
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
                    self.remember_profile(config);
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

    fn render_vault_unlock_view(&mut self, ui: &mut egui::Ui, lang: Language, bridge: &ScreenBridge, config: &mut Config, motion:f32) {
        if self.welcome(ui,lang,false,motion) {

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
            if !self.choose_profile(bridge, false) { return; }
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
                    self.remember_profile(config);
                    self.vault_state = VaultUiState::Unlocked {
                        signing_public,
                        x25519_public,
                    };
                    self.refresh_contacts(bridge);
                    self.refresh_local_destination(bridge);
                }
                Ok(VaultResponse::Error(err)) => self.status_error = Some(match err.as_str() {
                    "invalid passphrase or keyfile" => "That passphrase didn’t work. Check the account and try again.".into(),
                    "invalid offline TOTP code" => "Enter the current six-digit code for this account.".into(),
                    _ => err,
                }),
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
                ui.label(words(lang, "Paste a friend’s link to review it. They’ll confirm in Oort.",
                    "Pega el enlace para revisarlo. Tu amigo confirmará en Oort.",
                    "粘贴邀请链接进行查看。好友将在 Oort 中确认。"));
                ui.add_space(6.0);
                let id = egui::Id::new("friend_invitation_text");
                if std::mem::take(&mut self.focus_invite) {
                    ui.memory_mut(|m| m.request_focus(id));
                }
                let field = invitation_input(ui, lang, &mut self.add_peer_uri);
                if field.changed() { self.status_error = None; }
                if ui.add_sized([174.0, 34.0], egui::Button::new(
                    words(lang,"Paste invitation","Pegar invitación","粘贴邀请"))).clicked() {
                    field.request_focus();
                    #[cfg(target_os = "macos")]
                    {
                        // Explicit action only. This does not depend on focus surviving
                        // a context menu, or on a queued viewport paste event.
                        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                            Ok(text) if text.trim().starts_with("oort://") => {
                                self.add_peer_uri = text.chars().take(INVITE_INPUT_LIMIT + 1).collect();
                                self.status_error = None;
                            }
                            Ok(_) => self.status_error = Some(words(lang,
                                "Copy an Oort invitation first.", "Copia una invitación de Oort.", "请先复制 Oort 邀请。").into()),
                            Err(_) => self.status_error = Some(words(lang,
                                "Clipboard unavailable. Click inside the box and press ⌘V.",
                                "Haz clic en el campo y pulsa ⌘V.", "请点击输入框并按 ⌘V。").into()),
                        }
                    }
                    #[cfg(not(target_os = "macos"))]
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
                ui.add_space(4.0);
                let modern = self.add_peer_uri.trim().starts_with("oort://i/");
                if !modern {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut self.add_peer_nickname)
                        .hint_text(lang.text(TextKey::NicknamePlaceholder))
                        .desired_width(f32::INFINITY),
                );
                edit_menu(&field, lang, false);
                }
                ui.add_space(6.0);
                let btn = egui::Button::new(
                    egui::RichText::new(if modern { "Review invitation" } else { lang.text(TextKey::AddPeerConfirmButton) })
                        .size(12.5)
                        .strong()
                        .color(WARM_CREAM),
                )
                .fill(MUTED_CLAY_OCHRE)
                .corner_radius(egui::CornerRadius::same(8));
                let ready = self.add_peer_uri.chars().count() <= INVITE_INPUT_LIMIT
                    && !self.add_peer_uri.trim().is_empty();
                if ui.add_enabled(ready, btn.min_size(egui::vec2(140.0, 36.0))).clicked() {
                    save_clicked = true;
                }
            });

        if save_clicked {
            let uri = join_invite_lines(&self.add_peer_uri);
            if uri.starts_with("oort://i/") {
                self.open_link(uri);
                ui.ctx().request_repaint();
                return;
            }
            match FriendInvite::from_uri(&join_invite_lines(&self.add_peer_uri)) {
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
                    let saved_id = contact.id.clone();
                    match bridge.vault_request(VaultRequest::SaveContact(contact)) {
                        Ok(VaultResponse::Ok) => {
                            self.status_error = None;
                            self.add_peer_uri.clear();
                            self.add_peer_nickname.clear();
                            self.show_add_peer = false;
                            self.refresh_contacts(bridge);
                            self.search.clear();
                            if let Some(idx) = self.peers.iter().position(|p| p.id == saved_id) {
                                self.switch_chat(idx);
                            }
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
                if ui.add(
                    egui::TextEdit::singleline(&mut self.my_destination)
                        .hint_text(lang.text(TextKey::LocalDestinationPlaceholder))
                        .desired_width(f32::INFINITY),
                ).changed() { self.generated_invite = None; self.compact_invite = None; self.copied_notice = None; }
                ui.add_space(4.0);
                if ui.add(
                    egui::TextEdit::singleline(&mut self.my_nickname)
                        .hint_text(lang.text(TextKey::NicknamePlaceholder))
                        .desired_width(f32::INFINITY),
                ).changed() { self.generated_invite = None; self.compact_invite = None; self.copied_notice = None; }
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
                if let Some(uri) = &self.generated_invite {
                    ui.add_space(6.0);
                    ui.label("Send this link privately. When your friend accepts, confirm here in Oort.");
                    let mut short = self.compact_invite.as_deref().unwrap_or(uri);
                    ui.horizontal_wrapped(|ui| {
                        if ui.add_sized([150.0, 36.0], egui::Button::new(
                            words(lang,"Copy invitation","Copiar enlace","复制邀请"))).clicked() {
                            ui.ctx().copy_text(short.to_owned());
                            self.copied_notice = Some(Instant::now());
                        }
                        if self.compact_invite.is_some() && ui.add_sized([160.0, 36.0],
                            egui::Button::new(words(lang,"Copy for older Oort","Para Oort anterior","复制旧版链接"))).clicked() {
                            ui.ctx().copy_text(uri.clone());
                            self.copied_notice = Some(Instant::now());
                        }
                    });
                    if self.copied_notice.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                        ui.label(words(lang,"Copied","Copiado","已复制"));
                    }
                    ui.add(egui::TextEdit::singleline(&mut short)
                        .font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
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
                    self.compact_invite = FriendInvite::from_uri(&uri)
                        .and_then(|invite| invite.compact_uri()).ok();
                    self.copied_notice = None;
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
            // Give the editor its own surface. Don't leave chat controls competing
            // for focus or overlapping the buttons on short, scaled windows.
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(OCHRE_STONE).inner_margin(16))
                .show(ui, |ui| {
                    let adding = self.show_add_peer;
                    if ui.add_sized([120.0, 34.0], egui::Button::new(
                        words(lang,"Back to chats","Volver al chat","返回聊天"))).clicked()
                        || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        self.show_add_peer = false;
                        self.show_my_invite = false;
                        self.status_error = None;
                        return;
                    }
                    ui.add_space(10.0);
                    egui::ScrollArea::vertical().id_salt(("invite_tools",adding))
                        .show(ui, |ui| {
                            ui.push_id(("invite_form",adding), |ui| {
                                if adding {
                                    self.render_add_peer_panel(ui, lang, bridge);
                                } else {
                                    self.render_my_invite_panel(ui, lang, bridge);
                                }
                                if let Some(err) = &self.status_error {
                                    ui.colored_label(MUTED_TERRACOTTA, err.as_str());
                                }
                            });
                        });
                });
            return;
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
                    if !self.show_add_peer && !self.show_my_invite {
                        let gap = ((ui.available_height()-300.0)*0.5).max(0.0);
                        ui.add_space(gap);
                        ui.vertical_centered(|ui| {
                            let width = ui.available_width().min(468.0);
                            ui.set_max_width(width);
                            river(ui, (width*0.36).min(158.0), intensity);
                            ui.add_space(15.0);
                            ui.label(egui::RichText::new(words(lang,"Who’s on your mind?","¿En quién piensas?","想和谁聊天？")).size(24.0).strong());
                            ui.label(lang.text(TextKey::EmptyChatHint));
                            ui.add_space(9.0);
                            if ui.button(lang.text(TextKey::MyInviteButton)).clicked() { self.show_my_invite = true; }
                            if ui.link(lang.text(TextKey::AddPeerHeading)).clicked() { self.show_add_peer = true; self.focus_invite = true; }
                        });
                    }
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
                    avatar(ui,&peer_name);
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

        if self.waiting_for.contains(&self.peers[selected_idx].signing_public) {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(64.0);
                    ui.heading("Waiting for your friend to confirm");
                    ui.label("Keep Oort and i2pd running on both Macs. Oort will retry for up to 24 hours.");
                    ui.label("If you’re still waiting tomorrow, open the invitation again.");
                });
            });
            return;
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
                    let input_width = (ui.available_width() - 96.0 - ui.spacing().item_spacing.x).max(100.0);
                    let peer_id = self.peers[selected_idx].id.clone();
                    let (response, pressed) = self.composer(ui, lang, &peer_id, input_width);
                    should_send = pressed;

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
                    .min_size(egui::vec2(90.0, 38.0));

                    let ready = !self.draft.trim().is_empty() && !self.has_pending_tamper_modal();
                    if ui.add_enabled(ready,send_btn).clicked() {
                        should_send = true;
                        response.request_focus();
                    }
                    should_send &= ready;
                });
                ui.label(egui::RichText::new(words(lang,
                    "Enter to send   ·   Shift + Enter for a new line",
                    "Enter para enviar   ·   Mayús + Enter para otra línea",
                    "回车发送   ·   Shift + 回车换行")).size(11.5).color(DUSTY_UMBER));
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
                    .id_salt(("history",&self.peers[selected_idx].id))
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.messages.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(16.0);
                                ui.label(egui::RichText::new(words(lang,
                                    "A little hello goes a long way.","Un saludo es un buen comienzo.","先打个招呼吧。")).color(DUSTY_UMBER));
                            });
                        }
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
                                            let label = egui::Label::new(egui::RichText::new(&msg.body)
                                                .size(15.5).color(body_color)).selectable(true).wrap();
                                            ui.add(label).context_menu(|ui| {
                                                if ui.button(words(lang,"Copy message","Copiar mensaje","复制消息")).clicked() {
                                                    ui.ctx().copy_text(msg.body.clone());
                                                    ui.close();
                                                }
                                            });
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

    fn composer(&mut self, ui: &mut egui::Ui, lang: Language, peer_id: &str, input_width: f32) -> (egui::Response, bool) {
        let id = ui.make_persistent_id(("draft", peer_id));
        if self.focus_chat {
            ui.memory_mut(|m| m.request_focus(id));
            self.focus_chat = false;
        }
        let mut should_send = false;
        if ui.memory(|m| m.has_focus(id)) && !self.has_pending_tamper_modal() {
            should_send = ui.input_mut(|i| {
                !i.modifiers.shift && !i.modifiers.alt &&
                    (i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter)
                    || i.consume_key(egui::Modifiers::NONE, egui::Key::Enter))
            });
        }
        let response = egui::ScrollArea::vertical().id_salt(("compose",peer_id)).max_height(112.0)
            .auto_shrink([false,true]).max_width(input_width)
            .show(ui, |ui| {
                ui.add(egui::TextEdit::multiline(&mut self.draft).id(id)
                    .desired_rows(1).desired_width((input_width-30.0).max(70.0))
                    .hint_text(lang.text(TextKey::MessagePlaceholder))
                    .margin(egui::Margin::symmetric(12,9)))
            }).inner;

        edit_menu(&response, lang, false);
        (response, should_send)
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
    fn signup_is_available_from_login_and_does_not_reuse_credentials() {
        let mut app = ChatUi::default();
        app.vault_state = VaultUiState::Locked;
        app.passphrase_input = "old".into();
        app.totp_input = "123456".into();
        app.change_auth_mode(true);
        assert!(matches!(app.vault_state, VaultUiState::NeedsSetup));
        assert!(app.passphrase_input.is_empty() && app.totp_input.is_empty());
        app.confirm_passphrase_input = "new".into();
        app.change_auth_mode(false);
        assert!(matches!(app.vault_state, VaultUiState::Locked));
        assert!(app.confirm_passphrase_input.is_empty());
    }

    #[test]
    fn command_paste_fallback_fires_once_and_respects_native_events() {
        use egui::{Event, Key, Modifiers};
        let key = Event::Key { key: Key::V, physical_key: None, pressed: true,
            repeat: false, modifiers: Modifiers::COMMAND };
        let mut events = vec![key.clone()];
        paste_fallback(&mut events, || Some("hello".into()));
        assert!(matches!(events.as_slice(), [Event::Paste(s)] if s == "hello"));
        events.push(key);
        paste_fallback(&mut events, || panic!("duplicate paste"));
        paste_fallback(&mut Vec::new(), || panic!("background read"));
    }

    #[test]
    fn packed_address_and_legacy_links_identify_the_same_friend() {
        use crate::vault::{test_schnorr_public_key, test_schnorr_sign};
        use crate::sync::invite_signing_transcript;
        let seed = [17; 32];
        let pk = test_schnorr_public_key(&seed);
        let peer = [18; 32];
        let dest = format!("{}.b32.i2p", "a".repeat(52));
        let data = invite_signing_transcript(&dest, &pk, &peer, None, None);
        let invite = FriendInvite::new_signed(dest, pk, peer, None, None,
            test_schnorr_sign(&seed, &data)).unwrap();
        let old = invite.to_uri().unwrap();
        let short = invite.compact_uri().unwrap();
        assert_eq!((short.len(), old.len()), (228, 336));
        assert_eq!(FriendInvite::from_uri(&short).unwrap(), FriendInvite::from_uri(&old).unwrap());
        assert!(FriendInvite::from_uri(&short[..short.len()-1]).is_err());
        let mut changed = short.clone();
        changed.replace_range(32..33, "B");
        assert!(FriendInvite::from_uri(&changed).is_err());
    }

    #[test]
    fn invitation_editor_preserves_long_wrapped_signed_links() {
        use crate::vault::{test_schnorr_public_key, test_schnorr_sign};
        use crate::sync::invite_signing_transcript;
        let seed = [17; 32];
        let pk = test_schnorr_public_key(&seed);
        let peer = [18; 32];
        let dest = "friendnode.b32.i2p";
        let nick = "春".repeat(85);
        let data = invite_signing_transcript(dest, &pk, &peer, Some(&nick), None);
        let invite = FriendInvite::new_signed(dest.into(), pk, peer, Some(nick), None,
            test_schnorr_sign(&seed, &data)).unwrap();
        let link = invite.to_uri().unwrap();
        assert!(link.len() > 1024);
        let wrapped = link.as_bytes().chunks(72)
            .map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>().join("\r\n  ");
        let ctx = egui::Context::default();
        let mut field = String::new();
        let mut paste = |text: &str| {
            field.clear();
            let input = egui::RawInput {
                events: vec![egui::Event::Paste(text.into())],
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui.set_max_width(320.0);
                ui.memory_mut(|m| m.request_focus(egui::Id::new("friend_invitation_text")));
                invitation_input(ui, Language::En, &mut field);
            });
            output.textures_delta.clear();
            field.clone()
        };
        let normalized = join_invite_lines(&paste(&wrapped));
        assert_eq!(normalized, link);
        assert_eq!(FriendInvite::from_uri(&normalized).unwrap(), invite);
        let short = invite.compact_uri().unwrap();
        assert!(short.len() < link.len());
        assert_eq!(FriendInvite::from_uri(&paste(&short)).unwrap(), invite);
        let long = "a".repeat(INVITE_INPUT_LIMIT);
        assert_eq!(paste(&long), long);
        assert!(paste(&"x".repeat(INVITE_INPUT_LIMIT + 50)).len() > INVITE_INPUT_LIMIT);
    }

    #[test]
    fn composer_handles_selection_clipboard_newlines_and_send() {
        use egui::{Event, Key, Modifiers};
        let ctx = egui::Context::default();
        let mut chat = ChatUi::default();
        chat.focus_chat = true;
        let key = |key, modifiers| Event::Key {
            key, physical_key: None, pressed: true, repeat: false, modifiers,
        };
        let mut frame = |mut events: Vec<Event>, modifiers| {
            let mut send = false;
            events.insert(0, Event::ModifiersChanged(modifiers));
            let input = egui::RawInput { events, ..Default::default() };
            let mut output = ctx.run_ui(input, |ui| {
                send |= chat.composer(ui, Language::En, "fern", 360.0).1;
            });
            // Headless test: no renderer to consume font atlas uploads.
            output.textures_delta.clear();
            (chat.draft.clone(), send, output.platform_output.commands)
        };
        frame(vec![], Modifiers::NONE);
        frame(vec![Event::Paste("first".into())], Modifiers::NONE);
        let select = || key(Key::A, Modifiers::COMMAND);
        let (text, _, commands) = frame(vec![select(), Event::Copy], Modifiers::COMMAND);
        assert_eq!(text, "first");
        assert!(commands.iter().any(|c| matches!(c, egui::OutputCommand::CopyText(t) if t == "first")));
        let (text, _, _) = frame(vec![Event::Paste("Hello".into())], Modifiers::NONE);
        assert_eq!(text, "Hello");
        let (text, send, _) = frame(vec![key(Key::Enter, Modifiers::SHIFT)], Modifiers::SHIFT);
        assert!(!send);
        assert_eq!(text, "Hello\n");
        let (text, send, _) = frame(vec![key(Key::Enter, Modifiers::NONE)], Modifiers::NONE);
        assert!(send);
        assert_eq!(text, "Hello\n");
    }

    fn friend_frame(chat: &mut ChatUi, ctx: &egui::Context, events: Vec<egui::Event>, focus: bool) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(224.0,600.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            if focus {
                ui.memory_mut(|m| m.request_focus(egui::Id::new("saved_friend_search")));
            }
            chat.friend_list(ui, Language::En);
        });
        output.textures_delta.clear();
    }

    fn saved_friend(name: &str) -> PeerItem {
        PeerItem {
            id: name.into(), nickname: name.into(), destination: String::new(),
            destination_short: String::new(), signing_public: [0;32], x25519_public: [0;32],
            route_override: None, verified: false, created_at: 0,
        }
    }

    #[test]
    fn click_friend_name_or_row_edge_opens_chat_from_invites() {
        for x in [112.0, 18.0, 199.0] {
            let ctx = egui::Context::default();
            let mut chat = ChatUi::default();
            chat.peers = vec![saved_friend("Fern"),saved_friend("Gudi")];
            chat.selected_peer = Some(0);
            chat.search = "gudi".into();
            chat.show_add_peer = true;
            let pos = egui::pos2(x,65.0);
            friend_frame(&mut chat, &ctx, vec![], false);
            for pressed in [true,false] {
                friend_frame(&mut chat, &ctx, vec![egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton { pos, button: egui::PointerButton::Primary,
                        pressed, modifiers: egui::Modifiers::NONE }], false);
            }
            assert_eq!(chat.selected_peer, Some(1), "click at {x}");
            assert!(chat.focus_chat && chat.messages_dirty && !chat.show_add_peer);
            assert!(chat.search.is_empty());
        }
    }

    #[test]
    fn friend_search_enter_opens_saved_chat_or_requests_an_invitation() {
        for count in 0..=2 {
            let ctx = egui::Context::default();
            let mut chat = ChatUi::default();
            chat.search = "Gudi".into();
            if count > 0 { chat.peers.push(saved_friend("Gudi")); }
            if count > 1 { chat.peers.push(saved_friend("Gudi Two")); }
            friend_frame(&mut chat, &ctx, vec![], true);
            friend_frame(&mut chat, &ctx, vec![egui::Event::Key {
                key: egui::Key::Enter, physical_key: None, pressed: true,
                repeat: false, modifiers: egui::Modifiers::NONE,
            }], false);
            assert_eq!(chat.selected_peer, (count == 1).then_some(0));
            assert_eq!(chat.show_add_peer, count == 0);
            assert_eq!(chat.focus_chat, count == 1);
        }
    }

    #[test]
    fn drafts_follow_the_friend_and_clear_on_lock() {
        let mut chat = ChatUi::default();
        for name in ["Fern","Poppy"] {
            chat.peers.push(PeerItem {
                id:name.into(),nickname:name.into(),destination:String::new(),destination_short:String::new(),
                signing_public:[0;32],x25519_public:[0;32],route_override:None,verified:false,created_at:0,
            });
        }
        chat.switch_chat(0);
        chat.draft = "Hello\nFern".into();
        chat.switch_chat(1);
        assert!(chat.draft.is_empty());
        chat.draft = "Poppy!".into();
        chat.switch_chat(0);
        assert_eq!(chat.draft,"Hello\nFern");
        chat.clear_unlocked_state();
        assert!(chat.draft.is_empty() && chat.drafts.is_empty());
    }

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
