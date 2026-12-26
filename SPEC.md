Oort — Architectural Specification & AI Briefing (SPEC.md)
Tagline: Privacy is natural.

1. Architect's Briefing & Working Rules (Read First)
	•	Role of the AI: You are assisting a human software architect who directs every design decision, iteration, and milestone step-by-step.
	•	Strict Stop Directive: DO NOT generate any code, scaffolding, or implementation files from this specification yet. This project will be built deliberately over several months without rushing or generating unreviewed code ("no slop"). Wait for explicit, single-module instructions from the architect before writing any code.
	•	Strict File Naming Convention: All file and folder names in this repository must use clean, single lowercase words with zero underscores (_) and zero hyphens (-) (e.g., main.rs, ui.rs, intro.rs, vault.rs, guard.rs, transport.rs, sync.rs, db.rs, lang.rs, fastops.rs, config.toml).
	•	Compartmentalized Development: Never modify multiple compartments at once. Only touch the specific numbered bus requested in the current session so context stays clean and isolated.
	•	Zero Intrusive OS Queries: Never query hardware serial numbers, MAC addresses, system-wide running process lists, location services, contacts, or background clipboard contents without an explicit user action.



2. The Four-Column Pantheon (Core Philosophy)
Oort’s architecture is structured like a classical four-column (tetrastyle) pantheon. Every feature must uphold all four pillars equally:
	1	Pillar 1 — "Nothing personal leaves your computer":
	◦	Zero central servers, zero cloud databases, zero user registration, and zero email/phone dependencies.
	◦	Local Ristretto255 keypairs serve as user identity; all history, contacts, and settings stay encrypted locally on the user's own drive.
	◦	Zero clearnet telemetry, update pings, external fonts, or analytics.
	2	Pillar 2 — "Your hardware is your hardware":
	◦	Never auto-wipe: Even if local tamper detection triggers an alert, Oort stops the vault worker, locks keys out of RAM, freezes network buses, and presents an urgent modal asking the human owner for explicit confirmation before deleting any file.
	◦	Never install hidden background daemons or root services without explicit user consent.
	◦	Linux-distro-level customization via a friendly graphical Settings panel for everyday tweaks and a live hot-reloading config.toml for deep control.
	3	Pillar 3 — "Independent, non-state tools":
	◦	Rely strictly on independent, open-source academic algorithms and community-maintained tools not owned, controlled, or deeply funded by modern governments or intelligence agencies.
	◦	Oort's Application Protocol: Runs exclusively on BLAKE3 (hashing/checksums/message IDs/KDF/TOTP), Argon2id (key derivation & password tarpit), ChaCha20-Poly1305 (symmetric encryption), Ristretto255 + BLAKE3 Schnorr (signatures), and X25519 (key exchange). Zero SHA-2 and zero AES run anywhere in Oort's own protocol.
	◦	Outside Oort's Promise (External Tools & Your Hardware): Pillar 3 only covers Oort's own code and protocol. Oort does not control the math inside external overlay routers (`i2pd` / Tor, which use SHA-256 and AES internally) or inside hardware and software you own and choose to use (such as your laptop, operating system, or an optional FIDO2 security key, which typically uses P-256 and HMAC-SHA-256 on the chip). Bus 3 (`src/transport.rs`) also contains one small, isolated SHA-256 helper used only to convert I2P SAMv3 full destinations into `.b32.i2p` addresses. See `THREATMODEL.md` for plain-language details.
	4	Pillar 4 — "Pure software, zero noise":
	◦	Zero ads, zero corporate endorsements, zero paid tiers, and zero AI watermarks, branding, or auto-generated attributions anywhere in the UI, code comments, or documentation.



3. Technical Stack & Platform Targets
	•	Language: 100% Rust (targeting lightweight execution on 8GB RAM laptops: ~60–110 MB combined RAM footprint).
	•	GUI Framework: egui (eframe) using pure Rust rendering (Metal on macOS, OpenGL/Vulkan on Linux/Windows) with event-driven repaints to preserve battery life.
	•	Primary Transport: I2P (i2pd) via local SAMv3 (127.0.0.1:7656) using split inbound/outbound unidirectional tunnels (2 hops default) and .b32.i2p destinations.
	•	Modular Routing: TransportDriver trait supporting I2P (default), Tor (.onion via local SOCKS5), and custom local SOCKS5 / mesh overlays, configurable per-contact with a strict fail-closed kill switch (fail_closed = true).
	•	Local Storage: Embedded SQLite (rusqlite) with ChaCha20-Poly1305 + BLAKE3 encryption at rest (encrypting both messages and contacts), stored in OS-standard user directories (directories crate).
	•	Low-Level Operations (fastops.rs): Inline assembly (std::arch::asm!) supporting both aarch64 (Apple Silicon) and x86_64 (with pure-Rust volatile fallbacks) for deterministic RAM key zeroing (securezero) and constant-time comparisons.
	•	Target Platforms & Build Pipeline:
	◦	Initial development on macOS (local cargo check only to keep laptop heat/RAM low).
	◦	Automated cross-platform release builds via GitHub Actions: macOS (.dmg wrapping Oort.app), Fedora (native .rpm via cargo-generate-rpm), Debian/Ubuntu (.deb via cargo-deb), and Windows (.exe), verified with BLAKE3 (b3sum) release checksums.



4. Qubes-Inspired Numbered Bus Architecture (Bus 0–Bus 5)
All internal components are privilege-separated into six predefined, numbered compartments communicating strictly via serializable serde messages over typed tokio::sync::mpsc channels (designed to map directly to Qubes OS qrexec split-VM pipes in the final personal milestone):
	•	Bus 0 — Control & Guard (guard.rs): Supervisor bus. Monitors self-process integrity (debugger flags, own binary BLAKE3 hash, DYLD_INSERT_LIBRARIES/LD_PRELOAD), triggers immediate RAM key zeroing on Bus 1, freezes Bus 3, and displays the user-confirmed emergency wipe prompt on Bus 5.
	•	Bus 1 — Vault & Key Enclave (vault.rs): Offline cryptographic compartment. Holds unlocked Ristretto255, X25519, and ChaCha20-Poly1305 keys in RAM, handles Argon2id progressive memory-hardening tarpits (scaling RAM/iterations on failed unlock attempts) plus optional local TOTP/keyfile MFA, and performs signing/encryption requests for other buses.
	•	Bus 2 — Local Storage (db.rs): Serializes encrypted local SQLite reads/writes and message outbox state.
	•	Bus 3 — Transport & Routing (transport.rs): Manages i2pd (SAMv3), optional Tor, custom routing rules, and asymmetric TCP drip-feed tarpits against incoming connection spam. Never accesses raw keys or plaintext messages.
	•	Bus 4 — Group Gossip & Peer Sync (sync.rs): Handles serverless P2P direct fanout for groups and compact BLAKE3 digest comparisons so offline peers catch up seamlessly without central relay servers.
	•	Bus 5 — Presentation & Motion (ui.rs & intro.rs): Isolated egui interface, spring physics, and startup animation.



5. Visual Identity, UX & Localization
	•	Aesthetic Direction: A warm, earthy mashup of Signal’s clean layout, WhatsApp’s effortless daily chat flow, and soft, rounded storybook geometry.
	•	Color Palette ("Ochre-Tinted Stone"):
	◦	Main Chat Canvas: Ochre-Tinted Stone (#D6CFC2)
	◦	Sidebar & Top Bar: Weathered Sandstone (#C8C0B2)
	◦	Incoming Bubbles: Chalk Pebble (#EAE5DC)
	◦	Outgoing Bubbles: Muted Clay Ochre (#8F7A5B) with warm cream text (#FAF8F5)
	◦	Primary Text: Charcoal Slate (#2B2926)
	◦	Muted Text / Timestamps: Dusty Umber (#6E685F)
	◦	Connected / Verified Accent: Desaturated Sage (#5E7D68)
	◦	Urgent Tamper Alert: Muted Terracotta (#B85D4F)
	•	Living Gradients & Spring Physics:
	◦	Every gradient in the UI (outgoing bubbles, status pills, primary action buttons) is subtly animated and non-static.
	◦	Messages and buttons use damped Hooke’s Law spring physics so interactions feel tactile and alive.
	◦	Controlled by a continuous Animation Intensity slider (0% to 100%) in GUI Settings (0% freezes motion and skips the intro for zero idle GPU/battery drain; 100% enables full spring bounce and rich gradient drift).
	•	Startup Intro (intro.rs):
	◦	A 3D procedural Oort Cloud shader fly-through paired with a 12 FPS transparent hand-drawn sprite sheet of friends in spacesuits assembling rounded stone/ochre tiles spelling "Privacy is natural." in the user's active language, dissolving smoothly into the Ochre-Tinted Stone chat canvas (and freeing all intro GPU/RAM resources immediately afterward).
	•	Zero-Login-Stress UX:
	◦	No account signup—first launch opens a welcoming local vault setup card.
	◦	One-click oort://invite/... friend invites, local nicknames, and 16-emoji (96-bit) + 60-digit BLAKE3 verification codes.
	◦	Honest 3-stage P2P delivery indicators (Saved in Vault -> Waiting for Peer -> Delivered).
	•	Release Languages (lang.rs):
	◦	Full offline support at release for English (en), Spanish (es), and Mandarin Chinese (zh) with a bundled open-source CJK + rounded Latin font.



6. Long-Term Milestone Roadmap (Do Not Build Yet)
	•	Milestone 1: Core skeleton, config.toml loader, Bus 0–Bus 5 channel definitions, and en/es/zh localization table.
	•	Milestone 2: Bus 1 & Bus 2 local vault unlock (Argon2id progressive tarpit, optional offline MFA, encrypted SQLite storage, fastops.rs securezero assembly).
	•	Milestone 3: Bus 5 Ochre-Tinted Stone egui chat UI, damped spring physics, Animation Intensity slider, and the Four-Column Pantheon viewer.
	•	Milestone 4: Bus 3 & Bus 4 i2pd SAMv3 P2P messaging, one-click invites, and serverless BLAKE3 group gossip sync.
	•	Milestone 5: Layered 3D Oort Cloud + hand-drawn spacesuit sprite intro (intro.rs) and Bus 0 tamper-detection modal.
	•	Milestone 6: Cross-platform GitHub Actions packaging (.dmg, .rpm, .deb, .exe with b3sum checksums) and native Qubes OS qrexec multi-VM split mode.
