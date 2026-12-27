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
	•	Local Storage: Embedded SQLite (rusqlite) with ChaCha20-Poly1305 + BLAKE3 encryption at rest (encrypting messages, contacts, outbox destinations, and saved Double Ratchet states), isolated inside `vault/` under the OS data directory (`vault.bin` and `oort.sqlite`, `0700` dir / `0600` files on Unix) so `config.toml` stays writable by `Screen`.
	•	Low-Level Operations (fastops.rs): Inline assembly (std::arch::asm!) supporting both aarch64 (Apple Silicon) and x86_64 (with pure-Rust volatile fallbacks) for deterministic RAM key zeroing (securezero) and constant-time comparisons.
	•	Target Platforms & Build Pipeline:
	◦	Initial development on macOS (local cargo check only to keep laptop heat/RAM low).
	◦	Automated cross-platform release builds via GitHub Actions: macOS (.dmg wrapping Oort.app), Fedora (native .rpm via cargo-generate-rpm), Debian/Ubuntu (.deb via cargo-deb), and Windows (.exe), verified with BLAKE3 (b3sum) release checksums and signed on tagged (`v*`) releases with Ristretto255 + BLAKE3 Schnorr (`sign/` / `oortsign`, producing `checksums.b3.sig` and `releasekey.pub`, verifiable offline via `oort --verify-release` or `oortsign verify`).



4. 4-Process Isolation & Numbered Bus Architecture (Bus 0–Bus 5)
All internal components are separated into six numbered compartments running across four isolated OS processes connected by direct OS pipes (`src/ipc.rs`). OS sandboxing fails closed on error (`macOS` Seatbelt allowing `localhost:*` for `Network` and blocking `vault/`, `Linux` seccomp BPF + Landlock LSM blocking `vault/`, `Windows` `SetProcessMitigationPolicy` + Job Object `KILL_ON_JOB_CLOSE`). On Qubes OS (`src/qubes.rs`), the same `OIPC` framed protocol runs across separate VMs over `qrexec-client-vm` (`oort.VaultScreen` and `oort.VaultNetwork`) with strict `QREXEC_REMOTE_DOMAIN` caller checks, configurable under `[qubes]` in `config.toml`, `--qubes`, and `--qubes-policy`:
	•	Launcher process (Bus 0 — guard.rs): Creates the `vault/` directory, starts the other three processes, and relays zero chat or vault messages. Monitors self-process integrity at startup and every 2 seconds (DYLD_INSERT_LIBRARIES/LD_PRELOAD, own binary BLAKE3 hash, release-build debugger flag), kills and reaps the Vault process on any tamper alert (never claiming RAM keys were wiped unless the kill/wipe path explicitly confirms it), and displays the user-confirmed emergency wipe prompt on Screen.
	•	Vault process (Bus 1 — vault.rs & Bus 2 — db.rs): Offline cryptographic and encrypted SQLite process with zero network access (OS sandboxed). Creates `vault.bin` exclusively (refusing to overwrite an existing identity) and returns any TOTP setup secret once on creation for offline backup. Holds unlocked Ristretto255, X25519, and ChaCha20-Poly1305 keys in RAM, persists encrypted per-peer Double Ratchet state across locks and restarts, re-encrypts 1:1 chat history locally under `storage_key` so past messages stay readable after wire keys are wiped, handles Argon2id progressive memory-hardening tarpits plus optional local TOTP/keyfile MFA, and accepts only a strict size-bounded allowlist of requests (`VaultRequest`) including paginated digest lists. Vault never returns secret keys and never signs arbitrary bytes.
	•	Network process (Bus 3 — transport.rs & Bus 4 — sync.rs): Handles i2pd (SAMv3) with concurrent outbound sends and inbound stream handling, optional Tor, paginated fixed-size padded gossip sync, and asymmetric TCP drip-feed tarpits. On first connection to local `i2pd` (`127.0.0.1:7656`), `Network` generates a dedicated SAMv3 transport destination key, stores it encrypted (write-once) inside `vault/oort.sqlite` via `Vault` (never readable by `Screen`), reconnects automatically if the bridge restarts, and shares only your public `.b32.i2p` address so **My Invite** fills itself in. Restricted to loopback router ports and blocked from `vault/`; never receives raw keys or plaintext messages.
	•	Screen process (Bus 5 — ui.rs & intro.rs): Isolated egui interface, spring physics, and startup animation. Holds zero secret keys, zero network sockets, and zero direct `vault/` file access; shows no fake demo chats, displays dual-key verification codes (signing + X25519), and talks directly to Vault (allowlisted requests) and Launcher (tamper prompts/owner decisions) over pipes.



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
	•	Startup Intro (engine.rs & intro.rs):
	◦	A 5-second pure-Rust native `wgpu` 3D scene (Metal on macOS, Vulkan on Linux/NVIDIA, DirectX 12 / Vulkan on Windows/NVIDIA) built on a dedicated 5-pass HDR PBR RenderGraph (`engine.rs`) gliding down a serene, overgrown nighttime mangrove river with aerial prop roots, a starlit sky, and flickering torches lighting a warmly glowing wooden stilt house. Includes high-poly geometry, vertex displacement, procedural textures, hardware-instanced alpha-cut foliage, soft shadows, subsurface scattering, planar river reflection, animated normals, raymarched volumetric fog, and emissive HDR bloom. Fades smoothly into the Ochre-Tinted Stone chat canvas (`4.0s -> 5.0s`) with zero text or branding overlays, freeing all GPU/RAM resources immediately afterward.
	•	Zero-Login-Stress UX:
	◦	No account signup—first launch opens a welcoming local vault setup card.
	◦	One-click oort://invite/... friend invites, local nicknames, and 16-emoji (96-bit) + 60-digit BLAKE3 verification codes.
	◦	Honest 3-stage P2P delivery indicators (Saved in Vault -> Waiting for Peer -> Delivered).
	•	Release Languages (lang.rs):
	◦	Full offline support at release for English (en), Spanish (es), and Mandarin Chinese (zh) with a bundled open-source CJK + rounded Latin font.



6. Long-Term Milestone Roadmap (Do Not Build Yet)
	•	Milestone 1: Core skeleton, 4-process isolation over OS pipes (`src/ipc.rs`), config.toml loader, Bus 0–Bus 5 channel definitions, and en/es/zh localization table.
	•	Milestone 2: Bus 1 & Bus 2 local vault unlock (Argon2id progressive tarpit, optional offline MFA, encrypted SQLite storage, fastops.rs securezero assembly).
	•	Milestone 3: Bus 5 Ochre-Tinted Stone egui chat UI, damped spring physics, Animation Intensity slider, and the Four-Column Pantheon viewer.
	•	Milestone 4: Bus 3 & Bus 4 i2pd SAMv3 P2P messaging, one-click invites, and serverless BLAKE3 group gossip sync.
	•	Milestone 5: 5-second native `wgpu` high-poly 3D nighttime mangrove river & torch-lit stilt house intro (engine.rs & intro.rs) with zero text/branding overlays, and Bus 0 tamper-detection modal.
	•	Milestone 6: Cross-platform GitHub Actions packaging (.dmg, .rpm, .deb, .exe with b3sum checksums and Ristretto255-BLAKE3 release signing via `oortsign`) and native Qubes OS qrexec multi-VM split mode (`src/qubes.rs`).
