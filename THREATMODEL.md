# Oort Threat Model

This file explains, in plain words, what Oort protects, what it relies on, and what it cannot stop.

## What Oort Protects
- Your messages.
- Your contact list (nicknames, addresses, and routing choices).
- Your local identity keys.
- Who you talk to (hidden from regular network observers when routed through `i2pd` or Tor).

## Crypto Inside Oort's Own Code
Oort's own protocol uses only these tools:
- **BLAKE3** for hashing, message IDs, key derivation, safety numbers, and offline TOTP codes.
- **Argon2id** for unlocking your vault from your passphrase (getting slower after wrong guesses).
- **ChaCha20-Poly1305** for encrypting messages and contacts on disk and over the network.
- **Ristretto255 + BLAKE3 Schnorr** for signing invites, group additions, and messages.
- **X25519** for key exchange between friends, including a per-peer Double Ratchet that changes keys after every 1:1 message and wipes old message keys right away.

Oort's own protocol does not use SHA-2 or AES.

## What Oort Does Not Control
Oort's own crypto rules only apply to Oort's own code and protocol. They do not apply to things you own or run outside Oort:
- **Your laptop, phone, and operating system** (CPU, firmware, disk encryption, and OS libraries).
- **Optional hardware security keys (like FIDO2 keys)**, which usually use P-256 and HMAC-SHA-256 inside the key's chip.
- **External overlay routers** — **I2P (`i2pd`)** by default, or **Tor** as an optional route — which use SHA-256 and AES internally to move packets across their own networks.

Inside `src/transport.rs`, Oort also has one small, separate SHA-256 helper (`i2p_addr_sha256`). Its only job is turning I2P's full destination format into short `.b32.i2p` addresses so Oort can match senders to your contacts. It is never used for passwords, keys, signatures, or message encryption.

## What Oort Defends Against
- **People watching your network:** Message contents are encrypted before leaving your device, and every wire packet is padded to the same fixed size (16,640 bytes) so observers cannot tell message lengths or packet types apart. Traffic goes through `i2pd` (or Tor) with fail-closed blocking so clearnet addresses and DNS lookups are refused.
- **A stolen key later exposing old 1:1 chats:** For 1:1 chats, Oort rotates keys with a per-peer Double Ratchet and wipes old message keys immediately, so a later key leak cannot unlock older messages.
- **A bug in the screen or network reading your keys:** Oort runs as four separate processes (`Launcher`, `Vault`, `Network`, and `Screen`) connected over direct pipes with OS-level restrictions. `Launcher` relays nothing. `Vault` holds your keys and database with no network access, only accepts a fixed list of size-limited requests, never hands back secret keys, and never signs arbitrary data.
- **Strangers sending fake or unwanted packets:** Peers must be on your list, invites and group additions must carry a valid signature, and `Delivered` is only sent after `sync.rs` checks and stores the message.
- **Tampered or old replayed messages:** Altered messages fail signature checks. Duplicate message IDs are ignored, and messages older than 30 days or more than 10 minutes in the future are rejected.
- **Someone reading your drive while Oort is locked:** Both messages and contacts are saved encrypted inside `oort.sqlite` with `0600` file permissions on Unix/macOS.
- **Basic tampering while Oort is running:** Bus 0 (`Launcher`) checks Oort's own environment variables, debugger flag (in release builds), and executable hash. On an alert it kills and reaps the `Vault` and `Network` processes, wipes keys out of RAM, and asks you before deleting any file. If termination could not be confirmed, the warning tells you honestly.

- **Tampered or fake release downloads:** Tagged releases (`v*`) sign the `checksums.b3` file with Ristretto255 + BLAKE3 Schnorr (no GPG, RSA, or SHA-2). Check `checksums.b3.sig` offline using `oort --verify-release` or `oortsign verify` against a known `releasekey.pub`.
- **Optional Qubes OS split-VM isolation:** When enabled (`[qubes]` in `config.toml` or `--qubes`), Oort runs Vault (`oortvault`), Network (`oortnet`), and Screen (`oortgui`) in separate Qubes VMs connected only through `qrexec` services (`oort.VaultScreen` and `oort.VaultNetwork`). The Vault qube checks `QREXEC_REMOTE_DOMAIN` before answering any request. Run `oort --qubes-policy` to print the dom0 policy and wrapper scripts.

## What Oort Cannot Stop
- **Malware or an attacker already on your computer** while the vault is unlocked (they can read your screen, keystrokes, or memory).
- **Someone watching both ends of the network at the same time** (both your connection and your friend's connection) to guess who is talking from timing and packet flow.
- **A weak or stolen passphrase**, or losing your passphrase (there is no server or password reset).
- **A friend copying or taking a photo of messages** after they receive them.
- **Compromised hardware, firmware, or operating system.**

## What You Should Do
- Use a long, unique passphrase.
- Check the 16-emoji code or 60-digit safety number with each friend using a second way you already trust.
- Verify release downloads offline with `oort --verify-release checksums.b3 checksums.b3.sig releasekey.pub` before running them.
- Keep your device and `i2pd` / Tor router updated.
- Remember that Oort never deletes your files without your confirmation.
