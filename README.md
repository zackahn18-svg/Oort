<div align="center">
  <img src="https://wikimedia.org" width="0" height="0" alt="" />
  <img src="https://wikimedia.org" alt="Oort Cloud" width="160" />

  <h1>Oort</h1>
  <p><strong>Zero-trust, peer-to-peer encrypted messaging over decentralized overlay networks.</strong></p>

  <p>
    <a href="LICENSE"><img src="https://shields.io" alt="MIT License" /></a>
    <a href="SPEC.md"><img src="https://shields.io" alt="Protocol Specification" /></a>
    <a href="THREATMODEL.md"><img src="https://shields.io" alt="Threat Model" /></a>
  </p>
</div>

---

## Overview

**Oort** is an independent, serverless messenger written in Rust and engineered for maximum metadata privacy, censorship resistance, and process isolation. Instead of relying on central servers, phone numbers, or clearnet infrastructure, Oort routes all traffic peer-to-peer over **I2P** or **Tor** via local SOCKS5 proxies.

## Core Principles

* **Zero Central Infrastructure.** No registration servers, central relays, or third-party push notification providers. Every peer connects directly over overlay tunnels.
* **Cryptographic Identity Only.** Identities are derived locally from `Ed25519` / `Ristretto255` keypairs—no phone numbers, email addresses, or SMS verification required.
* **Independent Cryptographic Primitives.** Built on `BLAKE3`, `ChaCha20-Poly1305`, `Argon2id`, and `Ristretto255` / Schnorr signatures, avoiding NIST-standardized curves and SHA-2 constructions.
* **Strict Process Isolation.** Separates the user interface, network transport, and cryptographic key vault across isolated boundaries to limit the blast radius of a compromise.
* **Censorship & Surveillance Resistance.** Designed to operate behind strict firewalls and telecom blackouts by bypassing SMS onboarding and central DNS chokepoints.

## Documentation

* **[Protocol Specification (`SPEC.md`)](SPEC.md)** — Wire format, handshake flow, cryptographic primitives, and transport details.
* **[Threat Model (`THREATMODEL.md`)](THREATMODEL.md)** — Adversary capabilities, isolation guarantees, metadata protections, and known operational trade-offs.

## Building from Source

Ensure you have the Rust toolchain (`cargo` and `rustc`) and a local overlay router (`i2pd` or `tor`) installed.

```bash
git clone https://github.com
cd Oort
cargo build --release
```

## License

Released under the [MIT License](LICENSE).

---

<sub>Header illustration adapted from <a href="https://wikimedia.org">Wikimedia Commons</a> (Public Domain / Creative Commons).</sub>
