<img width="512" height="512" alt="1280px-Galaxy" src="https://github.com/user-attachments/assets/2ae9a0b3-a6a3-4aab-9616-001dfc28dfb3" />


## Overview

**Oort** is an independent, serverless messenger written in Rust and engineered for maximum metadata privacy, censorship resistance, and process isolation. Instead of relying on central servers, phone numbers, or clearnet infrastructure, Oort routes all traffic peer-to-peer over **I2P** or **Tor** via local SOCKS5 proxies.

## AI Note

### AI was used in the process of creating Oort, here is where it was used:
*  The code
*  Small architectural decisions
*  Some graphic design
  
### Here is where it was not used
*  Major Architectural decisions
*  Philosophy
*  Any or other large decisions
 
## Core Principles

* **Zero Central Infrastructure.** No registration servers, central relays, or third-party push notification providers. Every peer connects directly over overlay tunnels.
* **Cryptographic Identity Only.** Identities are derived locally from `Ristretto255` (with `BLAKE3` Schnorr signatures) and `X25519` keypairs—no phone numbers, email addresses, or SMS verification required.
* **Independent Cryptographic Primitives.** Built on `BLAKE3`, `ChaCha20-Poly1305`, `Argon2id`, and `Ristretto255` / Schnorr signatures, avoiding NIST-standardized curves and SHA-2 constructions.
* **Strict Process Isolation.** Separates the user interface, network transport, and cryptographic key vault across isolated boundaries to limit the blast radius of a compromise.
* **Censorship & Surveillance Resistance.** Designed to operate behind strict firewalls and telecom blackouts by bypassing SMS onboarding and central DNS chokepoints.

## Documentation

* **[Protocol Specification (`SPEC.md`)](SPEC.md)** — Wire format, handshake flow, cryptographic primitives, and transport details.
* **[Threat Model (`THREATMODEL.md`)](THREATMODEL.md)** — Adversary capabilities, isolation guarantees, metadata protections, and known operational trade-offs.

## Building from Source

Ensure you have the Rust toolchain (`cargo` and `rustc`) and a local overlay router (`i2pd` or `tor`) installed.

```bash
git clone https://github.com/zackahn18-svg/Oort.git
cd Oort
cargo build --release
```

## License

Released under the [MIT License](LICENSE).

---

<sub>Header illustration adapted from <a href="https://wikimedia.org">Wikimedia Commons</a> (Public Domain / Creative Commons).</sub>
