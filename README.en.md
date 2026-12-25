# Pigeon (密鸽)

<img src="public/icons/pigeon.svg" alt="Pigeon mascot peeking out of an envelope" align="right" width="96" />

**[简体中文](README.md)** · **[English](README.en.md)** · **[User Wiki (ZH)](https://github.com/EventHorizonXT/pigeon/wiki)** · **[Threat Model](THREAT_MODEL.md)** · **[Security Policy](SECURITY.md)**

> **High-Trust Local Client + Self-Hosted Untrusted Relay + Serverless Offline Ciphertext**
> Cross-platform end-to-end encrypted messenger and file transfer built on OpenPGP and hybrid post-quantum cryptography (**X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65**). Deploy **one Cloudflare Worker (free tier ready)** for all direct messages, group chats, and multi-device sync—or exchange offline ciphertext blocks and `.pigeon-file` archives with zero servers.

<p align="left">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-relay/cloudflare">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy Workers Relay to Cloudflare" />
  </a>
  &nbsp;
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-room/cloudflare">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy Single Room to Cloudflare" />
  </a>
  &nbsp;
  <a href="https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Ftree%2Fmain%2Fpigeon-room%2Fvercel&project-name=pigeon-room&repository-name=pigeon-room&env=ROOM_MODE,ROOM_NAME,ROOM_SECRET,UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN,REDIS_KEY_PREFIX">
    <img src="https://vercel.com/button" alt="Deploy with Vercel" />
  </a>
</p>

---

## Architecture at a Glance

```mermaid
flowchart LR
  subgraph Local["Trusted Local Client (Pure-Rust pigeon-core + Hardware/OS Keystore)"]
    UI["Desktop / Android / iOS / Web / HarmonyOS<br/>Multi-Identity Sandbox · RAM-Sealed · Argon2id"]
    Crypto["OpenPGP + X25519/ML-KEM-768<br/>Ed25519/ML-DSA-65 · PigeonFile v1"]
    UI <-->|"Opaque handles & ciphertext only"| Crypto
  end

  subgraph Untrusted["Untrusted Relay Layer (Never Sees Plaintext)"]
    CF["Cloudflare Workers Relay (Default)<br/>1 Worker = DMs + Groups + Multi-Device Sync"]
    RS["Self-Hosted Rust / Docker Relay<br/>Single binary for VPS / NAS"]
    RM["Isolated Single Room (Admin Approval)"]
  end

  OFF["Offline Mode (Zero Servers)<br/>Ciphertext blocks / .pigeon-file"]

  Crypto <-->|"E2EE frames + zero-plaintext wakeup"| CF
  Crypto <-->|"E2EE frames + zero-plaintext wakeup"| RS
  Crypto <-->|"E2EE frames (1 deploy = 1 room)"| RM
  Crypto <-->|"Any out-of-band medium"| OFF
```

---

## 3-Minute Quick Start

1. **Install the native client**: Download your platform package from **[GitHub Releases](https://github.com/EventHorizonXT/pigeon/releases/latest)** and verify its integrity via `SHA256SUMS.txt` and `gh attestation verify <file> --repo EventHorizonXT/pigeon`.
2. **Deploy your private relay in 1 minute (recommended default)**: Click **Deploy Workers Relay to Cloudflare** above and configure `RELAY_NAME` and secret `RELAY_SECRET` (optional `ALLOWED_FPRS` allowlist)—or run the standalone Rust/Docker relay (`pigeon-relay/`), or skip servers completely in offline mode.
3. **Connect & verify**: Paste your relay URL and secret in the client, share the `pigeon://relay?...` invite link, and compare the **60-digit Safety Number v2** out-of-band before marking contacts as Verified.

---

## Key Capabilities

- **Hybrid Post-Quantum + OpenPGP Interop**: `X25519 + ML-KEM-768` (FIPS 203) hybrid KEM + `Ed25519 + ML-DSA-65` (FIPS 204) dual-AND signatures (`PigeonSeal v2`), standard `.asc` OpenPGP compatibility, 60-digit Safety Number v2, org certificate chains (`root → admin → member`), and dual-signed revocations.
- **Pure-Rust Core + OS/Hardware Keystore + Multi-Identity Sandbox**: Native clients keep private keys inside `#![forbid(unsafe_code)]` `pigeon-core` with random-mask RAM sealing, `mlock`/`VirtualLock` page locking, disabled core dumps, Argon2id passphrase hardening, physical multi-identity isolation, and hardware/OS keystore custody (Apple Keychain `WhenUnlockedThisDeviceOnly` + iOS `NSFileProtectionComplete`, Android StrongBox/TEE + `allowBackup=false`, Windows DPAPI, Linux Secret Service).
- **Flexible Untrusted Relays & Offline Mode**: Mix Cloudflare Workers private relay, self-hosted Rust relay, isolated single-room approval deployments, and zero-server offline ciphertext blocks / streaming `.pigeon-file` (`PigeonFile v1` / `PGA2`) in one client.
- **Polished Daily UX & Zero-Trust Updates**: Signal-style mutual opt-in E2EE read receipts, zero-plaintext local notifications, optional zero-plaintext offline wakeup push (Bark / ntfy / Webhook with strict SSRF & DNS pinning), mobile IME anti-occlusion, and verified in-app updates (`gh-proxy.com` / `ghproxy.net` / GitHub selectable routes with dual constant-time local SHA-256 verification anchored strictly to GitHub Release API).

---

## Honest Trade-Off Comparison

| Aspect | **Pigeon** | **Signal** | **SimpleX** | **Matrix (Element)** | **Delta Chat** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Account Identity** | Pure local keypair (no phone/email) | Phone number required | No global identifiers | Homeserver account | Existing email account |
| **Self-Hosting Cost** | **Very low** (1 free CF Worker or 1 Rust binary) | Not practically self-hostable | Moderate (VPS for SMP/XFTP) | High (Synapse + DB ops) | Reuses email / Chatmail |
| **Offline Zero-Server Mode** | **First-class** (blocks + `.pigeon-file`) | No | No | No | No |
| **Post-Quantum Crypto** | **X25519+ML-KEM-768 & Ed25519+ML-DSA-65** | PQXDH (ML-KEM-1024) | Hybrid PQ KEM | Evolving | Depends on OpenPGP |
| **Forward Secrecy Model** | Prekey rotation (14-day grace; automatic windowed FS planned) to preserve offline & multi-device sync | Per-message Double Ratchet | Double Ratchet | Olm / Megolm | No per-message ratchet |
| **Design Focus** | **High-trust native client + untrusted private relay** for small trusted groups & offline resilience | Mass-market real-time E2EE IM | Strongest social-graph metadata hiding | Federated collaboration | Email-native encrypted chat |

See **[THREAT_MODEL.md](THREAT_MODEL.md)** for full trust assumptions, visible metadata, and explicit non-goals, and **[SECURITY.md](SECURITY.md)** for vulnerability disclosure and release attestation verification.

---

## Local Verification & Fuzzing

```bash
# Client frontend
npm install && npm run typecheck && npm test && npm run build

# Pure-Rust core, Tauri native backend, and Rust relay
(cd pigeon-core && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --all-targets)
(cd src-tauri && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked)
(cd pigeon-relay && cargo test --locked --features testing)

# Cloudflare Workers relay & isolated rooms
(cd pigeon-relay/cloudflare && npm install && npm run typecheck && npm test && npm run dry-run)
(cd pigeon-room && npm install && npm test)

# LibFuzzer harnesses (requires nightly + cargo-fuzz)
cd pigeon-core && cargo +nightly fuzz run envelope_parse
```

See [RELEASE.md](RELEASE.md) for platform packaging, signing notes, and self-build instructions.
