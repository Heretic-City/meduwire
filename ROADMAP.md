# MeduWire — by Heretic City (`Pixelwalkers LLC`) Product & Engineering Roadmap

---

## Repository & Licensing Strategy (Open-Core Trust Model)

| Component | Visibility | Recommended License | Rationale |
| :--- | :--- | :--- | :--- |
| `meduwire-crypto`, `meduwire-protocol`, `meduwire-storage`, `meduwire-cli`, `meduwire-gui` | **Public** | `MIT OR Apache-2.0` | Verifiable E2EE cryptography & zero-plaintext client behavior for independent audits. |
| `meduwire-relay` | **Public** | `AGPL-3.0` | Verifiable zero-retention relay code; prevents competitors from running closed-source commercial forks. |
| `meduwire-billing`, R2/Push Gateway, Admin Ops, `bindings/unity/` game payloads (*Xandrian Tale*, *Bankoku Wars*) | **Private** | Proprietary (Pixelwalkers LLC) | Commercial SaaS moat, subscription/payment logic, and game-specific integrations. |

---

## Completed Foundation (`v1.1` + Phase 1 + Relay Ops)
- [x] **Core E2EE & Hybrid PQ:** `X25519 + ML-KEM-768` handshake, `XChaCha20-Poly1305` AEAD, HMAC-SHA256 `ChainRatchet`, immediate `zeroize`.
- [x] **Dual-Mode Auth (`CompositeVerifier`):** `0x01` Local Root Key (zero-wallet quick start) + `0x02` Starknet Mainnet `SNIP-12` / `ISRC-6` verification.
- [x] **Live Production Relay:** Deployed at `wss://relay.meduwire.com` on GCP + Caddy automatic TLS, 64 KiB frame limits, 5s auth timeout, bounded + persistent SQLite opaque offline queue (`MEDUWIRE_QUEUE_DB`), `HEALTHCHECK`, and GitHub Actions GHCR build workflow.
- [x] **Desktop GUI (`meduwire-gui`) & CLI (`meduwire`):** UTC timestamps, contact removal, burn-on-tap / `/toggle burn`, log out / log back in, and passphrase-encrypted portable recovery (`meduwire-backup-v1:...`).
- [x] **Unity 6 FFI (`meduwire-unity-ffi`):** C-ABI `cdylib`/`staticlib` + `MeduWireClient.cs` & `MeduWireGamePayload.cs`.

---

## Phase 2 — Signed Auto-Patcher & Zero-Log Hardening
- [ ] **Signed Desktop/CLI Auto-Updater:** Serve `manifest.json` + binaries from `https://meduwire.com/releases/` via Caddy; verify Ed25519 release signatures before swapping binaries. *(Desktop/CLI only; mobile updates go through App Store / Play Store.)*
- [ ] **Zero-IP-Log Caddy Config:** Remove `access.log` on `relay.meduwire.com` so client IPs are not persisted to disk.
- [ ] **Automated CI/CD Deploy:** Wire `docker compose pull && docker compose up -d` (or Watchtower) to `.github/workflows/relay-release.yml` for ~15-second deploys.
- [ ] **Relay Attestation & Verified Relay Registry:** Relays present a signed Heretic City attestation (or paid/staked Starknet relay license) during `MSG_AUTH_CHALLENGE` so clients display `✓ Verified Relay` vs `⚠ Unverified / Self-Hosted` and commercial/studio relay operators can license official status.

---

## Phase 3 — Gated Rooms, Roles & Starknet Token/NFT Verification
- [ ] **Room Protocol (`Sender Keys`):** Scalable encrypted multi-user rooms (avoiding $O(N)$ pairwise re-encryption).
- [ ] **Permission Tiers:** `free`, `paid`, `nft_gated`, `admin`.
- [ ] **On-Chain Gatekeeper:** Extend `StarknetRpcVerifier` with ERC-20 `balanceOf` and ERC-721 `ownerOf`/`balanceOf` checks against configured Starknet Mainnet contracts.

---

## Phase 4 — Unity 6 Cross-Platform (Android + WebGL + Terminal GUITEXT UI)
- [ ] **Android Native Plugin:** Cross-compile `meduwire-unity-ffi` (`aarch64-linux-android`, `armv7-linux-androideabi`) via `cargo-ndk` into `Assets/Plugins/Android/`.
- [ ] **WebGL WASM Adapter (`meduwire-wasm`):** Compile `meduwire-crypto` + `meduwire-protocol` to `wasm32-unknown-unknown` using browser `WebSocket` + `IndexedDB` + `.jslib` behind `#if UNITY_WEBGL` in `MeduWireClient.cs`.
- [ ] **Unity UI Prefabs & Build Pipeline:** Terminal-style `GUITEXT`/TMP CLI prefab + full GUI prefab, auto-copied by a unified build script.

---

## Phase 5 — Embeddable Website Channel Widget (`<meduwire-channel>`)
- **Viability:** **High.** Reuses the `meduwire-wasm` (`wasm32`) client + `0x01` ephemeral session keys generated silently in `sessionStorage`/`IndexedDB`—visitors chime in with **zero signup and zero download**, or optionally connect their existing MeduWire / Starknet identity.
- **Strategic Value:** **Very High (Primary Growth Wedge).** Solves the messenger cold-start problem by turning any blog, game portal, or Starknet dApp into a zero-install MeduWire entry point, and creates a B2B/Creator upgrade path (*"Embed an encrypted/token-gated MeduWire channel on your site"*).
- **Deliverables:**
  - [ ] Lightweight `<script src="https://meduwire.com/embed.js" data-room="...">` Web Component powered by `meduwire-wasm`.
  - [ ] Clear distinction between **Public Signed Channels** (tamper-proof authorship + spam rate-limiting/PoW) and **Private / Token-Gated Embedded Rooms**.
  - [ ] *"Continue in MeduWire App"* handoff button converting site visitors into desktop/mobile/Unity users.

---

## Phase 6 — **True Launch** (\$7.99/mo Consumer & Community Tier)
Everything required to sustainably command **\$7.99/month** at **>95% gross margin** while staying non-custodial and store-compliant:

1. **Zero-Egress Encrypted Media & File Sharing:**
   - Client encrypts images, voice notes, and files locally (`XChaCha20-Poly1305`), uploads opaque blobs via presigned URLs to **Cloudflare R2** (\$0.015/GB/mo, **\$0 egress** with 14–30 day TTL), and sends `{ url, sha256, file_key }` inside the E2EE frame.
2. **Live Encrypted Voice & Video (WebRTC + Minimal TURN):**
   - Signaling over `meduwire-relay`; media streams P2P via WebRTC with a lightweight TURN fallback only for strict NATs.
3. **Mobile Apps (iOS + Android) + Opaque Push Notifications:**
   - APNs/FCM wakeups carrying zero sender/plaintext metadata.
4. **Seamless Encrypted Cloud Backup & Multi-Device Sync:**
   - Optional zero-knowledge sync of `meduwire-backup-v1:...` blobs across a user's devices so lost phones never mean lost identities or assets.
5. **App Store & Legal Readiness:**
   - In-app **Report** flow (user-submitted decrypted evidence + offending `routing_id` for relay/room banning), **Block** enforcement, Terms of Service, and `abuse@meduwire.com` / DMCA process.
6. **Independent Security Audit:**
   - Third-party cryptographic review of `meduwire-crypto` and `meduwire-protocol` published on `meduwire.com`.

---

## Phase 7 — Embedded Ecosystem Wallet (Non-Custodial)
- [ ] **Stripped Bramble Fork (`meduwire-wallet`):** Isolated behind `IdentityVerifier` / signer traits in both CLI and GUI, scoped to MeduWire ecosystem contracts.
- [ ] **Starknet Account Abstraction + Paymaster:** Gasless 1-click Ekubo/AVNU swaps and room-pass purchases directly from the user's non-custodial smart account (preserving zero-custody liability, paired with encrypted recovery so users never lose Spoks or balances).
- *(Backlog — Deferred: Minimal CEX evaluation.)*
