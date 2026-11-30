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
- [x] **Signed Desktop/CLI Auto-Updater Core:** `ReleaseManifest` + Ed25519 signature verification (`meduwire_cli::updater`) + `/update` in CLI, `sign-manifest` CI helper, and **Check for Updates** in GUI (serving `manifest.json` from `https://meduwire.com/releases/` / GitHub Releases). *(Desktop/CLI only; mobile updates go through App Store / Play Store.)*
- [ ] **Auto-Updater Remainder:** Add `MEDUWIRE_RELEASE_SIGNING_KEY_HEX` GitHub Secret + pin `OFFICIAL_RELEASE_PK` in `updater.rs`, point/redirect `manifest.json` to GitHub Releases `latest/download/manifest.json`, and optionally add one-click download + SHA-256 verify + self-replace & restart.
- [x] **Zero-IP-Log Caddy Config:** Set `output discard` on `relay.meduwire.com` in `Caddyfile` so client IPs are not persisted to disk.
- [x] **Automated CI/CD Deploy & Signing Hooks:** Wired `test` gate (`cargo test --workspace`), GHCR image build + Watchtower auto-updates on `meduwire-relay-vm`, Azure Artifact Signing + Apple Developer notarization hooks, and signed `manifest.json` generation in `client-release.yml`.
- [x] **Relay Attestation Core:** Added `RelayAttestation` Ed25519 verification in `meduwire-crypto` and Official vs. Custom Relay indicator in GUI Settings.

---

## Phase 3 — Gated Rooms, Roles & Starknet Token/NFT Verification
- [x] **Room Protocol (`Sender Keys`):** Scalable encrypted multi-user rooms (`meduwire_crypto::rooms::SenderKeyState`, `MSG_ROOM_*` wire frames, `meduwire-relay` room fan-out, and SQLite persistence in `meduwire-storage`).
- [x] **Permission Tiers & Roles:** `free`, `paid`, `nft_gated`, `admin` tiers + `Admin`/`Moderator`/`Member` roles wired into relay, CLI (`/rooms`, `/room`), and GUI sidebar/modal.
- [x] **On-Chain Gatekeeper:** Extended `StarknetRpcVerifier` with `erc20_balance_of`, `erc721_owner_of`, and `check_room_gate` against configured Starknet Mainnet contracts.

---

## Phase 4 — Unity 6 Cross-Platform (Android + WebGL + Terminal GUITEXT UI)
- [x] **Android Native Plugin:** Wired `cargo-ndk` (`arm64-v8a`, `armeabi-v7a`) into `private/meduwire-unity/build_unity_plugins.ps1` targeting `Assets/Plugins/Android/libs/`.
- [x] **WebGL WASM Adapter (`meduwire-wasm`):** Created `crates/meduwire-wasm` (`WasmMeduWireClient` + `WasmClientCore` using `meduwire-crypto`, `meduwire-protocol`, and browser `WebSocket`) + `MeduWireWebGL.jslib` & `#if UNITY_WEBGL` P/Invoke in `MeduWireClient.cs`.
- [x] **Unity UI Prefabs & Build Pipeline:** Added `MeduWireTerminalUI.cs`, `MeduWireLobbyUI.cs` (Contacts / Rooms / Live Embedded Sites), and unified `build_unity_plugins.ps1` staging script.

---

## Phase 5 — Embeddable Website Channel Widget (`<meduwire-channel>`)
- **Viability:** **High.** Reuses the `meduwire-wasm` (`wasm32`) client + `0x01` ephemeral session keys generated silently in `sessionStorage`/`IndexedDB`—visitors chime in with **zero signup and zero download**, or optionally connect their existing MeduWire / Starknet identity.
- **Strategic Value:** **Very High (Primary Growth Wedge).** Solves the messenger cold-start problem by turning any blog, game portal, or Starknet dApp into a zero-install MeduWire entry point, and creates a B2B/Creator upgrade path (*"Embed an encrypted/token-gated MeduWire channel on your site"*).
- **Deliverables:**
  - [x] Lightweight `<script src="https://meduwire.com/embed.js" data-room="...">` Web Component (`www/embed.js` + `www/embed-demo.html`) powered by `meduwire-wasm`.
  - [x] Clear distinction between **Public Signed Channels** (tamper-proof authorship + spam rate-limiting) and **Private / Token-Gated Embedded Rooms**.
  - [x] *"Continue in MeduWire App"* handoff button converting site visitors into desktop/mobile/Unity users.

---

## Phase 6 — **True Launch** (\$7.99/mo Consumer & Community Tier)
Everything required to sustainably command **\$7.99/month** at **>95% gross margin** while staying non-custodial and store-compliant:

1. **Zero-Egress Encrypted Media & File Sharing:**
   - [x] Client encrypts images, voice notes, and files locally (`XChaCha20-Poly1305` in `meduwire-crypto::media`), uploads opaque blobs via presigned URLs to **Cloudflare R2** (\$0.015/GB/mo, **\$0 egress** with 14–30 day TTL), and sends `meduwire-media-v1:` `{ url, sha256, file_key, nonce }` inside the E2EE frame (wired into CLI `/sendfile`/`/savefile` and GUI 📎 attachment + Download & Decrypt). *(Pending: R2 bucket + presigner worker provisioning.)*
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

---

## Relay Scaling & High-Concurrency Playbook
- **Single-Node Ceiling (`meduwire-relay-vm`):** No hardcoded connection limit in `meduwire-relay`; each idle WebSocket uses ~16–32 KiB RAM + 1 file descriptor (`5k–15k` on a 1–2 GB VM, `50k–100k+` on a 4–8 GB VM with raised `nofile`).
- [ ] **Emergency Vertical Scale (Zero Code Changes):** Resize `meduwire-relay-vm` in GCP Console and set `--ulimit nofile=1048576:1048576` on the relay Docker container.
- [ ] **Horizontal Multi-Relay Sharding:** Deploy regional/overflow relays (`relay2.meduwire.com`) for dedicated games or communities, plus an optional Redis/NATS pubsub backplane if cross-relay live room fan-out is ever needed.

---

## Post-Launch — Embedded Unity WebGL Game Launcher (`wry` WebView)
- [ ] **Lightweight OS WebView Takeover:** Embed `wry` (Edge WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux — zero bundled Chromium) inside `meduwire-gui` so a game room can launch/dock a hosted Pixelwalkers Unity WebGL game (`Xandrian Tale`, `Bankoku Wars`) directly in-app, passing the active MeduWire identity/room context via JS bridge. *(Scheduled after Phase 5–6 billing and media so it doesn't delay \$7.99/mo launch.)*

---

## Client UX & Moderation Polish
- [x] **Blocked Contacts List & Unblock:** Show a **Blocked Contacts** list in GUI Settings (preserving the user's set alias) with a 1-click **Unblock** action.
- [x] **Blocked Delivery Notice:** Notify the sender when they attempt to message someone who has blocked them that delivery is not possible.
- [x] **Invite Copied Auto-Reset:** Revert the **"Invite Link Copied"** button label back to **"Copy Invite Link"** after 3 seconds since the clipboard may change.
