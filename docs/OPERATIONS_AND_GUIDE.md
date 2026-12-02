# MeduWire — Application, CLI, Build & Operations Guide

## 1. What MeduWire Does

MeduWire is a pure-Rust, zero-plaintext end-to-end encrypted (E2EE) messenger built around `meduwire-crypto`, `meduwire-protocol`, `meduwire-storage`, and `meduwire-relay`.

### Desktop App (`meduwire-gui`)
- **Identity & Auth:** Supports instant `0x01` Local Root Key accounts (no wallet required) and `0x02` Starknet Mainnet accounts (`SNIP-12` Rev 1 + `ISRC-6`).
- **1-on-1 Encrypted DMs:** Hybrid post-quantum key exchange (`X25519 + ML-KEM-768`), per-message `HMAC-SHA256` symmetric chain ratchets, and `XChaCha20-Poly1305` AEAD.
- **Encrypted Multi-User Rooms:** Scalable `SenderKeyState` E2EE rooms with `free`, `paid`, `nft_gated`, and `admin` tiers and Starknet ERC-20/ERC-721 gating.
- **Zero-Egress Encrypted File Sharing (`📎`):** Encrypts files locally with `XChaCha20-Poly1305` and uploads opaque blobs via the Cloudflare R2 Worker gateway (`https://meduwire-media.meduwire.workers.dev`, 25 MiB cap, 7-day bucket TTL), sending only the `meduwire-media-v1:` envelope inside the E2EE frame.
- **Local Privacy & Recovery:** Encrypted local SQLite database, burn-on-tap message deletion, contact blocking, and passphrase-encrypted `meduwire-backup-v1:...` export/import.

### CLI Client (`meduwire-cli` / binary `meduwire`)
Headless terminal client sharing the same crypto, storage, and relay protocol:
- Direct encrypted messaging, room management (`/rooms`, `/room`), burn toggles (`/toggle burn`), encrypted backups (`/backup`, `/restore`), self-update checks (`/update`), and encrypted R2 media transfers:
  - `/sendfile <routing_id_or_alias> <file_path> [gateway_url | <put_url> <get_url>]`
  - `/savefile` (download & decrypt received media envelopes)

---

## 2. Building from Source

### Prerequisites
- **Rust (stable):** Install via [rustup.rs](https://rustup.rs/).
- **Windows:** Requires `w64devkit` (bundled at `tools\w64devkit\bin`) on `PATH` for native C dependencies.
- **Linux:** Install GUI system libs:
  ```bash
  sudo apt-get update && sudo apt-get install -y --no-install-recommends \
    libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
    libxkbcommon-dev libgtk-3-dev libatk1.0-dev pkg-config
  ```

### Test & Build Commands

**Windows (PowerShell):**
```powershell
$env:PATH = "$PWD\tools\w64devkit\bin;$env:PATH"
cargo test --workspace
cargo build --release -p meduwire-gui -p meduwire-cli -p meduwire-relay
```
Outputs land in `target\release\meduwire-gui.exe`, `target\release\meduwire.exe`, and `target\release\meduwire-relay.exe`.

**Linux / macOS:**
```bash
cargo test --workspace
cargo build --release -p meduwire-gui -p meduwire-cli -p meduwire-relay
```

---

## 3. Updating Components

| Component | How to Update | Notes |
| :--- | :--- | :--- |
| **Desktop GUI & CLI Releases** | Push a version tag: `git tag v0.2.0 && git push origin v0.2.0` | Triggers `.github/workflows/client-release.yml` for Windows, macOS (`x64` & `arm64`), and Linux, updating GitHub `/releases/latest` (and `meduwire.com` download links). Also runs daily at `06:00 UTC` or via manual `workflow_dispatch`. |
| **GCP Relay (`meduwire-relay`)** | Push to `main` (triggers `.github/workflows/relay-release.yml` → `ghcr.io/heretic-city/meduwire-relay:latest`), or run `./deploy/deploy_to_gcp.sh` | `deploy_to_gcp.sh` packages the workspace, uploads to `meduwire-relay-vm`, and runs `sudo docker compose up -d --build`. |
| **Cloudflare R2 Media Worker** | From `deploy/r2-worker/`: `npx.cmd wrangler deploy` | Updates `https://meduwire-media.meduwire.workers.dev`. Set optional takedown secret with `npx.cmd wrangler secret put ADMIN_TOKEN`. |
| **Embedded Web Widget (`www/embed.js`)** | Rebuild `meduwire-wasm` if `crates/meduwire-wasm` changed, then deploy updated `www/` static files to your web host. | Uses `wasm32` + `0x01` ephemeral session keys. |
