# MeduWire — by Heretic City

**MeduWire** (*Pixelwalkers LLC*) is an ultra-lightweight, pure-Rust end-to-end encrypted (E2EE) messenger, zero-plaintext store-and-forward relay, native desktop app, and CLI client.

## Architecture

- **Hybrid Post-Quantum Key Exchange:** `X25519 + ML-KEM-768` (`meduwire-hybrid-v1`) combined via `HKDF-SHA256` into per-message `HMAC-SHA256` symmetric chain ratchets (`zeroize` on consumed keys) and `XChaCha20-Poly1305` AEAD.
- **Dual-Mode Identity (`CompositeVerifier`):**
  - `0x01` **Local Root Key** — Zero-wallet quick start (`BLAKE2b-256(b"meduwire-local-v1" || root_pk)`).
  - `0x02` **Starknet Mainnet** — `SNIP-12` Rev 1 Poseidon + `ISRC-6` `is_valid_signature` verification.
- **Zero-Plaintext Wire Protocol:** 98-byte binary header routing only derived `routing_id` hashes (`meduwire-protocol`).
- **Encrypted Local Storage:** `SQLite` with OS Keyring / `MEDUWIRE_DB_KEY` encryption at rest and passphrase-encrypted portable recovery (`meduwire-backup-v1:...`).

## Workspace Crates

| Crate | Purpose | License |
| :--- | :--- | :--- |
| `crates/meduwire-crypto` | Keys, `DeviceCert` v1/v2, `CompositeVerifier`, `ChainRatchet`, AEAD, Hybrid PQ | `MIT OR Apache-2.0` |
| `crates/meduwire-protocol` | Compact binary wire framing & signed control payloads | `MIT OR Apache-2.0` |
| `crates/meduwire-storage` | Encrypted SQLite state, contacts, messages, `meduwire-backup-v1` | `MIT OR Apache-2.0` |
| `crates/meduwire-cli` | `meduwire` CLI client (`wss://`, `/toggle burn`, `/backup`, `/restore`) | `MIT OR Apache-2.0` |
| `crates/meduwire-gui` | `meduwire-gui` native `eframe`/`egui` desktop app | `MIT OR Apache-2.0` |
| `crates/meduwire-relay` | `meduwire-relay` WebSocket store-and-forward server | `AGPL-3.0-only` |

## Quickstart

```bash
# Run all unit & end-to-end tests
cargo test --workspace

# Build release binaries
cargo build --release -p meduwire-relay -p meduwire-gui -p meduwire-cli
```

### Windows (`x86_64-pc-windows-gnu`) Build Note
`meduwire-gui` now links `-lshlwapi` (pulled in by `eframe` / `accesskit_windows` / `webbrowser`), which is not included in Rust's minimal `self-contained` MinGW libraries. Because overriding `linker` or `rustflags` in `.cargo/config.toml` disables Rust's `self-contained` `dlltool.exe`, prepend the bundled `tools\w64devkit\bin` to `PATH` before building `meduwire-gui`:

```powershell
$env:PATH = "$PWD\tools\w64devkit\bin;" + $env:PATH
cargo build --release -p meduwire-relay -p meduwire-gui -p meduwire-cli
```

See [ROADMAP.md](ROADMAP.md) for upcoming phases through **True Launch**.
