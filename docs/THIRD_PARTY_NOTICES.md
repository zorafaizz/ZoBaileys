# Third-Party Notices

ZoBaileys (`zobaileys`, `0.1.0`) is derived from **WhiskeySockets/Baileys** under the MIT License and preserves all upstream copyright and license notices.

## 1. Upstream & Selective MIT Attribution

- **WhiskeySockets/Baileys** (commit `bb0a87e0326ca8f882fe716c7ee42da362f73fc0`, `v7.0.0-rc14` + 5 commits)  
  License: MIT — `Copyright (c) 2026 Rajeh Taher/WhiskeySockets` ([LICENSE](../LICENSE))
- **wppconnect-team/baileys** (commit `5b4a0f755e7f3035ab20593e258cb069c37e8476`)  
  License: MIT — Selected security/hardening patches (e.g., `execFile` in media processing).
- **RikPrmna/Baileys** (commit `549dd53a76e458bcf903a841f887301d777634f1`)  
  License: MIT — Selected design reference and tests for native-flow interactive message helpers.

## 2. Runtime Dependencies

| Package | Version Spec | License | Copyright / Upstream |
|---|---|---|---|
| `@cacheable/node-cache` | `^1.4.0` | MIT | Cacheable Contributors |
| `@hapi/boom` | `^9.1.3` | BSD-3-Clause | Sideway / hapijs Contributors |
| `async-mutex` | `^0.5.0` | MIT | Christian Speckner |
| `libsignal` | `^6.0.0` | **GPL-3.0** | WhiskeySockets/libsignal-node (inherited upstream runtime dependency) |
| `lru-cache` | `^11.1.0` | ISC | Isaac Z. Schlueter |
| `music-metadata` | `^11.12.3` | MIT | Borewit |
| `p-queue` | `^9.0.0` | MIT | Sindre Sorhus |
| `pino` | `^9.6` | MIT | Matteo Collina |
| `protobufjs` | `^7.5.6` | BSD-3-Clause | Daniel Wirtz |
| `whatsapp-rust-bridge` | `0.5.4` | MIT | jlucaso1 |
| `ws` | `^8.13.0` | MIT | Einar Otto Stangvik / ws Contributors |

> **Note on `libsignal@6.0.0`:** Upstream `WhiskeySockets/Baileys` depends on `libsignal` (`^6.0.0`, licensed under `GPL-3.0`). Consumers distributing combined binaries or packages should review `libsignal`'s GPL-3.0 obligations independently.
