# Changelog

All notable changes to **ZoBaileys** will be documented in this file.

## [0.1.0] - 2026-12-06

### Added
- **Ergonomic Client Facade (`createZoBaileys` / `ZoBaileysClient`)**:
  - Declarative `ZoBaileysConfig` supporting `atomic-file` (with optional AES-256-GCM encryption), `multi-file`, `memory`, and `custom` auth storage adapters.
  - Built-in QR and 8-digit pairing code onboarding (`pairing: { mode: 'code', phoneNumber }`).
  - Automatic deterministic reconnects via `LifecycleStateMachine` with jittered exponential backoff.
  - Normalized incoming `message` context (`ctx.text`, `ctx.interactive`, `ctx.reply()`, `ctx.react()`, `ctx.typing()`) and automatic event deduplication (`EventDeduplicator`).
  - High-level senders for buttons, carousels, media albums, polls (`options` and `values`), events, AI rich/table cards, invoices, payment invites, call cards, locations, contacts arrays, sticker packs, and pinned messages.
- **Hardened Extensions Layer (`src/Extensions/`)**:
  - `AtomicFileAuthAdapter` with WAL journaling, rollback safety, and `0o600` file permissions.
  - `createRedactedLogger` scrubbing keys, tokens, JIDs, and raw message payloads.
  - SSRF-safe media URL validation (`validateSafeMediaUrl`) and `BoundedMediaFetcher`.
  - Schema-validated WAProto builders across NativeFlow, Carousel, AI Rich, Poll, Event, Status, Commerce, and Call signaling.
- **Developer Documentation & Examples**:
  - Interactive [README.md](./README.md), [QUICKSTART.md](./docs/QUICKSTART.md), [API_REFERENCE.md](./docs/API_REFERENCE.md), [ARCHITECTURE.md](./docs/ARCHITECTURE.md), and runnable starters in [examples/](./examples/).
