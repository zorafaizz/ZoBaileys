# Architecture Overview

## Layered Design

ZoBaileys separates low-level WhatsApp Web protocol mechanics from high-level developer ergonomics and safety guardrails:

1. **Core Protocol Layers (`src/Socket`, `src/Signal`, `src/Utils`, `src/WABinary`, `WAProto`):**
   - Preserves WhiskeySockets/Baileys Noise/Signal E2EE handshake, binary stanza transport, app-state patching, history sync, and group/community/newsletter protocol operations without breaking upstream `makeWASocket` consumers.
2. **Extensions Layer (`src/Extensions/`):**
   - **`client/`**: High-level `ZoBaileysClient` & `createZoBaileys()` managing auth initialization, version resolution, QR/pairing-code workflows, reconnect state machine, event deduplication, and ergonomic sending helpers.
   - **`session/`**: Deterministic `LifecycleStateMachine` (single active reconnect loop invariant, jittered exponential backoff, `AbortController`), bounded `EventDeduplicator`, and transactional `AtomicFileAuthAdapter` (WAL crash recovery, `0o600` file writes, optional AES-256-GCM encryption).
   - **`messaging/`**: Schema-validated `WAProto` payload builders with `verifyProtoMessageRoundTrip()` round-trip verification and pre-send plain-text fallback when a feature is disabled.
   - **`media/`**: SSRF defense (`validateSafeMediaUrl`) blocking private/loopback/metadata IP ranges and DNS/redirect bypasses, paired with `BoundedMediaFetcher`.
   - **`diagnostics/`**: Secret-redacting Pino wrapper (`createRedactedLogger`), instance-scoped `LocalMetricsCollector`, and typed `ZoBaileysError` reason codes.
   - **`registry/`**: Instance-scoped `FeatureRegistry` controlling stability metadata and opt-in feature gating.
   - **`protocol/` & `identity/`**: Typed IQ stanza builders, group role validators, call signaling helpers, and bounded session-local PN/LID normalization.

## Design Guarantees

- **No Hidden Global State:** Feature registries, reconnect state machines, metrics, and deduplicators are strictly instance-scoped for clean multi-session execution.
- **No Auto-Resend on Ambiguous Network Failures:** Built message dispatch distinguishes confirmed rejections from ambiguous network timeouts (`ERR_AMBIGUOUS_OUTCOME`).
- **Privacy-First Logs:** Default logger configuration scrubs crypto keys, media keys, JIDs, and raw message text.
