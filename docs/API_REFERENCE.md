# API Reference

## High-Level Client

### `createZoBaileys(config?: ZoBaileysConfig): Promise<ZoBaileysClient>`

Creates a configured `ZoBaileysClient`. Unless `config.autoConnect` is `true`, register event listeners first and then call `await wa.connect()`.

#### `ZoBaileysConfig`

- `sessionId?: string` — Identifier used in structured logs, metrics, and deduplication keys (`'default'`).
- `auth?: ZoBaileysAuthConfig` — `'atomic-file'` (with optional 32-byte `encryptionKey`), `'multi-file'`, `'memory'`, or `'custom'`.
- `pairing?: ZoBaileysPairingConfig` — `{ mode: 'qr' }` (default) or `{ mode: 'code', phoneNumber, customCode? }`.
- `reconnect?: boolean | ZoBaileysReconnectOptions` — Enables jittered exponential backoff via `LifecycleStateMachine` (`true`).
- `logging?: { level?, redact?, logger? }` — Uses Pino at `'warn'` level wrapped in `createRedactedLogger` (`redact: true`).
- `experimental?: boolean | readonly string[]` — Enables experimental rich builders (`true` by default).
- `fallback?: 'text' | 'throw'` — Degrades disabled builders to plain text (`'text'`) or throws `ZoBaileysError` (`'throw'`).
- `browser?: [string, string, string]` — Browser tuple (`['ZoBaileys', 'Chrome', '1.0.0']`).
- `fetchLatestVersion?: boolean` — Queries latest WA Web version with offline fallback (`true`).
- `dedup?: boolean | { ttlMs?: number; maxEntries?: number }` — Bounded TTL deduplication (`true`).
- `socketOptions?: Partial<UserFacingSocketConfig>` — Passed to underlying `makeWASocket`.

#### Events (`wa.on(event, handler)`)

| Event | Payload | Description |
|---|---|---|
| `'qr'` | `(qr: string)` | Emitted when a new QR payload is available for scanning |
| `'pairing-code'` | `(code: string)` | Emitted once when `pairing.mode === 'code'` obtains an 8-char code |
| `'ready'` | `({ id: string; name?: string })` | Connection authenticated and open |
| `'disconnected'` | `({ statusCode?, shouldReconnect, attempt, error? })` | WebSocket closed cleanly or due to error |
| `'message'` | `(ctx: ZoBaileysMessageContext)` | Normalized incoming/outgoing message (ephemeral & view-once unwrapped) |
| `'interactive'` | `(resp: ParsedInteractiveResponse, ctx)` | Parsed NativeFlow / button / list reply |
| `'call'` | `(calls: WACallEvent[])` | Raw WhatsApp call signaling updates |
| `'lifecycle'` | `(snapshot: LifecycleSnapshot)` | State machine transitions (`initial` -> `connecting` -> `open` -> `backoff` -> `closed`/`fatal`) |
| `'error'` | `(error: Error)` | Storage, pairing, or exhausted-reconnect error |

#### `ZoBaileysClient` Methods

- **Lifecycle & Access:** `connect()`, `disconnect()`, `getState()`, `isConnected()`, `raw` (underlying `WASocket`)
- **Basic Messaging:** `sendText(jid, text, options?)`, `reply(jid, text, quoted)`, `react(jid, key, emoji)`, `typing(jid, ms?)`, `recording(jid, ms?)`, `sendLocation(jid, loc)`
- **Rich & Interactive:** `sendButtons`, `sendCarousel`, `sendAlbum`, `sendAIRich`, `sendAITable`, `sendFormattedText`, `sendDocumentWithCaption`, `sendStickerPack`
- **Polls, Events & Calls:** `sendPoll`, `sendEvent`, `sendCallLinkCard`, `sendScheduledCall`, `sendCallLogCard`
- **Contacts & Business Cards:** `sendContacts`, `sendLiveLocation`, `sendInvoice`, `sendPaymentInvite`, `sendRequestPayment`
- **Chat Actions:** `pinMessage(jid, key, durationSeconds?)`, `unpinMessage(jid, key)`, `sendEnvelope(jid, envelope)`

---

## Standalone Modules (`src/Extensions/`)

All lower-level builders and safety utilities are also exported from `'zobaileys'`:

- **Builders (`messaging/`):** `buildNativeFlowButtonsMessage`, `buildCarouselMessage`, `buildAlbumMessage`, `buildAIRichResponseMessage`, `buildAITableV2Message`, `buildPollCreationMessage`, `buildPollVoteMessage`, `aggregatePollVotes`, `buildEventMessage`, `buildEventResponseMessage`, `buildPinInChatMessage`, `buildKeepInChatMessage`, `buildStickerPackMessage`, `buildDocumentWithCaptionMessage`, `buildOrderDisplayMessage`, `buildInvoiceMessage`, `buildPaymentInviteMessage`, `buildRequestPaymentMessage`, `buildCallLinkCardMessage`, `buildScheduledCallMessage`, `buildCallLogCardMessage`, `parseInteractiveResponse`, `sendBuiltEnvelope`, `sendMediaAlbum`
- **Session & Storage (`session/`):** `AtomicFileAuthAdapter`, `MemoryAuthAdapter`, `createAes256GcmStorageHook`, `toBaileysAuthState`, `LifecycleStateMachine`, `EventDeduplicator`
- **Diagnostics (`diagnostics/`):** `ZoBaileysError`, `redactSensitiveData`, `redactJidForLog`, `createRedactedLogger`, `LocalMetricsCollector`
- **Media Safety (`media/`):** `validateSafeMediaUrl`, `BoundedMediaFetcher`, `isPrivateOrReservedIp`
- **Low-Level Baileys (`makeWASocket`):** Full upstream `makeWASocket`, `WASocket`, `proto` (`WAProto`), `DisconnectReason`, `useMultiFileAuthState`, `makeCacheableSignalKeyStore`, `fetchLatestBaileysVersion`, `WABinary`, `Utils`, `Types`

---

## Structured Errors (`ZoBaileysError`)

`ZoBaileysError` extends `@hapi/boom`'s `Boom` error with machine-readable `.reasonCode`, `.featureId`, `.retryable`, and HTTP-style `.output.statusCode`:

- `ERR_VALIDATION` (`400`) — Invalid builder payload or phone number
- `ERR_EXPERIMENTAL_OPT_IN_REQUIRED` (`403`) — Experimental builder invoked while `experimental: false` and `fallback: 'throw'`
- `ERR_FEATURE_DISABLED` (`403` / `404`) — Explicitly disabled or unregistered feature ID
- `ERR_SSRF_BLOCKED` (`400`) — Blocked loopback, private IPv4/IPv6, link-local, or cloud metadata URL
- `ERR_STORAGE_TX` / `ERR_STORAGE_CRYPTO` / `ERR_STORAGE_PATH` — Auth file transaction, AES-GCM key/decryption, or path traversal failure
- `ERR_LIFECYCLE_STATE` / `ERR_RECONNECT_EXHAUSTED` — Socket accessed before `connect()` or max reconnect attempts reached
