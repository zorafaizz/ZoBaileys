<div align="center">

# ZoBaileys

**A modern, easy-to-use TypeScript WhatsApp Web API built on [WhiskeySockets/Baileys](https://github.com/WhiskeySockets/Baileys) — zero-boilerplate setup, rich interactive messages, encrypted atomic auth storage, and 100% `makeWASocket` compatibility.**

[![Version](https://img.shields.io/badge/version-0.1.0-0ea5e9?style=for-the-badge)](https://github.com/zorafaizz/ZoBaileys/releases/tag/v0.1.0)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-22c55e?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![ESM](https://img.shields.io/badge/module-ESM-f59e0b?style=for-the-badge)](https://nodejs.org/api/esm.html)
[![CI](https://img.shields.io/github/actions/workflow/status/zorafaizz/ZoBaileys/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/zorafaizz/ZoBaileys/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b5cf6?style=for-the-badge)](./LICENSE)

[Quick Start](#-quick-start) · [Configuration](#-configuration-reference) · [Interactive Cookbook](#-interactive-cookbook) · [API Reference](./docs/API_REFERENCE.md) · [Examples](./examples/)

</div>

---

## Navigation

- [Why ZoBaileys?](#-why-zobaileys)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Configuration Reference](#-configuration-reference)
- [Interactive Cookbook](#-interactive-cookbook)
- [Feature Matrix](#-feature-matrix)
- [Project Structure](#-project-structure)
- [Development & Testing](#-development--testing)
- [License & Attribution](#-license--attribution)

---

## Why ZoBaileys?

Standard Baileys gives you low-level protocol power, but every bot ends up re-implementing auth file safety, reconnect backoff loops, pairing code guards, log secret redaction, message unwrapping, and protobuf interactive builders. **ZoBaileys solves both at once:** keep 100% compatibility with `makeWASocket` *and* get an ergonomic high-level client (`createZoBaileys`).

| Capability | Classic `makeWASocket` | ZoBaileys `createZoBaileys()` |
|---|---|---|
| Setup boilerplate | Manual auth, version fetch, logger, socket & reconnect loop | Single declarative config object with safe defaults |
| Session persistence | Basic JSON files (non-transactional) | Transactional WAL `AtomicFileAuthAdapter` (`0o600`) + optional **AES-256-GCM** encryption |
| Reconnect handling | Custom switch logic per disconnect code | Deterministic `LifecycleStateMachine` with jittered backoff & terminal-auth guards |
| Log privacy | Keys, JIDs, or message metadata may leak in debug logs | Built-in `createRedactedLogger` scrubbing secrets, tokens, JIDs & text by default |
| Interactive UI cards | Raw nested `WAProto` construction | Schema-validated helpers (`sendButtons`, `sendCarousel`, `sendAIRich`, `sendPoll`, etc.) |
| Drop-in migration | Native API | 100% preserved — all upstream exports (`makeWASocket`, `WAProto`, `Utils`, `Types`) intact |

---

## Architecture

```mermaid
flowchart LR
    App["Your Bot / Service"] --> Easy["createZoBaileys() / ZoBaileysClient"]
    App --> Raw["makeWASocket() (100% Upstream Compatible)"]
    Easy --> Ext["src/Extensions Layer"]
    subgraph Ext["Extensions Layer (Typed & Audited)"]
        Client["client/ — Ergonomic API & Normalized Context"]
        Msg["messaging/ — Validated Interactive, Poll, AI & Commerce Builders"]
        Sess["session/ — Lifecycle FSM, TTL Dedup & Atomic AES-GCM Auth"]
        Sec["media/ & diagnostics/ — SSRF Guard, Bounded Fetch & Log Redaction"]
    end
    Ext --> Core["Core WhatsApp Web Layer (Socket, Signal, WABinary, WAProto)"]
    Raw --> Core
```

---

## Quick Start

### 1. Install

Requires **Node.js `>=20.0.0`** in an ESM (`"type": "module"`) project:

```bash
git clone https://github.com/zorafaizz/ZoBaileys.git
cd ZoBaileys
npm ci --ignore-scripts
npm run build
```

Or install directly from GitHub in your project:

```bash
npm install github:zorafaizz/ZoBaileys
```

### 2. Run Your First Bot (15 Lines)

```ts
import { createZoBaileys } from 'zobaileys'

const wa = await createZoBaileys({
	auth: { type: 'atomic-file', dir: './zobaileys_auth' },
	logging: { level: 'warn', redact: true }
})

wa.on('qr', qr => console.log('Scan QR in WhatsApp Linked Devices:\n', qr))
wa.on('ready', user => console.log('Connected as:', user.id))

wa.on('message', async ctx => {
	if (ctx.fromMe || !ctx.text) return
	if (ctx.text === '!ping') {
		await ctx.reply('pong!')
		await ctx.react('⚡')
	}
})

await wa.connect()
```

Run the bundled examples directly inside this repository:

```bash
npm run example              # Quickstart bot (examples/quickstart.ts)
npm run example:interactive  # Buttons, lists, polls & AI cards (examples/interactive-bot.ts)
WA_PHONE_NUMBER=15551234567 npm run example:pairing  # 8-digit pairing code login
```

---

## Configuration Reference

All options in `createZoBaileys(config)` are optional — defaults work cleanly out of the box.

| Option | Type | Default | Description |
|---|---|---|---|
| `sessionId` | `string` | `'default'` | Scope ID attached to logs, metrics, and event deduplication |
| `auth` | `ZoBaileysAuthConfig` | `{ type: 'atomic-file', dir: './zobaileys_auth' }` | Session backend: `'atomic-file'` (supports 32-byte `encryptionKey`), `'multi-file'`, `'memory'`, or `'custom'` |
| `pairing` | `ZoBaileysPairingConfig` | `{ mode: 'qr' }` | `'qr'` emits `qr` events; `{ mode: 'code', phoneNumber }` requests an 8-digit pairing code |
| `reconnect` | `boolean \| object` | `true` | Automatic bounded exponential jittered reconnect (`maxAttempts`, `baseDelayMs`, `maxDelayMs`) |
| `logging` | `ZoBaileysLoggingConfig` | `{ level: 'warn', redact: true }` | Structured Pino logger wrapped in secret/JID/text redaction |
| `experimental` | `boolean \| string[]` | `true` | Enables interactive/carousel/AI/poll builders automatically, or restrict to specific feature IDs |
| `fallback` | `'text' \| 'throw'` | `'text'` | Behavior when an experimental feature is disabled (`'text'` degrades cleanly; `'throw'` raises `ZoBaileysError`) |
| `browser` | `[string, string, string]` | `['ZoBaileys', 'Chrome', '1.0.0']` | Browser metadata shown in WhatsApp Linked Devices |
| `fetchLatestVersion` | `boolean` | `true` | Queries latest WA Web protocol version with automatic bundled fallback when offline |
| `dedup` | `boolean \| object` | `true` | Drops duplicate replayed `messages.upsert` events within bounded TTL |
| `autoConnect` | `boolean` | `false` | If `true`, `createZoBaileys()` connects immediately before returning |
| `socketOptions` | `Partial<UserFacingSocketConfig>` | `undefined` | Escape hatch merged into underlying `makeWASocket` config |

---

## Interactive Cookbook

Click any section below to expand ready-to-use TypeScript recipes:

<details>
<summary><strong>1. NativeFlow Interactive Buttons & Single-Select Menus</strong></summary>

```ts
// Action buttons (reply, url, copy, call, reminder, webview)
await wa.sendButtons(jid, {
	headerTitle: 'ZoBaileys Control Menu',
	body: 'Choose an action below:',
	footer: 'Powered by ZoBaileys',
	buttons: [
		{ type: 'reply', id: 'status_check', displayText: 'Check Status' },
		{ type: 'url', displayText: 'Open Docs', url: 'https://github.com/zorafaizz/ZoBaileys' },
		{ type: 'copy', displayText: 'Copy Code', copyCode: 'ZO-2026-ALPHA' }
	]
})

// Single-select interactive drawer
await wa.sendButtons(jid, {
	body: 'Select a category from the list:',
	buttons: [
		{
			type: 'single_select',
			title: 'Browse Categories',
			sections: [
				{
					title: 'Core Tools',
					rows: [
						{ id: 'cat_ping', title: 'Diagnostics', description: 'Check latency & health' },
						{ id: 'cat_ai', title: 'AI Cards', description: 'Preview rich response cards' }
					]
				}
			]
		}
	]
})

// Listen for parsed user button/list selections automatically
wa.on('interactive', (resp, ctx) => {
	console.log(`User ${ctx.sender} clicked [${resp.kind}] id=${resp.selectedId}`)
})
```

</details>

<details>
<summary><strong>2. Carousels & Grouped Media Albums</strong></summary>

```ts
await wa.sendCarousel(jid, {
	body: 'Featured Starter Kits',
	cards: [
		{
			title: 'Starter Plan',
			body: 'Fast webhook + interactive menus',
			footer: 'v0.1.0',
			buttons: [{ type: 'reply', id: 'plan_starter', displayText: 'Select Starter' }]
		},
		{
			title: 'Pro Plan',
			body: 'Encrypted AES-GCM storage + multi-session lifecycle',
			footer: 'v0.1.0',
			buttons: [{ type: 'reply', id: 'plan_pro', displayText: 'Select Pro' }]
		}
	]
})
```

</details>

<details>
<summary><strong>3. Polls, Events, Locations & Call Link Cards</strong></summary>

```ts
// Poll (supports either `options` or classic `values`)
await wa.sendPoll(jid, {
	name: 'Preferred deployment target?',
	options: ['Docker', 'PM2', 'Systemd'],
	selectableOptionsCount: 1
})

// Calendar event card
await wa.sendEvent(jid, {
	name: 'Weekly Release Sync',
	description: 'Review open PRs and test suite stability',
	startTimeSec: Math.floor(Date.now() / 1000) + 3600,
	joinLink: 'https://call.whatsapp.com/voice/DEMO_TOKEN'
})

// Scheduled Call / Call Link preview card
await wa.sendCallLinkCard(jid, {
	callType: 'audio',
	token: 'DEMO_CALL_TOKEN',
	caption: 'Join team voice room'
})
```

</details>

<details>
<summary><strong>4. AI Rich Cards & Formatted Tables</strong></summary>

```ts
await wa.sendAIRich(jid, {
	renderMode: 'interactive_card',
	blocks: [
		{ type: 'text', text: 'Build summary for commit `v0.1.0`:' },
		{
			type: 'code',
			language: 'ts',
			code: `const wa = await createZoBaileys({ auth: { type: 'atomic-file' } })`
		}
	]
})

await wa.sendAITable(jid, {
	title: 'Service Health',
	headers: ['Module', 'State'],
	rows: [
		['LifecycleFSM', 'OPEN'],
		['AtomicAuth', 'ENCRYPTED']
	],
	renderMode: 'interactive_card'
})
```

</details>

<details>
<summary><strong>5. Encrypted Atomic Auth Storage (AES-256-GCM)</strong></summary>

```ts
import { randomBytes } from 'node:crypto'
import { createZoBaileys } from 'zobaileys'

// Persist this 32-byte key in your secret manager / .env (never hardcode in Git)
const encryptionKey = process.env.WA_SESSION_KEY
	? Buffer.from(process.env.WA_SESSION_KEY, 'hex')
	: randomBytes(32)

const wa = await createZoBaileys({
	sessionId: 'prod-bot-01',
	auth: {
		type: 'atomic-file',
		dir: './zobaileys_auth',
		encryptionKey
	}
})
```

</details>

<details>
<summary><strong>6. Using Low-Level `makeWASocket` Directly (100% Upstream Compatible)</strong></summary>

```ts
import makeWASocket, { DisconnectReason, useMultiFileAuthState } from 'zobaileys'

const { state, saveCreds } = await useMultiFileAuthState('./baileys_auth_info')
const sock = makeWASocket({ auth: state })

sock.ev.on('creds.update', saveCreds)
sock.ev.on('connection.update', ({ connection, lastDisconnect }) => {
	if (connection === 'close') {
		const code = (lastDisconnect?.error as any)?.output?.statusCode
		console.log('Closed with status:', code, 'Logged out?', code === DisconnectReason.loggedOut)
	}
})
```

</details>

---

## Feature Matrix

| Category | Included Capabilities |
|---|---|
| **Client & Lifecycle** | `createZoBaileys()`, `ZoBaileysClient`, `LifecycleStateMachine` (exponential jittered backoff), `EventDeduplicator`, clean `disconnect()` |
| **Auth & Security** | `AtomicFileAuthAdapter` (WAL + rollback + `0o600`), `MemoryAuthAdapter`, `createAes256GcmStorageHook`, `useMultiFileAuthState`, `createRedactedLogger` |
| **Core Messaging** | Text, reply, reactions, typing/recording presence, pin/unpin, formatted text with mentions & quote context, contacts array, live location, document with caption, view-once |
| **Rich Interactive** | NativeFlow (`reply`, `url`, `copy`, `call`, `single_select`, `reminder`, `webview`, legacy list), interactive carousels, grouped media albums, interactive response parser |
| **AI & Commerce Cards** | `buildAIRichResponseMessage`, `buildAITableV2Message`, `buildOrderDisplayMessage`, `buildProductCardMessage`, `buildInvoiceMessage`, `buildPaymentInviteMessage`, `buildRequestPaymentMessage` |
| **Polls, Events & Calls** | `buildPollCreationMessage` (`options` & `values`), `buildPollVoteMessage`, `aggregatePollVotes`, `buildEventMessage`, `buildEventResponseMessage`, `buildScheduledCallMessage`, `buildCallLinkCardMessage`, `buildCallLogCardMessage` |
| **Media & SSRF Safety** | `validateSafeMediaUrl` (blocks loopback, RFC1918, link-local, metadata IPs, private IPv6), `BoundedMediaFetcher`, deterministic voice waveform builder |

---

## Project Structure

```text
ZoBaileys/
├── src/
│   ├── Socket/          # WebSocket connection, chats, groups, messaging, newsletters & communities
│   ├── Signal/          # Signal Protocol & LID mapping repository
│   ├── Utils/           # Media crypto, app-state sync, history processing & retries
│   ├── Types/           # Public TypeScript definitions
│   ├── Defaults/        # Default socket & protocol constants
│   ├── WABinary/        # Binary XML stanza encoder/decoder
│   ├── WAM/             # Analytics binary events
│   ├── WAUSync/         # USync query/protocol builders
│   └── Extensions/
│       ├── client/      # createZoBaileys() & ZoBaileysClient ergonomic API
│       ├── messaging/   # Validated interactive, AI, poll, commerce & call builders
│       ├── session/     # LifecycleStateMachine, EventDeduplicator & AtomicFileAuthAdapter
│       ├── media/       # SSRF URL validator & bounded fetcher
│       ├── diagnostics/ # ZoBaileysError, LocalMetricsCollector & createRedactedLogger
│       ├── identity/    # Session-scoped PN/LID normalization cache
│       ├── protocol/    # Typed IQ helpers, role validators & call signaling parsers
│       ├── registry/    # FeatureRegistry & opt-in policy gate
│       └── compatibility/
├── WAProto/             # Compiled WhatsApp Web protobuf definitions & schema
├── examples/            # Runnable TypeScript starter bots (quickstart, interactive, pairing, raw)
├── docs/                # User documentation (QUICKSTART, API_REFERENCE, ARCHITECTURE, NOTICES)
├── tests/               # Offline verification suite for extensions & security invariants
└── package.json
```

---

## Development & Testing

```bash
# Install exact locked dependencies without running lifecycle scripts
npm ci --ignore-scripts

# Static typecheck, extension ESLint check & production TypeScript ESM build
npm run check:types
npm run lint:extensions
npm run build

# Run full offline Jest suite (core protocol + extensions)
npm test -- --runInBand
```

Additional documentation:
- [Quickstart Guide](./docs/QUICKSTART.md)
- [API Reference](./docs/API_REFERENCE.md)
- [Architecture Overview](./docs/ARCHITECTURE.md)
- [Security Policy](./SECURITY.md) & [Third-Party Notices](./docs/THIRD_PARTY_NOTICES.md)

---

## License & Attribution

> **Disclaimer:** ZoBaileys is an independent open-source library built on Baileys and is **not** affiliated with, authorized, maintained, or endorsed by WhatsApp or Meta Platforms, Inc. Always comply with applicable laws and platform terms of service.

- Licensed under the **MIT License** ([LICENSE](./LICENSE)) — `Copyright (c) 2026 Rajeh Taher/WhiskeySockets` & `Copyright (c) 2026 Sultan Faiz Ar Rasyid (zorafaizz)`.
- Derived from **[WhiskeySockets/Baileys](https://github.com/WhiskeySockets/Baileys)** with additional audited extensions and ergonomic APIs.
- Runtime dependency notices (including upstream `libsignal` under `GPL-3.0`) are documented in [THIRD_PARTY_NOTICES.md](./docs/THIRD_PARTY_NOTICES.md).
