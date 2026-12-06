# Quickstart Guide

## Requirements

- **Node.js `>=20.0.0`** (Node 20 LTS or Node 22 LTS recommended)
- **ESM project** (`"type": "module"` in `package.json`)
- **TypeScript `>=5.4`** recommended for strict type inference

## 1. Installation

Clone and build locally:

```bash
git clone https://github.com/zorafaizz/ZoBaileys.git
cd ZoBaileys
npm ci --ignore-scripts
npm run build
```

Or add directly in another Node project:

```bash
npm install github:zorafaizz/ZoBaileys
```

## 2. Choose Your Auth Storage Mode

ZoBaileys provides four session storage configurations via `auth`:

```ts
// 1) Recommended default: transactional atomic files (0o600 permissions + WAL rollback)
{ auth: { type: 'atomic-file', dir: './zobaileys_auth' } }

// 2) Encrypted at rest using a caller-owned 32-byte AES-256-GCM key
{ auth: { type: 'atomic-file', dir: './zobaileys_auth', encryptionKey: my32ByteBuffer } }

// 3) Classic upstream Baileys multi-file JSON directory
{ auth: { type: 'multi-file', dir: './baileys_auth_info' } }

// 4) Ephemeral memory (tests / stateless demos)
{ auth: { type: 'memory' } }
```

## 3. Onboarding via QR or 8-Digit Pairing Code

- **QR Code (default):** Listen for `wa.on('qr', qr => ...)` and render using any QR terminal library (`qrcode-terminal`) or UI.
- **Pairing Code:** Pass `pairing: { mode: 'code', phoneNumber: '15551234567' }` and listen for `wa.on('pairing-code', code => ...)`.

## 4. Handling Messages & Reconnects Safely

- `wa.on('message', ctx => ...)` unwraps nested `ephemeralMessage` and `viewOnceMessage*` wrappers automatically to populate `ctx.text`.
- Duplicate message deliveries inside the TTL window are automatically deduplicated (`dedup: true`).
- Disconnects due to transient network failures trigger `LifecycleStateMachine` exponential backoff automatically; fatal auth disconnects (`loggedOut`, `forbidden`, `connectionReplaced`, `badSession`) transition cleanly to `'fatal'` without infinite reconnect loops.
- Call `await wa.disconnect()` on `SIGINT`/`SIGTERM` to cancel reconnect timers and close the WebSocket cleanly.

## 5. Next Steps

- See [API_REFERENCE.md](./API_REFERENCE.md) for all methods, events, builders, and error codes.
- Browse runnable scripts in [../examples/](../examples/).
