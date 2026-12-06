import { randomBytes } from 'crypto'
import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import pino from 'pino'
import {
	AtomicFileAuthAdapter,
	createAes256GcmStorageHook,
	createDefaultFeatureRegistry,
	createRedactedLogger,
	EventDeduplicator,
	IdentityResolver,
	LifecycleStateMachine,
	LocalMetricsCollector,
	MemoryAuthAdapter,
	redactSensitiveData,
	toBaileysAuthState,
	ZoBaileysError
} from '../../src/Extensions'
import { initAuthCreds } from '../../src/Utils'

describe('Wave W3 core extensions', () => {
	it('FeatureRegistry enforces opt-in experimental guard without side effects', () => {
		const reg = createDefaultFeatureRegistry()
		expect(reg.isEnabled('TRN-LIFECYCLE-FSM')).toBe(true)
		expect(reg.isEnabled('RICH-NATIVE-FLOW-BUTTONS')).toBe(false)
		expect(() => reg.assertEnabled('RICH-NATIVE-FLOW-BUTTONS')).toThrow(ZoBaileysError)

		reg.enableExperimental('RICH-NATIVE-FLOW-BUTTONS')
		expect(reg.isEnabled('RICH-NATIVE-FLOW-BUTTONS')).toBe(true)
		reg.disableFeature('RICH-NATIVE-FLOW-BUTTONS')
		expect(reg.isEnabled('RICH-NATIVE-FLOW-BUTTONS')).toBe(false)
	})

	it('Diagnostics redacts secrets, JIDs, buffers and scopes metrics per session', () => {
		const entries: Array<{ obj: Record<string, unknown>; msg?: string }> = []
		const fakeBase = {
			level: 'info',
			child: () => fakeBase,
			trace: (o: Record<string, unknown>, m?: string) => entries.push({ obj: o, msg: m }),
			debug: (o: Record<string, unknown>, m?: string) => entries.push({ obj: o, msg: m }),
			info: (o: Record<string, unknown>, m?: string) => entries.push({ obj: o, msg: m }),
			warn: (o: Record<string, unknown>, m?: string) => entries.push({ obj: o, msg: m }),
			error: (o: Record<string, unknown>, m?: string) => entries.push({ obj: o, msg: m })
		} as unknown as ReturnType<typeof pino>

		const log = createRedactedLogger(fakeBase, 'sess-A')
		log.info(
			{
				noiseKey: { private: Buffer.from('secret'), public: Buffer.from('pub') },
				creds: { me: { id: '6281234567890@s.whatsapp.net' } },
				sender: '6281234567890@s.whatsapp.net',
				text: 'top secret message'
			},
			'sent to 6281234567890@s.whatsapp.net'
		)

		const serialized = JSON.stringify(entries[0])
		expect(serialized).not.toContain('6281234567890')
		expect(serialized).not.toContain('top secret message')
		expect(serialized).toContain('sess-A')
		expect(serialized).toContain('[REDACTED]')
		expect(redactSensitiveData(Buffer.from('abc'))).toBe('[Binary length=3]')

		const m1 = new LocalMetricsCollector('sess-1')
		const m2 = new LocalMetricsCollector('sess-2')
		m1.incrementReconnects()
		m1.incrementError('ERR_VALIDATION')
		expect(m1.snapshot().reconnectAttempts).toBe(1)
		expect(m2.snapshot().reconnectAttempts).toBe(0)
	})

	it('LifecycleStateMachine enforces single reconnect loop, fatal auth stop, and shutdown cancellation', async () => {
		const fsm = new LifecycleStateMachine('sess-fsm', { baseDelayMs: 15, maxDelayMs: 60, maxAttempts: 3 }, () => 0.5)
		const sig = fsm.beginConnect()
		expect(sig.aborted).toBe(false)
		fsm.markAuthenticating()
		fsm.markOpen()
		expect(fsm.getState()).toBe('open')

		let calls = 0
		const [r1, r2] = await Promise.all([
			fsm.scheduleReconnect('retryable-network', async () => {
				calls++
				fsm.markOpen()
			}),
			fsm.scheduleReconnect('retryable-network', async () => {
				calls++
			})
		])
		expect(r1).toBe(true)
		expect(r2).toBe(true)
		await new Promise(resolve => setTimeout(resolve, 50))
		expect(calls).toBe(1)
		expect(fsm.getState()).toBe('open')
		expect(fsm.getAttempt()).toBe(0)

		await fsm.shutdown()
		expect(fsm.getState()).toBe('closed')
		expect(fsm.getAbortSignal().aborted).toBe(true)

		// Fatal auth error stops permanently without resurrecting
		const fsmFatal = new LifecycleStateMachine('sess-fatal')
		fsmFatal.beginConnect()
		const cont = await fsmFatal.scheduleReconnect('fatal-auth', async () => {})
		expect(cont).toBe(false)
		expect(fsmFatal.getState()).toBe('fatal')
		expect(() => fsmFatal.beginConnect()).toThrow(ZoBaileysError)
	})

	it('EventDeduplicator respects TTL, maxEntries, distinct keys, and session isolation', () => {
		let now = 1000
		const d1 = new EventDeduplicator('s1', { ttlMs: 100, maxEntries: 2, nowFn: () => now })
		const d2 = new EventDeduplicator('s2', { ttlMs: 100, maxEntries: 2, nowFn: () => now })

		expect(d1.seenOrRecord('messages.upsert', 'chatA:id1')).toBe(false)
		expect(d1.seenOrRecord('messages.upsert', 'chatA:id1')).toBe(true)
		expect(d1.seenOrRecord('messages.upsert', 'chatA:id2')).toBe(false)
		expect(d2.seenOrRecord('messages.upsert', 'chatA:id1')).toBe(false)

		now += 150
		expect(d1.seenOrRecord('messages.upsert', 'chatA:id1')).toBe(false)
	})

	it('MemoryAuthAdapter & AtomicFileAuthAdapter satisfy transactional rollback, 0o600 perms, AES-GCM, and path guard', async () => {
		const mem = new MemoryAuthAdapter()
		const creds = initAuthCreds()
		await mem.setCreds(creds)
		const txFail = await mem.beginTransaction()
		await txFail.setKeys({ session: { 'alice@s.whatsapp.net': Buffer.from('k1') } })
		await txFail.rollback()
		expect(await mem.getKeys('session', ['alice@s.whatsapp.net'])).toEqual({})

		const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'zobaileys-auth-'))
		try {
			const hook = createAes256GcmStorageHook(randomBytes(32))
			const fileStore = new AtomicFileAuthAdapter(dir, { cryptoHook: hook })
			const { state, saveCreds } = await toBaileysAuthState(fileStore)
			await saveCreds()
			await state.keys.set({ session: { '123@s.whatsapp.net': Buffer.from('session-bytes') } })

			const credsStat = await fs.stat(path.join(dir, 'creds.json'))
			expect(credsStat.mode & 0o777).toBe(0o600)
			const rawCipher = await fs.readFile(path.join(dir, 'creds.json'))
			expect(rawCipher.subarray(0, 4).toString('ascii')).toBe('ZBE1')

			const loaded = await fileStore.getKeys('session', ['123@s.whatsapp.net'])
			expect(Buffer.from(loaded['123@s.whatsapp.net']!).toString('utf8')).toBe('session-bytes')

			// Path traversal rejected
			await expect(fileStore.getKeys('session', ['../etc/passwd'])).rejects.toThrow(ZoBaileysError)

			// Mid-commit failure rolls back cleanly
			let writes = 0
			const faultStore = new AtomicFileAuthAdapter(dir, {
				cryptoHook: hook,
				beforeCommitRenameHook: () => {
					writes++
					if (writes === 2) throw new Error('disk full simulated')
				}
			})
			const tx = await faultStore.beginTransaction()
			await tx.setKeys({ session: { 'a@s.whatsapp.net': Buffer.from('v1'), 'b@s.whatsapp.net': Buffer.from('v2') } })
			await expect(tx.commit()).rejects.toThrow(ZoBaileysError)
			expect(await fileStore.getKeys('session', ['a@s.whatsapp.net', 'b@s.whatsapp.net'])).toEqual({})
		} finally {
			await fs.rm(dir, { recursive: true, force: true })
		}
	})

	it('IdentityResolver isolates PN/LID caches per session and exposes unknown explicitly', () => {
		let now = 1000
		const idA = new IdentityResolver('sess-A', { ttlMs: 500, maxEntries: 100, nowFn: () => now })
		const idB = new IdentityResolver('sess-B', { ttlMs: 500, maxEntries: 100, nowFn: () => now })

		expect(idA.resolveCounterpart('628111222333:2@s.whatsapp.net')).toEqual({ status: 'unknown' })
		idA.registerMapping('628111222333:2@s.whatsapp.net', '999888777:0@lid')

		expect(idA.resolveCounterpart('628111222333@s.whatsapp.net')).toEqual({
			status: 'known',
			jid: '999888777@lid',
			kind: 'lid-user'
		})
		expect(idA.areSameIdentity('628111222333:5@s.whatsapp.net', '999888777@lid')).toBe(true)
		expect(idB.resolveCounterpart('628111222333@s.whatsapp.net')).toEqual({ status: 'unknown' })

		idA.invalidate('999888777@lid')
		expect(idA.resolveCounterpart('628111222333@s.whatsapp.net')).toEqual({ status: 'unknown' })

		expect(() => idA.registerMapping('not-a-jid', '999@lid')).toThrow(ZoBaileysError)
	})
})
