import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
	AtomicFileAuthAdapter,
	BoundedMediaFetcher,
	buildNativeFlowButtonsMessage,
	classifyAmbiguousSendOutcome,
	createDefaultFeatureRegistry,
	detectOptionalMediaCapabilities,
	EventDeduplicator,
	IdentityResolver,
	LifecycleStateMachine,
	LocalMetricsCollector,
	MemoryAuthAdapter,
	ZoBaileysError
} from '../../src/Extensions'
import { initAuthCreds } from '../../src/Utils'

describe('Wave W6 fault-injection & invariant suite (Section 9.2)', () => {
	it('concurrent reconnect calls create at most one active reconnect loop', async () => {
		const fsm = new LifecycleStateMachine('inv-reconn', { baseDelayMs: 25, maxDelayMs: 50, maxAttempts: 5 }, () => 0.5)
		fsm.beginConnect()
		fsm.markOpen()

		let attempts = 0
		await Promise.all([
			fsm.scheduleReconnect('retryable-network', async () => {
				attempts++
				fsm.markOpen()
			}),
			fsm.scheduleReconnect('retryable-network', async () => {
				attempts++
			}),
			fsm.scheduleReconnect('retryable-network', async () => {
				attempts++
			})
		])

		await new Promise(resolve => setTimeout(resolve, 60))
		expect(attempts).toBe(1)
		await fsm.shutdown()
	})

	it('explicit shutdown cancels scheduled reconnect and aborts signal deterministically', async () => {
		const fsm = new LifecycleStateMachine('inv-shut', { baseDelayMs: 200, maxDelayMs: 500 }, () => 0.5)
		const sig = fsm.beginConnect()
		let ranAfterShutdown = false
		await fsm.scheduleReconnect('retryable-network', async () => {
			ranAfterShutdown = true
		})
		await fsm.shutdown()
		expect(sig.aborted).toBe(true)
		expect(fsm.getState()).toBe('closed')
		await new Promise(resolve => setTimeout(resolve, 250))
		expect(ranAfterShutdown).toBe(false)
	})

	it('concurrent storage writes are serialized and failed transactions roll back atomically', async () => {
		const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'zb-fault-'))
		try {
			const store = new AtomicFileAuthAdapter(dir)
			await store.setCreds(initAuthCreds())

			// Concurrent writes to distinct keys remain intact
			await Promise.all(
				Array.from({ length: 10 }, (_, i) =>
					store.setKeys({ session: { [`u${i}@s.whatsapp.net`]: Buffer.from(`v${i}`) } })
				)
			)
			const loaded = await store.getKeys('session', ['u0@s.whatsapp.net', 'u9@s.whatsapp.net'])
			expect(Buffer.from(loaded['u0@s.whatsapp.net']!).toString()).toBe('v0')
			expect(Buffer.from(loaded['u9@s.whatsapp.net']!).toString()).toBe('v9')

			// Failed transaction does not leave partial state
			let count = 0
			const faultAdapter = new AtomicFileAuthAdapter(dir, {
				beforeCommitRenameHook: () => {
					count++
					if (count === 2) throw new Error('simulated crash mid-commit')
				}
			})
			const tx = await faultAdapter.beginTransaction()
			await tx.setKeys({ session: { 'k1@s.whatsapp.net': Buffer.from('A'), 'k2@s.whatsapp.net': Buffer.from('B') } })
			await expect(tx.commit()).rejects.toThrow(ZoBaileysError)
			expect(await store.getKeys('session', ['k1@s.whatsapp.net', 'k2@s.whatsapp.net'])).toEqual({})
		} finally {
			await fs.rm(dir, { recursive: true, force: true })
		}
	})

	it('multi-session isolation prevents cross-session key, identity, dedup, and metric leakage', async () => {
		const storeA = new MemoryAuthAdapter()
		const storeB = new MemoryAuthAdapter()
		const idA = new IdentityResolver('A')
		const idB = new IdentityResolver('B')
		const dedupA = new EventDeduplicator('A')
		const dedupB = new EventDeduplicator('B')
		const metA = new LocalMetricsCollector('A')
		const metB = new LocalMetricsCollector('B')

		await storeA.setKeys({ session: { 'x@s.whatsapp.net': Buffer.from('secret-A') } })
		idA.registerMapping('6281111111111@s.whatsapp.net', '10001@lid')
		dedupA.seenOrRecord('messages.upsert', 'chat1:msg1')
		metA.incrementError('ERR_VALIDATION')

		expect(await storeB.getKeys('session', ['x@s.whatsapp.net'])).toEqual({})
		expect(idB.resolveCounterpart('6281111111111@s.whatsapp.net')).toEqual({ status: 'unknown' })
		expect(dedupB.seenOrRecord('messages.upsert', 'chat1:msg1')).toBe(false)
		expect(metB.snapshot().errorsTotal).toBe(0)
	})

	it('deduplicates identical event identities without suppressing distinct legitimate events', () => {
		const dedup = new EventDeduplicator('sess-d', { ttlMs: 5000, maxEntries: 100 })
		expect(dedup.seenOrRecord('messages.upsert', 'c1:m1')).toBe(false)
		expect(dedup.seenOrRecord('messages.upsert', 'c1:m1')).toBe(true)
		expect(dedup.seenOrRecord('messages.upsert', 'c1:m2')).toBe(false)
		expect(dedup.seenOrRecord('messages.update', 'c1:m1')).toBe(false)
	})

	it('ambiguous send timeout never authorizes automatic fallback retransmission', () => {
		const reg = createDefaultFeatureRegistry()
		// Pre-send fallback is explicit
		const preSend = buildNativeFlowButtonsMessage(
			{ body: 'Test', buttons: [{ type: 'reply', id: '1', displayText: 'OK' }] },
			{ registry: reg, fallback: 'text' }
		)
		expect(preSend.usedFallback).toBe(true)

		// Post-send ambiguous timeout explicitly refuses auto-fallback
		const err = classifyAmbiguousSendOutcome('MSG-AMBIG-1')
		expect(err.reasonCode).toBe('ERR_AMBIGUOUS_OUTCOME')
		expect(err.details?.allowAutoFallback).toBe(false)
		expect(err.retryable).toBe(false)
	})

	it('oversized media fails with bounded work and missing optional peer deps never break core flows', async () => {
		const fetcher = new BoundedMediaFetcher(1)
		const bigBody = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(new Uint8Array(2048))
				controller.close()
			}
		})
		await expect(
			fetcher.fetch('https://cdn.example.org/huge.bin', {
				dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
				fetchImpl: async () => new Response(bigBody, { status: 200, headers: { 'content-type': 'application/octet-stream' } }),
				maxBytes: 256
			})
		).rejects.toThrow(ZoBaileysError)

		const caps = await detectOptionalMediaCapabilities()
		expect(caps).toHaveProperty('sharp')
		expect(caps).toHaveProperty('audioDecode')
	})
})
