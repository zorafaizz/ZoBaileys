import { jest } from '@jest/globals'
import http from 'http'
import https from 'https'
import net from 'net'
import pino from 'pino'
import {
	buildNativeFlowButtonsMessage,
	createDefaultFeatureRegistry,
	createRedactedLogger,
	IdentityResolver,
	LifecycleStateMachine,
	MemoryAuthAdapter
} from '../../src/Extensions'

describe('Wave W6 security & zero-side-effects suite', () => {
	it('import, registry init, builders, lifecycle, and storage trigger zero outbound network requests', async () => {
		const fetchSpy = jest.spyOn(globalThis, 'fetch')
		const httpReqSpy = jest.spyOn(http.Agent.prototype, 'createConnection')
		const httpsReqSpy = jest.spyOn(https.Agent.prototype, 'createConnection')
		const netConnectSpy = jest.spyOn(net.Socket.prototype, 'connect')

		try {
			const reg = createDefaultFeatureRegistry()
			const fsm = new LifecycleStateMachine('sec-1')
			const id = new IdentityResolver('sec-1')
			const store = new MemoryAuthAdapter()
			const built = buildNativeFlowButtonsMessage(
				{ body: 'Hello', buttons: [{ type: 'reply', id: '1', displayText: 'Hi' }] },
				{ registry: reg, fallback: 'text' }
			)

			expect(built.usedFallback).toBe(true)
			expect(fsm.getState()).toBe('initial')
			expect(id.resolveCounterpart('6281234567890@s.whatsapp.net')).toEqual({ status: 'unknown' })
			expect(await store.getCreds()).toBeNull()

			expect(fetchSpy).not.toHaveBeenCalled()
			expect(httpReqSpy).not.toHaveBeenCalled()
			expect(httpsReqSpy).not.toHaveBeenCalled()
			expect(netConnectSpy).not.toHaveBeenCalled()
		} finally {
			fetchSpy.mockRestore()
			httpReqSpy.mockRestore()
			httpsReqSpy.mockRestore()
			netConnectSpy.mockRestore()
		}
	})

	it('default redacted logger never leaks credentials, private keys, full phone numbers, or message text', () => {
		const logs: unknown[] = []
		const base = {
			level: 'info',
			child: () => base,
			trace: (o: unknown, m?: string) => logs.push({ o, m }),
			debug: (o: unknown, m?: string) => logs.push({ o, m }),
			info: (o: unknown, m?: string) => logs.push({ o, m }),
			warn: (o: unknown, m?: string) => logs.push({ o, m }),
			error: (o: unknown, m?: string) => logs.push({ o, m })
		} as unknown as ReturnType<typeof pino>

		const log = createRedactedLogger(base, 'tenant-1')
		log.warn(
			{
				creds: { noiseKey: { private: Buffer.from('PRIVATE_NOISE_KEY') }, advSecretKey: 'ADV_SECRET_XYZ' },
				mediaKey: Buffer.from('MEDIA_SECRET'),
				participant: '6289876543210:4@s.whatsapp.net',
				caption: 'Confidential user text'
			},
			'relaying for 6289876543210@s.whatsapp.net'
		)

		const serialized = JSON.stringify(logs)
		expect(serialized).not.toContain('PRIVATE_NOISE_KEY')
		expect(serialized).not.toContain('ADV_SECRET_XYZ')
		expect(serialized).not.toContain('MEDIA_SECRET')
		expect(serialized).not.toContain('6289876543210')
		expect(serialized).not.toContain('Confidential user text')
	})
})
