import { describe, expect, it } from '@jest/globals'
import { EventEmitter } from 'node:events'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import {
	createZoBaileys,
	DisconnectReason,
	extractMessageText,
	type UserFacingSocketConfig,
	type WASocket,
	ZoBaileysClient,
	ZoBaileysError
} from '../../src'

interface CapturedRelayCall {
	jid: string
	message: unknown
	options: Record<string, unknown>
}

interface CapturedSendCall {
	jid: string
	content: Record<string, unknown>
	options?: Record<string, unknown>
}

function createMockSocketHarness() {
	const ev = new EventEmitter()
	const sentMessages: CapturedSendCall[] = []
	const relayedMessages: CapturedRelayCall[] = []
	const presenceUpdates: Array<{ type: string; jid?: string }> = []
	const pairingRequests: Array<{ phone: string; custom?: string }> = []
	let endCalled = 0

	const mockSock = {
		user: { id: '15550001111@s.whatsapp.net', name: 'ZoBaileys Bot' },
		ev,
		sendMessage: async (jid: string, content: Record<string, unknown>, options?: Record<string, unknown>) => {
			sentMessages.push({ jid, content, options })
			return { key: { id: `MSG-${sentMessages.length}`, remoteJid: jid, fromMe: true } }
		},
		relayMessage: async (jid: string, message: unknown, options: Record<string, unknown>) => {
			relayedMessages.push({ jid, message, options })
			return `RELAY-${relayedMessages.length}`
		},
		sendPresenceUpdate: async (type: string, jid?: string) => {
			presenceUpdates.push({ type, jid })
		},
		requestPairingCode: async (phone: string, custom?: string) => {
			pairingRequests.push({ phone, custom })
			return 'ABCD-1234'
		},
		end: async () => {
			endCalled += 1
		}
	}

	return {
		ev,
		sentMessages,
		relayedMessages,
		presenceUpdates,
		pairingRequests,
		getEndCount: () => endCalled,
		socketFactory: (_cfg: UserFacingSocketConfig) => mockSock as unknown as WASocket
	}
}

describe('ZoBaileys Easy Client Facade (createZoBaileys)', () => {
	it('enables experimental features by default and throws ERR_LIFECYCLE_STATE before connect()', async () => {
		const client = await createZoBaileys({
			auth: { type: 'memory' },
			logging: { level: 'silent' },
			fetchLatestVersion: false
		})

		expect(client.registry.isEnabled('RICH-NATIVE-FLOW-BUTTONS')).toBe(true)
		expect(client.registry.isEnabled('RICH-CAROUSEL')).toBe(true)
		expect(client.isConnected()).toBe(false)
		expect(() => client.raw).toThrow(ZoBaileysError)
	})

	it('respects experimental=false with text fallback and atomic-file encrypted storage', async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'zobaileys-client-'))
		try {
			const harness = createMockSocketHarness()
			const wa = new ZoBaileysClient({
				sessionId: 'encrypted-session',
				auth: { type: 'atomic-file', dir: tmpDir, encryptionKey: randomBytes(32) },
				experimental: false,
				fallback: 'text',
				fetchLatestVersion: false,
				logging: { level: 'silent' },
				socketFactory: harness.socketFactory
			})

			await wa.connect()
			harness.ev.emit('connection.update', { connection: 'open' })
			expect(wa.isConnected()).toBe(true)

			const res = await wa.sendButtons('15551234567@s.whatsapp.net', {
				body: 'Pick one option',
				buttons: [{ type: 'reply', id: 'opt-1', displayText: 'Option 1' }]
			})
			expect(res.usedFallback).toBe(true)
			expect(harness.sentMessages.length).toBe(1)
			expect(String(harness.sentMessages[0]?.content.text)).toContain('Pick one option')
			expect(wa.metrics.snapshot().fallbacksApplied).toBe(1)

			await wa.disconnect()
		} finally {
			await fs.rm(tmpDir, { recursive: true, force: true })
		}
	})

	it('handles QR, pairing-code sanitization, ready event, incoming messages, interactive parsing & dedup', async () => {
		const harness = createMockSocketHarness()
		const wa = await createZoBaileys({
			auth: { type: 'memory' },
			pairing: { mode: 'code', phoneNumber: '+62 812-3456-7890' },
			logging: { level: 'silent' },
			fetchLatestVersion: false,
			socketFactory: harness.socketFactory
		})

		const pairingCodes: string[] = []
		const readyUsers: Array<{ id: string; name?: string }> = []
		const receivedTexts: string[] = []
		const interactiveIds: string[] = []

		wa.on('pairing-code', code => pairingCodes.push(code))
		wa.on('ready', user => readyUsers.push(user))
		wa.on('message', async ctx => {
			receivedTexts.push(ctx.text)
			if (ctx.text === '!ping') {
				await ctx.reply('pong!')
				await ctx.react('🔥')
			}
		})
		wa.on('interactive', resp => interactiveIds.push(resp.selectedId))

		await wa.connect()
		harness.ev.emit('connection.update', { qr: 'mock-qr-payload' })
		await new Promise(resolve => setTimeout(resolve, 10))
		expect(harness.pairingRequests).toEqual([{ phone: '6281234567890', custom: undefined }])
		expect(pairingCodes).toEqual(['ABCD-1234'])

		harness.ev.emit('connection.update', { connection: 'open' })
		expect(readyUsers).toEqual([{ id: '15550001111@s.whatsapp.net', name: 'ZoBaileys Bot' }])

		const pingMsg = {
			key: { id: 'M1', remoteJid: '15552223333@s.whatsapp.net', fromMe: false },
			message: { conversation: '!ping' },
			pushName: 'Alice'
		}
		harness.ev.emit('messages.upsert', { type: 'notify', messages: [pingMsg, pingMsg] })
		await new Promise(resolve => setTimeout(resolve, 15))

		expect(receivedTexts).toEqual(['!ping'])
		expect(wa.metrics.snapshot().eventsDeduplicated).toBe(1)
		expect(harness.sentMessages.some(m => m.content.text === 'pong!')).toBe(true)
		expect(harness.sentMessages.some(m => (m.content.react as { text?: string })?.text === '🔥')).toBe(true)

		harness.ev.emit('messages.upsert', {
			type: 'notify',
			messages: [
				{
					key: { id: 'M2', remoteJid: '120363000111222333@g.us', participant: '15552223333@s.whatsapp.net' },
					message: {
						interactiveResponseMessage: {
							body: { text: 'Confirmed' },
							nativeFlowResponseMessage: {
								name: 'galaxy_message',
								paramsJson: JSON.stringify({ id: 'btn_confirm', title: 'Confirmed' })
							}
						}
					}
				}
			]
		})
		await new Promise(resolve => setTimeout(resolve, 10))
		expect(interactiveIds).toEqual(['btn_confirm'])

		await wa.disconnect()
	})

	it('sends buttons, polls, AI rich cards, pins (with edit=2 attribute), typing presence, invoices & call cards', async () => {
		const harness = createMockSocketHarness()
		const wa = await createZoBaileys({
			auth: { type: 'memory' },
			logging: { level: 'silent' },
			fetchLatestVersion: false,
			socketFactory: harness.socketFactory
		})
		await wa.connect()
		harness.ev.emit('connection.update', { connection: 'open' })

		await wa.sendButtons('15551110000@s.whatsapp.net', {
			body: 'Choose action',
			buttons: [{ type: 'reply', id: 'go', displayText: 'Go' }]
		})
		await wa.sendPoll('15551110000@s.whatsapp.net', {
			name: 'Lunch?',
			options: ['Ramen', 'Tacos']
		})
		await wa.sendPoll('15551110000@s.whatsapp.net', {
			name: 'Dinner?',
			values: ['Sushi', 'Pizza']
		})
		await wa.sendAIRich('15551110000@s.whatsapp.net', {
			renderMode: 'interactive_card',
			blocks: [{ type: 'text', text: 'Structured AI card' }]
		})
		await wa.pinMessage(
			'15551110000@s.whatsapp.net',
			{ id: 'TARGET-1', remoteJid: '15551110000@s.whatsapp.net', fromMe: false },
			86400
		)
		await wa.sendInvoice('15551110000@s.whatsapp.net', { note: 'Monthly subscription invoice' })
		await wa.sendCallLinkCard('15551110000@s.whatsapp.net', { callType: 'audio', token: 'ABC123XYZ' })
		await wa.typing('15551110000@s.whatsapp.net', 0)

		expect(harness.relayedMessages.length).toBe(7)
		const pinRelay = harness.relayedMessages[4]
		expect(pinRelay?.options.additionalAttributes).toEqual({ edit: '2' })
		expect(harness.presenceUpdates.map(p => p.type)).toEqual(['available', 'composing', 'paused'])

		await wa.disconnect()
		expect(harness.getEndCount()).toBe(1)
	})

	it('schedules auto-reconnect on retryable disconnect and stops cleanly after disconnect() or loggedOut', async () => {
		let sockCount = 0
		let latestEv = new EventEmitter()
		const wa = await createZoBaileys({
			auth: { type: 'memory' },
			reconnect: { baseDelayMs: 5, maxDelayMs: 10, jitterRatio: 0, maxAttempts: 3 },
			logging: { level: 'silent' },
			fetchLatestVersion: false,
			socketFactory: () => {
				sockCount += 1
				latestEv = new EventEmitter()
				return {
					user: { id: '15550001111@s.whatsapp.net' },
					ev: latestEv,
					end: async () => {}
				} as unknown as WASocket
			}
		})

		const disconnects: Array<{ shouldReconnect: boolean }> = []
		wa.on('disconnected', info => disconnects.push({ shouldReconnect: info.shouldReconnect }))

		await wa.connect()
		latestEv.emit('connection.update', { connection: 'open' })
		latestEv.emit('connection.update', {
			connection: 'close',
			lastDisconnect: { error: { output: { statusCode: DisconnectReason.connectionLost } } }
		})

		await new Promise(resolve => setTimeout(resolve, 40))
		expect(sockCount).toBe(2)
		expect(disconnects[0]?.shouldReconnect).toBe(true)

		latestEv.emit('connection.update', {
			connection: 'close',
			lastDisconnect: { error: { output: { statusCode: DisconnectReason.loggedOut } } }
		})
		await new Promise(resolve => setTimeout(resolve, 20))
		expect(wa.getState()).toBe('fatal')
		expect(disconnects[1]?.shouldReconnect).toBe(false)
	})

	it('extracts text cleanly across nested ephemeral and viewOnce wrappers', () => {
		expect(
			extractMessageText({
				ephemeralMessage: {
					message: {
						viewOnceMessageV2: {
							message: {
								imageMessage: { caption: 'Nested caption' }
							}
						}
					}
				}
			})
		).toBe('Nested caption')
		expect(extractMessageText(null)).toBe('')
	})
})
