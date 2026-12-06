import { createCipheriv, randomBytes } from 'crypto'
import * as http from 'http'
import type { AddressInfo } from 'net'
import pino from 'pino'
import { URL } from 'url'
import { proto } from '../../WAProto/index.js'
import { WebSocketClient } from '../../src/Socket/Client'
import type { BaileysEventMap, SignalKeyStore, SocketConfig, WAMessage } from '../../src/Types'
import {
	addTransactionCapability,
	downloadEncryptedContent,
	downloadMediaMessage,
	encodeBase64EncodedStringForUpload,
	handleServerEncryptNotification,
	makeEventBuffer,
	toBuffer,
	toNumber
} from '../../src/Utils'
import { jest } from '@jest/globals'

const silentLogger = pino({ level: 'silent' })

describe('Wave W3 upstream & F08 security patches', () => {
	it('F08: removes long base64 padding without ReDoS', () => {
		expect(encodeBase64EncodedStringForUpload(`a+b/${'='.repeat(10_000)}`)).toBe('a-b_')
	})

	it('F08 + #2896: event-buffer resists __proto__ poisoning and preserves send timestamp', async () => {
		const ev = makeEventBuffer(silentLogger)
		const contacts: BaileysEventMap['contacts.upsert'][] = []
		const upserts: BaileysEventMap['messages.upsert'][] = []
		ev.on('contacts.upsert', data => contacts.push(data))
		ev.on('messages.upsert', data => upserts.push(data))

		ev.buffer()
		ev.emit('contacts.upsert', [{ id: '__proto__', name: 'safe' }])

		const key = { remoteJid: '1234567890123@s.whatsapp.net', id: 'MSG1', fromMe: true }
		ev.emit('messages.update', [{ key, update: { status: proto.WebMessageInfo.Status.READ, messageTimestamp: 1700000095 } }])
		ev.emit('messages.upsert', {
			messages: [{ key, messageTimestamp: 1700000000, message: { conversation: 'hello' } }],
			type: 'notify'
		})
		ev.flush()

		await new Promise(resolve => setTimeout(resolve, 20))
		expect(contacts).toEqual([[{ id: '__proto__', name: 'safe' }]])
		expect((Object.prototype as Record<string, unknown>).name).toBeUndefined()
		expect(upserts).toHaveLength(1)
		expect(toNumber(upserts[0]!.messages[0]!.messageTimestamp)).toBe(1700000000)
		expect(upserts[0]!.messages[0]!.status).toBe(proto.WebMessageInfo.Status.READ)
	})

	it('#2911: disposeTransactionStorage releases AsyncLocalStorage cleanly and stays reusable', async () => {
		const store: SignalKeyStore = {
			get: async () => ({}),
			set: async () => {}
		}
		const keys = addTransactionCapability(store, silentLogger, { maxCommitRetries: 2, delayBetweenTriesMs: 5 })
		await keys.transaction(async () => {}, 'tx-1')
		expect(() => keys.disposeTransactionStorage?.()).not.toThrow()
		await expect(keys.transaction(async () => 'ok', 'tx-2')).resolves.toBe('ok')
	})

	it('#2922: WebSocketClient emits error on non-101 upgrade instead of hanging', async () => {
		const server = http.createServer((_req, res) => {
			res.writeHead(503, { Connection: 'close' })
			res.end('Unavailable')
		})
		await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
		try {
			const { port } = server.address() as AddressInfo
			const client = new WebSocketClient(new URL(`ws://127.0.0.1:${port}/ws`), {
				connectTimeoutMs: 5000
			} as SocketConfig)
			const err = await new Promise<Error>((resolve, reject) => {
				const timer = setTimeout(() => reject(new Error('stuck in CONNECTING')), 2000)
				client.once('error', e => {
					clearTimeout(timer)
					resolve(e)
				})
				client.connect()
			})
			expect(err).toBeInstanceOf(Error)
			expect(client.isConnecting).toBe(false)
		} finally {
			await new Promise<void>(resolve => server.close(() => resolve()))
		}
	})

	it('#2923: downloadEncryptedContent forwards dropped connection errors via pipeline', async () => {
		const cipherKey = randomBytes(32)
		const iv = randomBytes(16)
		const cipher = createCipheriv('aes-256-cbc', cipherKey, iv)
		const encrypted = Buffer.concat([cipher.update(randomBytes(256 * 1024)), cipher.final()])
		const server = http.createServer((req, res) => {
			res.writeHead(200, { 'Content-Length': encrypted.length })
			res.write(encrypted.subarray(0, 32 * 1024), () => req.socket.destroy())
		})
		await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
		try {
			const { port } = server.address() as AddressInfo
			const stream = await downloadEncryptedContent(`http://127.0.0.1:${port}/m`, { cipherKey, iv })
			await expect(toBuffer(stream)).rejects.toThrow()
		} finally {
			server.closeAllConnections()
			await new Promise<void>(resolve => server.close(() => resolve()))
		}
	})

	it('#2910: downloadMediaMessage reads Boom output.statusCode 410 and triggers reupload', async () => {
		const fetchSpy = jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 410 }))
		const reuploadRequest = jest.fn(async (msg: WAMessage) => msg)
		const msg: WAMessage = {
			key: { remoteJid: '123@s.whatsapp.net', id: 'ID1', fromMe: false },
			message: {
				imageMessage: {
					url: 'https://mmg.whatsapp.net/v/t62.15575-24/123_456_n.enc',
					directPath: '/v/t62.15575-24/123_456_n.enc',
					mediaKey: randomBytes(32),
					mimetype: 'image/jpeg'
				}
			}
		}
		try {
			await expect(
				downloadMediaMessage(msg, 'buffer', {}, { reuploadRequest, logger: silentLogger })
			).rejects.toThrow('Failed to fetch stream')
			expect(reuploadRequest).toHaveBeenCalledTimes(1)
		} finally {
			fetchSpy.mockRestore()
		}
	})

	it('#2924: handleServerEncryptNotification handles digest and pq_count without crashing', async () => {
		const uploadPreKeys = jest.fn(async () => {})
		const query = jest.fn(async () => ({ tag: 'iq', attrs: { type: 'result' } }))
		const ctx = { query, uploadPreKeys, inFlightPreKeyLow: new Set<string>(), logger: silentLogger }

		await expect(
			handleServerEncryptNotification({ tag: 'notification', attrs: { id: 's1' }, content: [{ tag: 'pq_count', attrs: { value: '2' } }] }, ctx)
		).resolves.toEqual({ action: 'pq_count_ignored' })

		await expect(
			handleServerEncryptNotification({ tag: 'notification', attrs: { id: 's2' }, content: [{ tag: 'digest', attrs: {} }] }, ctx)
		).resolves.toEqual({ action: 'digest_ok' })

		query.mockRejectedValueOnce(Object.assign(new Error('not-found'), { data: 404 }))
		await expect(
			handleServerEncryptNotification({ tag: 'notification', attrs: { id: 's3' }, content: [{ tag: 'digest', attrs: {} }] }, ctx)
		).resolves.toEqual({ action: 'digest_missing_uploaded' })
		expect(uploadPreKeys).toHaveBeenCalledTimes(1)
	})
})
