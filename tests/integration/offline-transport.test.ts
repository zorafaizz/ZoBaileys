import type { AddressInfo } from 'net'
import { URL } from 'url'
import { WebSocketServer } from 'ws'
import { LifecycleStateMachine } from '../../src/Extensions'
import { WebSocketClient } from '../../src/Socket/Client'
import type { SocketConfig } from '../../src/Types'

describe('Wave W6 offline transport integration (local fake WebSocket server)', () => {
	it('connects, correlates request/response frames, recovers across simulated drop, and shuts down cleanly', async () => {
		let connectionSeq = 0
		const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 })
		await new Promise<void>(resolve => wss.once('listening', resolve))
		const { port } = wss.address() as AddressInfo

		wss.on('connection', ws => {
			const seq = ++connectionSeq
			ws.on('message', raw => {
				const text = raw.toString()
				if (text === 'DROP_ONCE' && seq === 1) {
					ws.terminate()
					return
				}

				const parsed = JSON.parse(text) as { id: string; op: string }
				ws.send(JSON.stringify({ id: parsed.id, ok: true, seq }))
			})
		})

		const fsm = new LifecycleStateMachine('ws-int-1', { baseDelayMs: 20, maxDelayMs: 80, maxAttempts: 4 }, () => 0.5)
		let activeClient: WebSocketClient | undefined

		const openClient = async () => {
			fsm.beginConnect()
			const client = new WebSocketClient(new URL(`ws://127.0.0.1:${port}`), {
				connectTimeoutMs: 5000
			} as SocketConfig)
			await new Promise<void>((resolve, reject) => {
				client.once('open', () => {
					fsm.markOpen()
					resolve()
				})
				client.once('error', reject)
				client.connect()
			})
			activeClient = client
			return client
		}

		try {
			await openClient()
			expect(fsm.getState()).toBe('open')

			// Simulate first transport drop -> reconnect via LifecycleStateMachine
			const closedPromise = new Promise<void>(resolve => activeClient!.once('close', () => resolve()))
			activeClient!.send(Buffer.from('DROP_ONCE'))
			await closedPromise

			const reconnected = await fsm.scheduleReconnect('retryable-network', async () => {
				await openClient()
			})
			expect(reconnected).toBe(true)
			await new Promise(resolve => setTimeout(resolve, 60))
			expect(fsm.getState()).toBe('open')
			expect(connectionSeq).toBe(2)

			// Verify correlated round-trip on recovered socket
			const reply = await new Promise<{ id: string; ok: boolean; seq: number }>(resolve => {
				activeClient!.once('message', buf => resolve(JSON.parse(buf.toString())))
				activeClient!.send(Buffer.from(JSON.stringify({ id: 'req-42', op: 'ping' })))
			})
			expect(reply).toEqual({ id: 'req-42', ok: true, seq: 2 })

			// Explicit shutdown closes socket cleanly without resurrecting
			await activeClient!.close()
			await fsm.shutdown()
			expect(fsm.getState()).toBe('closed')
		} finally {
			await activeClient?.close().catch(() => {})
			await new Promise<void>(resolve => wss.close(() => resolve()))
		}
	})
})
