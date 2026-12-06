import { promises as fs } from 'fs'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'
import {
	AtomicFileAuthAdapter,
	BoundedMediaFetcher,
	ZoBaileysError,
	computeDeterministicWaveform,
	guardOptionalLinkPreviewUrl,
	isPrivateOrReservedIp,
	validateAndResolveSafeMediaUrl
} from '../../src/index'

describe('Phase 1.5 Hardening Regressions (HYP-002, HYP-003, HYP-004, Waveform)', () => {
	const tmpDirs: string[] = []
	const servers: http.Server[] = []

	afterEach(async () => {
		while (servers.length > 0) {
			const s = servers.pop()
			if (s) {
				await new Promise<void>(resolve => s.close(() => resolve()))
			}
		}

		while (tmpDirs.length > 0) {
			const dir = tmpDirs.pop()
			if (dir) {
				await fs.rm(dir, { recursive: true, force: true })
			}
		}
	})

	async function makeDir(prefix: string): Promise<string> {
		const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix))
		tmpDirs.push(dir)
		return dir
	}

	it('HYP-002: recovers interrupted WAL, fails closed on torn WAL and corrupt lockfile, and cleans dead PID locks', async () => {
		const dir = await makeDir('zobaileys-wal-')
		const adapter1 = new AtomicFileAuthAdapter(dir)
		await adapter1.setKeys({ session: { s1: new Uint8Array([1, 2, 3]) } })

		// 1. Interrupted multi-file WAL recovery
		const s1Path = path.join(dir, 'session-s1.json')
		const originalRaw = await fs.readFile(s1Path)
		const s2Path = path.join(dir, 'session-s2.json')
		await fs.writeFile(
			path.join(dir, '.tx-wal.json'),
			JSON.stringify({
				txId: 'crashed-tx',
				pid: 999999,
				startedAt: new Date().toISOString(),
				backups: [
					{ path: s1Path, prevBase64: originalRaw.toString('base64') },
					{ path: s2Path, prevBase64: null }
				]
			}),
			{ mode: 0o600 }
		)
		await fs.writeFile(s1Path, '{"corruptPartial":true}', { mode: 0o600 })
		await fs.writeFile(s2Path, '{"orphanNewFile":true}', { mode: 0o600 })

		const adapter2 = new AtomicFileAuthAdapter(dir)
		const recovered = await adapter2.getKeys('session', ['s1', 's2'])
		expect(Buffer.from(recovered.s1!)).toEqual(Buffer.from([1, 2, 3]))
		expect(recovered.s2).toBeUndefined()
		await expect(fs.access(s2Path)).rejects.toThrow()

		// 2. Concurrent active lock rejects second transaction
		const tx1 = await adapter1.beginTransaction()
		await expect(adapter2.beginTransaction()).rejects.toMatchObject({ reasonCode: 'ERR_STORAGE_TX' })
		await tx1.rollback()

		// 3. Stale dead-PID lock is recovered safely
		await fs.writeFile(
			path.join(dir, '.zobaileys.lock'),
			JSON.stringify({ pid: 9999999, procStartTicks: '1', ownerTag: 'dead', acquiredAt: '2026-01-01T00:00:00Z' }),
			{ mode: 0o600 }
		)
		const txAfterDead = await adapter2.beginTransaction()
		await txAfterDead.rollback()

		// 4. Corrupt/ambiguous lockfile fails closed
		await fs.writeFile(path.join(dir, '.zobaileys.lock'), '{torn-lock', { mode: 0o600 })
		await expect(adapter2.beginTransaction()).rejects.toMatchObject({ reasonCode: 'ERR_STORAGE_TX' })
		await fs.unlink(path.join(dir, '.zobaileys.lock'))

		// 5. Torn WAL fails closed rather than dropping or overwriting state
		await fs.writeFile(path.join(dir, '.tx-wal.json'), '{torn-wal-json', { mode: 0o600 })
		await expect(adapter2.recoverPendingTransactions()).rejects.toMatchObject({ reasonCode: 'ERR_STORAGE_TX' })
	})

	it('HYP-003: resolves and pins validated IP once per hop, blocks loopback/IPv6-mapped SSRF, and enforces maxBytes on local stream', async () => {
		expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true)
		expect(isPrivateOrReservedIp('::ffff:7f00:1')).toBe(true)
		expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true)

		let dnsCalls = 0
		const target = await validateAndResolveSafeMediaUrl('https://cdn.example.org/media.bin', {
			dnsLookup: async () => {
				dnsCalls += 1
				return [{ address: '93.184.216.34', family: 4 }]
			}
		})
		expect(target.pinnedAddress).toBe('93.184.216.34')
		expect(target.family).toBe(4)
		expect(dnsCalls).toBe(1)

		// Redirect / rebinding to private IP is rejected before outbound socket connect
		const fetcher = new BoundedMediaFetcher(2)
		let hopCount = 0
		await expect(
			fetcher.fetch('https://cdn.example.org/redirect-to-internal', {
				dnsLookup: async () => {
					hopCount += 1
					return hopCount === 1
						? [{ address: '93.184.216.34', family: 4 }]
						: [{ address: '127.0.0.1', family: 4 }]
				},
				fetchImpl: async () =>
					new Response(null, {
						status: 302,
						headers: { location: 'https://rebound.example.org/secret' }
					})
			})
		).rejects.toMatchObject({ reasonCode: 'ERR_SSRF_BLOCKED' })

		// Local loopback direct URL blocked by default SSRF guard
		await expect(fetcher.fetch('http://127.0.0.1:9999/secret', { allowHttp: true })).rejects.toMatchObject({
			reasonCode: 'ERR_SSRF_BLOCKED'
		})

		// Local HTTP server fixture for streaming maxBytes enforcement via injected fetch
		const srv = http.createServer((_req, res) => {
			res.writeHead(200, { 'content-type': 'application/octet-stream' })
			res.end(Buffer.alloc(4096, 0x41))
		})
		await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
		servers.push(srv)
		const addr = srv.address() as { port: number }

		await expect(
			fetcher.fetch('https://fixture.example.org/oversized.bin', {
				maxBytes: 512,
				useTempFile: true,
				dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
				fetchImpl: () => globalThis.fetch(`http://127.0.0.1:${addr.port}/oversized.bin`)
			})
		).rejects.toMatchObject({ reasonCode: 'ERR_MEDIA_LIMIT' })
	})

	it('HYP-004 & MED-AUDIO-NORM-WAVEFORM: guards link-preview-js and computes deterministic bounded waveform', async () => {
		await expect(guardOptionalLinkPreviewUrl('https://example.org/article')).rejects.toMatchObject({
			reasonCode: 'ERR_FEATURE_DISABLED'
		})

		await expect(
			guardOptionalLinkPreviewUrl('http://127.0.0.1/admin', {
				allowUnpinnedLinkPreview: true,
				allowHttp: true
			})
		).rejects.toBeInstanceOf(ZoBaileysError)

		const ok = await guardOptionalLinkPreviewUrl('https://example.org/article', {
			allowUnpinnedLinkPreview: true,
			dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }]
		})
		expect(ok.pinnedAddress).toBe('93.184.216.34')

		const samples = new Int16Array(1024)
		for (let i = 0; i < samples.length; i++) {
			samples[i] = Math.round(Math.sin(i / 8) * 16000)
		}

		const wf1 = computeDeterministicWaveform(samples, 64)
		const wf2 = computeDeterministicWaveform(samples, 64)
		expect(wf1).toEqual(wf2)
		expect(wf1.length).toBe(64)
		expect(Math.max(...wf1)).toBeLessThanOrEqual(100)
		expect(computeDeterministicWaveform(new Float32Array(0), 16)).toEqual(new Uint8Array(16))
	})
})
