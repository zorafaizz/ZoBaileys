import { promises as fs } from 'fs'
import * as http from 'http'
import type { AddressInfo } from 'net'
import * as os from 'os'
import * as path from 'path'
import {
	BoundedMediaFetcher,
	detectOptionalMediaCapabilities,
	isPrivateOrReservedIp,
	sniffMagicMime,
	validateSafeMediaUrl,
	ZoBaileysError
} from '../../src/Extensions'

describe('Wave W4 SSRF validation & bounded media fetching', () => {
	it('blocks private, loopback, link-local, metadata, CGNAT, ULA, and IPv4-mapped IPv6 addresses', async () => {
		for (const ip of [
			'127.0.0.1',
			'10.0.0.5',
			'172.16.0.1',
			'192.168.1.1',
			'169.254.169.254',
			'100.64.0.1',
			'::1',
			'fe80::1',
			'fc00::1',
			'::ffff:127.0.0.1',
			'::ffff:7f00:1'
		]) {
			expect(isPrivateOrReservedIp(ip)).toBe(true)
			await expect(validateSafeMediaUrl(`https://${ip.includes(':') ? `[${ip}]` : ip}/file`)).rejects.toThrow(
				ZoBaileysError
			)
		}

		expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false)
		await expect(validateSafeMediaUrl('file:///etc/passwd')).rejects.toThrow(ZoBaileysError)
		await expect(validateSafeMediaUrl('http://localhost/test', { allowHttp: true })).rejects.toThrow(ZoBaileysError)
		await expect(
			validateSafeMediaUrl('https://evil.example/img.png', {
				dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }]
			})
		).rejects.toThrow(ZoBaileysError)
	})

	it('enforces maxBytes, timeoutMs, redirect SSRF checks, MIME sniff, and cleans up temp dirs on all branches', async () => {
		const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00])
		expect(sniffMagicMime(pngMagic)).toBe('image/png')

		const server = http.createServer((req, res) => {
			if (req.url === '/ok') {
				res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': pngMagic.length })
				res.end(pngMagic)
			} else if (req.url === '/big') {
				res.writeHead(200, { 'Content-Type': 'image/png' })
				res.end(Buffer.alloc(4096, 1))
			} else if (req.url === '/redir-ssrf') {
				res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' })
				res.end()
			} else if (req.url === '/slow') {
				setTimeout(() => {
					res.writeHead(200)
					res.end('late')
				}, 500)
			}
		})
		await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
		try {
			const { port } = server.address() as AddressInfo
			const fetcher = new BoundedMediaFetcher(2)

			// Inject DNS lookup returning a public IP only for a synthetic host while routing fetch to local server
			const publicDns = async () => [{ address: '93.184.216.34', family: 4 }]
			const localFetch: typeof fetch = (input, init) => {
				const u = new URL(input.toString())
				u.hostname = '127.0.0.1'
				u.port = String(port)
				u.protocol = 'http:'
				return globalThis.fetch(u.toString(), init)
			}

			const beforeTmp = (await fs.readdir(os.tmpdir())).filter(f => f.startsWith('zobaileys-media-'))
			const okRes = await fetcher.fetch('https://cdn.example.org/ok', {
				dnsLookup: publicDns,
				fetchImpl: localFetch,
				maxBytes: 1024,
				useTempFile: true
			})
			expect(okRes.mimeType).toBe('image/png')
			expect(okRes.bytesRead).toBe(pngMagic.length)

			await expect(
				fetcher.fetch('https://cdn.example.org/big', {
					dnsLookup: publicDns,
					fetchImpl: localFetch,
					maxBytes: 512,
					useTempFile: true
				})
			).rejects.toThrow(ZoBaileysError)

			await expect(
				fetcher.fetch('https://cdn.example.org/redir-ssrf', {
					allowHttp: true,
					dnsLookup: publicDns,
					fetchImpl: localFetch
				})
			).rejects.toThrow(ZoBaileysError)

			await expect(
				fetcher.fetch('https://cdn.example.org/slow', {
					dnsLookup: publicDns,
					fetchImpl: localFetch,
					timeoutMs: 50
				})
			).rejects.toThrow(ZoBaileysError)

			const afterTmp = (await fs.readdir(os.tmpdir())).filter(f => f.startsWith('zobaileys-media-'))
			expect(afterTmp.length).toBeLessThanOrEqual(beforeTmp.length)

			// Ensure optional peer dependency detector never throws when peers are absent
			const caps = await detectOptionalMediaCapabilities()
			expect(typeof caps.sharp).toBe('boolean')
			expect(typeof caps.audioDecode).toBe('boolean')
		} finally {
			server.closeAllConnections()
			await new Promise<void>(resolve => server.close(() => resolve()))
		}
	})
})
