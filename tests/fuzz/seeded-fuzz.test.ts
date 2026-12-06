import { proto } from '../../WAProto/index.js'
import { buildNativeFlowButtonsMessage, validateSafeMediaUrl, ZoBaileysError } from '../../src/Extensions'
import { decodeBinaryNode, jidDecode } from '../../src/WABinary'

/**
 * Deterministic Xorshift32 PRNG for reproducible fuzz seeds.
 */
function makeRng(seed: number) {
	let state = seed >>> 0 || 1
	return () => {
		state ^= state << 13
		state ^= state >>> 17
		state ^= state << 5
		return (state >>> 0) / 0x100000000
	}
}

function randomBytesSeeded(rng: () => number, len: number): Buffer {
	const buf = Buffer.allocUnsafe(len)
	for (let i = 0; i < len; i++) {
		buf[i] = Math.floor(rng() * 256)
	}

	return buf
}

describe('Wave W6 bounded seeded property/fuzz suite (seed=0x5A0BA11E)', () => {
	const SEED = 0x5a0ba11e

	it('proto.Message.decode & decodeBinaryNode handle arbitrary bounded payloads safely without process crash', async () => {
		const rng = makeRng(SEED)
		for (let i = 0; i < 200; i++) {
			const len = Math.floor(rng() * 256)
			const bytes = randomBytesSeeded(rng, len)

			try {
				proto.Message.decode(bytes)
			} catch (err) {
				expect(typeof (err as Error)?.message).toBe('string')
			}

			try {
				await decodeBinaryNode(bytes)
			} catch (err) {
				expect(typeof (err as Error)?.message).toBe('string')
			}
		}
	})

	it('jidDecode & validateSafeMediaUrl handle malformed inputs deterministically', async () => {
		const rng = makeRng(SEED + 1)
		const alphabet = 'abc0123456789@.:/_-!#$%[]'
		for (let i = 0; i < 150; i++) {
			const s = Array.from({ length: 1 + Math.floor(rng() * 48) }, () => alphabet[Math.floor(rng() * alphabet.length)]).join('')
			const decoded = jidDecode(s)
			if (decoded) {
				expect(typeof decoded.server).toBe('string')
			}

			await expect(validateSafeMediaUrl(s, { dnsLookup: async () => [] })).rejects.toThrow(ZoBaileysError)
		}
	})

	it('buildNativeFlowButtonsMessage rejects oversized/empty fuzzed inputs cleanly with ZoBaileysError', () => {
		const rng = makeRng(SEED + 2)
		for (let i = 0; i < 50; i++) {
			const count = Math.floor(rng() * 16)
			const buttons = Array.from({ length: count }, (_, idx) => ({
				type: 'reply' as const,
				id: `id_${idx}`,
				displayText: `Btn ${idx}`
			}))
			if (count >= 1 && count <= 10) {
				const out = buildNativeFlowButtonsMessage({ body: 'Valid body', buttons })
				expect(out.encodedByteLength).toBeGreaterThan(0)
			} else {
				expect(() => buildNativeFlowButtonsMessage({ body: 'Valid body', buttons })).toThrow(ZoBaileysError)
			}
		}
	})
})
