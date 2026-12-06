import {
	BufferJSON,
	DisconnectReason,
	decodeBinaryNode,
	encodeBinaryNode,
	generateWAMessageContent,
	initAuthCreds,
	jidDecode,
	jidNormalizedUser,
	makeWASocket,
	proto
} from '../../src/index'

describe('Upstream Behavioral API Compatibility (Phase 1.5 Stage F)', () => {
	it('preserves auth credential generation and BufferJSON round-trip serialization', () => {
		const creds = initAuthCreds()
		expect(creds.noiseKey.public).toBeInstanceOf(Uint8Array)
		expect(creds.signedIdentityKey.public).toBeInstanceOf(Uint8Array)
		expect(typeof creds.registrationId).toBe('number')

		const encoded = JSON.stringify(creds, BufferJSON.replacer)
		const decoded = JSON.parse(encoded, BufferJSON.reviver) as ReturnType<typeof initAuthCreds>
		expect(Buffer.from(decoded.noiseKey.public)).toEqual(Buffer.from(creds.noiseKey.public))
		expect(decoded.registrationId).toBe(creds.registrationId)
	})

	it('preserves WABinary JID helpers and binary node round-trip', async () => {
		const decoded = jidDecode('6281234567890:12@s.whatsapp.net')
		expect(decoded?.user).toBe('6281234567890')
		expect(decoded?.device).toBe(12)
		expect(jidNormalizedUser('6281234567890:12@s.whatsapp.net')).toBe('6281234567890@s.whatsapp.net')

		const stanza = {
			tag: 'iq',
			attrs: { id: 'compat-1', type: 'get', xmlns: 'w:p', to: 's.whatsapp.net' },
			content: [{ tag: 'ping', attrs: {} }]
		}
		const wire = encodeBinaryNode(stanza)
		const roundTrip = await decodeBinaryNode(wire)
		expect(roundTrip.tag).toBe('iq')
		expect(roundTrip.attrs.xmlns).toBe('w:p')
	})

	it('preserves generateWAMessageContent defaults, DisconnectReason enum, and makeWASocket export contract', async () => {
		const msg = await generateWAMessageContent(
			{ text: '[SYNTHETIC] upstream compat payload' },
			{ upload: async () => ({ mediaUrl: '', directPath: '' }) }
		)
		expect(msg.extendedTextMessage?.text ?? msg.conversation).toBe('[SYNTHETIC] upstream compat payload')
		expect(proto.Message.encode(msg).finish().byteLength).toBeGreaterThan(0)
		expect(DisconnectReason.loggedOut).toBe(401)
		expect(typeof makeWASocket).toBe('function')
	})
})
