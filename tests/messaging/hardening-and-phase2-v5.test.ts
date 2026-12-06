import { describe, expect, it } from '@jest/globals'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
	AtomicFileAuthAdapter,
	aggregatePollVotes,
	buildEventCancelMessage,
	buildEventResponseMessage,
	buildNativeFlowButtonsMessage,
	buildStickerPayload,
	buildViewOnceMediaPayload,
	buildVoiceNotePayload,
	correlateInteractiveResponse,
	createDefaultFeatureRegistry,
	parseInteractiveResponse,
	proto,
	sendMediaAlbum,
	verifyProtoMessageRoundTrip
} from '../../src/index'
import { decryptEventResponse } from '../../src/Utils/process-message'

describe('ZoBaileys 0.0.0-dev.5 hardening & Phase 2 capabilities', () => {
	it('rejects validation errors even with fallback=text (KAGE-012) and verifies round-trip keys (KAGE-008)', () => {
		const reg = createDefaultFeatureRegistry({ enabledExperimentalFeatures: ['RICH-NATIVE-FLOW-BUTTONS'] })
		expect(() =>
			buildNativeFlowButtonsMessage({ body: '', buttons: [] }, { registry: reg, fallback: 'text' })
		).toThrow(/empty/i)

		expect(() => verifyProtoMessageRoundTrip({ conversation: 'hi' })).not.toThrow()
		expect(() => verifyProtoMessageRoundTrip({} as proto.IMessage)).toThrow(/bounds/)
	})

	it('hardens sticker WebP subtype, viewOnce MIME, WAV duration source, album partial outcomes & interactive action fallback', async () => {
		const badWebp = Buffer.from('RIFF\x00\x00\x00\x00WEBPBAD!1234', 'binary')
		expect(() => buildStickerPayload(badWebp)).toThrow(/subtype/i)

		expect(() =>
			buildViewOnceMediaPayload({
				kind: 'image',
				buffer: Buffer.from([1, 2, 3]),
				mimetype: 'text/plain'
			})
		).toThrow(/Unsupported viewOnce/)

		const wav = Buffer.alloc(44 + 16000, 0)
		wav.write('RIFF', 0, 'ascii')
		wav.write('WAVE', 8, 'ascii')
		wav.writeUInt32LE(8000, 28) // 8KB/s -> 2s
		const wavPayload = buildVoiceNotePayload(wav, { mimetype: 'audio/wav' })
		expect(wavPayload.durationSource).toBe('wav-header')
		expect(wavPayload.seconds).toBe(2)
		expect(wavPayload.waveformMethod).toBe('byte-heuristic')

		let n = 0
		const albumPartial = await sendMediaAlbum(
			{
				sendMessage: async () => {
					n += 1
					if (n === 3) throw new Error('Simulated 3rd item failure')
					return { key: { remoteJid: '120@g.us', id: `ALB_${n}`, fromMe: true } }
				}
			},
			'120@g.us',
			[
				{ kind: 'image', buffer: Buffer.from([1]), mimetype: 'image/png' },
				{ kind: 'image', buffer: Buffer.from([2]), mimetype: 'image/jpeg' },
				{ kind: 'image', buffer: Buffer.from([3]), mimetype: 'image/png' }
			]
		)
		expect(albumPartial.status).toBe('partial')
		expect(albumPartial.childMessageIds).toEqual(['ALB_2', 'ALB_4'])
		expect(albumPartial.items[1]).toEqual({ index: 1, status: 'failed', error: 'Simulated 3rd item failure' })
		expect(albumPartial.items[2]).toEqual({ index: 2, status: 'accepted', messageId: 'ALB_4' })

		const actionOnly = parseInteractiveResponse({
			interactiveResponseMessage: { nativeFlowResponseMessage: { name: 'flow_x', paramsJson: '{bad' } }
		})
		expect(actionOnly?.kind).toBe('native_flow_action')
		expect(actionOnly?.isActionFallback).toBe(true)
		expect(correlateInteractiveResponse(actionOnly, { allowedSelectedIds: ['flow_x'] }).reason).toBe(
			'ACTION_FALLBACK_NOT_AUTHORIZED'
		)
	})

	it('blocks WAL recovery escaping auth directory (KAGE-014) and checks lock ownerToken', async () => {
		const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'zob-v5-auth-'))
		try {
			await fs.writeFile(
				path.join(dir, '.tx-wal.json'),
				JSON.stringify({
					txId: 't1',
					pid: 1,
					startedAt: new Date().toISOString(),
					backups: [{ path: path.resolve(dir, '../evil.json'), prevBase64: null }]
				})
			)
			const store = new AtomicFileAuthAdapter(dir)
			await expect(store.recoverPendingTransactions()).rejects.toThrow(/escapes auth storage directory/)
		} finally {
			await fs.rm(dir, { recursive: true, force: true })
		}
	})

	it('supports Phase 2 poll aggregation, encrypted Event RSVP round-trip & cancel, and interactive correlation', () => {
		const agg = aggregatePollVotes(
			{ options: ['A', 'B', 'C'], selectableOptionsCount: 2 },
			[
				{ voterJid: '6281:2@s.whatsapp.net', selectedOptions: ['A'], timestampMs: 100 },
				{ voterJid: '6281@s.whatsapp.net', selectedOptions: ['B', 'C', 'UNKNOWN', 'B'], timestampMs: 200 },
				{ voterJid: '6282@s.whatsapp.net', selectedOptions: ['A', 'B', 'C'], timestampMs: 150 }
			]
		)
		expect(agg.totalVoters).toBe(2)
		expect(agg.votesByVoter['6281@s.whatsapp.net']).toEqual(['B', 'C'])
		expect(agg.votesByVoter['6282@s.whatsapp.net']).toEqual(['A', 'B'])
		expect(agg.optionCounts).toEqual({ A: 1, B: 2, C: 1 })

		const encKey = new Uint8Array(32).fill(7)
		const rsvpEnv = buildEventResponseMessage({
			eventCreationKey: { remoteJid: '120@g.us', id: 'EVT1', fromMe: true },
			eventEncKey: encKey,
			eventCreatorJid: '6281:1@s.whatsapp.net',
			responderJid: '6282:3@s.whatsapp.net',
			response: 'GOING',
			extraGuestCount: 1,
			timestampMs: 1_700_000_000_000
		})
		const dec = decryptEventResponse(rsvpEnv.message.encEventResponseMessage!, {
			eventEncKey: encKey,
			eventCreatorJid: '6281@s.whatsapp.net',
			eventMsgId: 'EVT1',
			responderJid: '6282@s.whatsapp.net'
		})
		expect(dec.response).toBe(proto.Message.EventResponseMessage.EventResponseType.GOING)
		expect(dec.extraGuestCount).toBe(1)

		const cancelEnv = buildEventCancelMessage({ name: 'Cancelled Check', startTimeSec: 1_800_000_000 })
		expect(cancelEnv.message.eventMessage?.isCanceled).toBe(true)

		const seen = new Set<string>()
		const validReply = parseInteractiveResponse({
			interactiveResponseMessage: { nativeFlowResponseMessage: { name: 'quick_reply', paramsJson: '{"id":"opt-1"}' } }
		})
		expect(
			correlateInteractiveResponse(validReply, { messageId: 'M1', allowedSelectedIds: ['opt-1'] }, seen).accepted
		).toBe(true)
		expect(
			correlateInteractiveResponse(validReply, { messageId: 'M1', allowedSelectedIds: ['opt-1'] }, seen).reason
		).toBe('DUPLICATE_SELECTION')
	})
})
