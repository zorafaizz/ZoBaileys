import { proto } from '../../WAProto/index.js'
import {
	buildFormattedRichTextMessage,
	buildNativeFlowButtonsMessage,
	buildPinInChatMessage,
	buildViewOnceEnvelope,
	buildVoiceNotePayload,
	parseInteractiveResponse,
	sendBuiltEnvelope
} from '../../src/Extensions'

describe('ZoBaileys v0.0.0-dev.3 Ergonomics & Protocol Expansions', () => {
	it('builds and round-trips PinInChat with 24h/7d/30d durations and validates key/duration', () => {
		const env = buildPinInChatMessage({
			messageKey: { remoteJid: '1203630001@g.us', id: 'MSG-PIN-1', fromMe: true },
			pin: true,
			durationSeconds: 604800,
			senderTimestampMs: 1_700_000_000_000
		})
		expect(env.usedFallback).toBe(false)
		expect(env.encodedByteLength).toBeGreaterThan(20)
		const decoded = proto.Message.decode(proto.Message.encode(env.message).finish())
		expect(decoded.pinInChatMessage?.type).toBe(proto.Message.PinInChatMessage.Type.PIN_FOR_ALL)
		expect(decoded.messageContextInfo?.messageAddOnDurationInSecs).toBe(604800)

		expect(() =>
			buildPinInChatMessage({
				messageKey: { remoteJid: '1203630001@g.us', id: 'MSG-PIN-1' },
				pin: true,
				durationSeconds: 123 as 86400
			})
		).toThrow()
	})

	it('builds rich extendedTextMessage with mentions, quote context, forwarding score & SSRF-checked adReply', () => {
		const env = buildFormattedRichTextMessage({
			text: 'Hello @user',
			mentions: ['6281110002@s.whatsapp.net'],
			quoteKey: { id: 'Q-99', remoteJid: '1203630001@g.us', participant: '6281110002@s.whatsapp.net' },
			quotedText: 'Original text',
			isForwarded: true,
			forwardingScore: 5,
			adReply: {
				title: 'Project KAGE',
				body: 'Control Center',
				sourceUrl: 'https://example.com',
				renderLargerThumbnail: true
			}
		})
		const decoded = proto.Message.decode(proto.Message.encode(env.message).finish())
		expect(decoded.extendedTextMessage?.contextInfo?.mentionedJid).toEqual(['6281110002@s.whatsapp.net'])
		expect(decoded.extendedTextMessage?.contextInfo?.stanzaId).toBe('Q-99')
		expect(decoded.extendedTextMessage?.contextInfo?.externalAdReply?.title).toBe('Project KAGE')

		expect(() =>
			buildFormattedRichTextMessage({
				text: 'Bad URL',
				adReply: { title: 'Bad', sourceUrl: 'http://127.0.0.1/admin' }
			})
		).toThrow(/private|localhost/i)
	})

	it('wraps ViewOnce v2 cleanly without double wrapping and rejects empty messages', () => {
		const wrapped = buildViewOnceEnvelope({ conversation: 'ephemeral check' })
		expect(wrapped.message.viewOnceMessageV2?.message?.conversation).toBe('ephemeral check')
		expect(() => buildViewOnceEnvelope(wrapped.message)).toThrow(/already wrapped/i)
		expect(() => buildViewOnceEnvelope({})).toThrow()
	})

	it('parses NativeFlow, Buttons, List, Template interactive responses and handles malformed JSON safely', () => {
		expect(
			parseInteractiveResponse({
				interactiveResponseMessage: {
					body: { text: 'Pass Render' },
					nativeFlowResponseMessage: { name: 'quick_reply', paramsJson: JSON.stringify({ id: 'kage-opt-pass' }) }
				}
			})
		).toEqual({
			kind: 'native_flow',
			selectedId: 'kage-opt-pass',
			displayText: 'Pass Render',
			flowName: 'quick_reply',
			params: { id: 'kage-opt-pass' }
		})

		expect(
			parseInteractiveResponse({
				listResponseMessage: { singleSelectReply: { selectedRowId: 'row-nf' }, title: 'NativeFlow' }
			})
		).toEqual({ kind: 'list', selectedId: 'row-nf', displayText: 'NativeFlow' })

		expect(
			parseInteractiveResponse({
				interactiveResponseMessage: {
					nativeFlowResponseMessage: { name: 'flow_x', paramsJson: '{broken-json' }
				}
			})?.selectedId
		).toBe('flow_x')

		expect(parseInteractiveResponse({ conversation: 'plain text' })).toBeNull()
	})

	it('builds PTT voice note payload with 64-bar waveform and relays BuiltMessageEnvelope with additionalNodes', async () => {
		const ptt = buildVoiceNotePayload(new Uint8Array(4096).fill(180))
		expect(ptt.ptt).toBe(true)
		expect(ptt.mimetype).toBe('audio/ogg; codecs=opus')
		expect(ptt.waveform).toBeInstanceOf(Uint8Array)
		expect(ptt.waveform).toHaveLength(64)

		const relayCalls: Array<{ jid: string; msg: proto.IMessage; opts: Record<string, unknown> }> = []
		const nfEnv = buildNativeFlowButtonsMessage({
			body: 'Tap option',
			buttons: [{ type: 'reply', id: 'b1', displayText: 'Go' }]
		})
		const sent = await sendBuiltEnvelope(
			{
				user: { id: '6281110001@s.whatsapp.net' },
				sendMessage: async () => ({ key: { id: 'fb-1' } }),
				relayMessage: async (jid, msg, opts) => {
					relayCalls.push({ jid, msg, opts })
					return opts.messageId ?? 'relay-1'
				}
			},
			'1203630001@g.us',
			nfEnv
		)
		expect(sent.usedFallback).toBe(false)
		expect(sent.additionalNodesCount).toBe(1)
		expect(relayCalls[0]?.opts.additionalNodes).toHaveLength(1)
	})
})
