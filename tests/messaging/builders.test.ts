import { proto } from '../../WAProto/index.js'
import {
	buildAIRichResponseMessage,
	buildAlbumMessage,
	buildCarouselMessage,
	buildEventMessage,
	buildInteractiveButtons,
	buildInteractiveCarousel,
	buildKeepInChatMessage,
	buildNativeFlowButtonsMessage,
	buildOrderDisplayMessage,
	buildPollCreationMessage,
	buildRichResponse,
	buildSingleSelectList,
	buildStickerPackMessage,
	classifyAmbiguousSendOutcome,
	createDefaultFeatureRegistry,
	ZoBaileysError
} from '../../src/Extensions'
import { generateWAMessageContent } from '../../src/Utils'

describe('Wave W4 canonical messaging builders & semantic fallback', () => {
	it('builds and round-trips Native Flow buttons, CTA URL/copy/call, flow, and list', () => {
		const res = buildNativeFlowButtonsMessage({
			headerTitle: 'Order Menu',
			body: 'Choose an action below',
			footer: 'ZoBaileys Preview',
			buttons: [
				{ type: 'reply', id: 'btn_1', displayText: 'Confirm' },
				{ type: 'url', displayText: 'Docs', url: 'https://example.org/docs' },
				{ type: 'copy', displayText: 'Copy Code', copyCode: 'ZOB-123' },
				{ type: 'call', displayText: 'Support', phoneNumber: '+15550100' },
				{ type: 'flow', displayText: 'Open Form', flowId: 'flow-99', screen: 'STEP_1' }
			],
			list: {
				buttonText: 'Options',
				sections: [{ title: 'Items', rows: [{ id: 'r1', title: 'Item 1', description: 'First' }] }]
			}
		})

		expect(res.usedFallback).toBe(false)
		expect(res.encodedByteLength).toBeGreaterThan(20)
		expect(res.additionalNodes?.[0]?.tag).toBe('biz')

		const bytes = proto.Message.encode(res.message).finish()
		const decoded = proto.Message.decode(bytes)
		expect(decoded.interactiveMessage?.nativeFlowMessage?.buttons).toHaveLength(6)
		expect(decoded.interactiveMessage?.body?.text).toBe('Choose an action below')
	})

	it('preserves viewOnce wrapper when requested and never strips privacy flags', () => {
		const res = buildNativeFlowButtonsMessage({
			body: 'View once interactive',
			buttons: [{ type: 'reply', id: 'ok', displayText: 'OK' }],
			viewOnce: true
		})
		expect(res.message.viewOnceMessage?.message?.interactiveMessage).toBeDefined()
		expect(res.message.interactiveMessage).toBeUndefined()
	})

	it('builds bounded Carousel, Album, AI Rich (no spoofed proofs), Poll, Event, KeepInChat, StickerPack, Order', () => {
		const carousel = buildCarouselMessage({
			body: 'Featured',
			cards: [
				{ headerTitle: 'Card 1', body: 'One', buttons: [{ type: 'reply', id: 'c1', displayText: 'Buy' }] },
				{ headerTitle: 'Card 2', body: 'Two', buttons: [{ type: 'url', displayText: 'View', url: 'https://example.org/2' }] }
			]
		})
		expect(carousel.message.interactiveMessage?.carouselMessage?.cards).toHaveLength(2)

		const album = buildAlbumMessage({ expectedImageCount: 2, expectedVideoCount: 1 })
		expect(album.message.albumMessage?.expectedImageCount).toBe(2)

		const rich = buildAIRichResponseMessage({
			blocks: [
				{ type: 'text', text: 'Summary' },
				{ type: 'code', language: 'ts', code: 'const x = 1' },
				{ type: 'table', title: 'Specs', rows: [{ heading: true, cells: ['K', 'V'] }, { cells: ['A', '1'] }] },
				{ type: 'latex', text: 'Formula', expressions: ['E=mc^2'] },
				{ type: 'map', latitude: -6.2, longitude: 106.8, annotations: ['Point A'] },
				{ type: 'image', text: 'Diagram', url: 'https://example.org/a.png' },
				{ type: 'grid', urls: ['https://example.org/1.png', 'https://example.org/2.png'] }
			]
		})
		expect(rich.message.richResponseMessage?.submessages).toHaveLength(7)
		expect((rich.message as Record<string, unknown>).messageContextInfo).toBeUndefined()

		const poll = buildPollCreationMessage({ name: 'Vote', options: ['Red', 'Blue'], selectableOptionsCount: 1 })
		expect(poll.message.pollCreationMessage?.options).toHaveLength(2)

		const evt = buildEventMessage({ name: 'Standup', startTimeSec: 1700000000 })
		expect(evt.message.eventMessage?.name).toBe('Standup')

		const keep = buildKeepInChatMessage({
			messageKey: { remoteJid: '123@s.whatsapp.net', id: 'M1', fromMe: false },
			keep: true
		})
		expect(keep.message.keepInChatMessage?.keepType).toBe(proto.KeepType.KEEP_FOR_ALL)

		const pack = buildStickerPackMessage({
			stickerPackId: 'pack-1',
			name: 'Pack',
			publisher: 'ZoBaileys',
			stickers: [{ fileName: 's1.webp', emojis: ['😀'] }]
		})
		expect(pack.message.stickerPackMessage?.stickers).toHaveLength(1)

		const order = buildOrderDisplayMessage({ orderId: 'ORD-1', itemCount: 3, orderTitle: 'Cart' })
		expect(order.message.orderMessage?.itemCount).toBe(3)
	})

	it('enforces validation bounds and rejects unsafe URL schemes', () => {
		expect(() =>
			buildNativeFlowButtonsMessage({
				body: 'Bad URL',
				buttons: [{ type: 'url', displayText: 'X', url: 'javascript:alert(1)' }]
			})
		).toThrow(ZoBaileysError)

		expect(() =>
			buildCarouselMessage({
				body: 'Too many',
				cards: Array.from({ length: 11 }, (_, i) => ({
					body: `Card ${i}`,
					buttons: [{ type: 'reply' as const, id: `b${i}`, displayText: 'Go' }]
				}))
			})
		).toThrow(ZoBaileysError)
	})

	it('applies pre-send semantic text fallback when feature is not opted-in, and never auto-resends on ambiguous timeout', async () => {
		const reg = createDefaultFeatureRegistry()
		expect(() =>
			buildNativeFlowButtonsMessage(
				{ body: 'Hi', buttons: [{ type: 'reply', id: '1', displayText: 'Yes' }] },
				{ registry: reg, fallback: 'none' }
			)
		).toThrow(ZoBaileysError)

		const fb = buildNativeFlowButtonsMessage(
			{ body: 'Hi', buttons: [{ type: 'reply', id: '1', displayText: 'Yes' }] },
			{ registry: reg, fallback: 'text' }
		)
		expect(fb.usedFallback).toBe(true)
		expect(fb.message.conversation).toContain('Hi')
		expect(fb.message.conversation).toContain('- Yes')

		// Differential check against upstream generateWAMessageContent for plain text output
		const upstreamPlain = await generateWAMessageContent(
			{ text: fb.message.conversation! },
			{ upload: async () => ({ mediaUrl: '', directPath: '' }) }
		)
		expect(upstreamPlain.extendedTextMessage?.text ?? upstreamPlain.conversation).toBe(fb.message.conversation)

		const err = classifyAmbiguousSendOutcome('MSG-999', new Error('socket timeout'))
		expect(err.reasonCode).toBe('ERR_AMBIGUOUS_OUTCOME')
		expect(err.details?.allowAutoFallback).toBe(false)
	})

	it('compatibility aliases delegate cleanly to canonical builders', () => {
		const a = buildInteractiveButtons({ body: 'A', buttons: [{ type: 'reply', id: '1', displayText: 'Ok' }] })
		const b = buildSingleSelectList({
			body: 'B',
			list: { buttonText: 'Pick', sections: [{ rows: [{ id: '1', title: 'R1' }] }] }
		})
		const c = buildInteractiveCarousel({
			body: 'C',
			cards: [{ body: 'c1', buttons: [{ type: 'reply', id: '1', displayText: 'Ok' }] }]
		})
		const d = buildRichResponse({ blocks: [{ type: 'text', text: 'hi' }] })
		expect(a.featureId).toBe('RICH-NATIVE-FLOW-BUTTONS')
		expect(b.featureId).toBe('RICH-NATIVE-FLOW-BUTTONS')
		expect(c.featureId).toBe('RICH-CAROUSEL')
		expect(d.featureId).toBe('RICH-AI-RICH-RESPONSE')
	})
})
