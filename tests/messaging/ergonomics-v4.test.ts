import { describe, expect, it } from '@jest/globals'
import {
	buildCarouselMessage,
	buildKeepInChatMessage,
	buildPinInChatMessage,
	buildStickerPayload,
	buildViewOnceMediaPayload,
	proto,
	sendMediaAlbum
} from '../../src/index'

const VALID_1X1_WEBP = Buffer.from('UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=', 'base64')

describe('ZoBaileys 0.0.0-dev.4 ergonomics & interactive fixes', () => {
	it('sets messageAddOnDurationInSecs = 0 on unpin and preserves KeepInChat participant/fromMe', () => {
		const unpin = buildPinInChatMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'PIN1', fromMe: false, participant: '6281@s.whatsapp.net' },
			pin: false,
			durationSeconds: 86400
		})
		expect(unpin.message.pinInChatMessage?.type).toBe(proto.Message.PinInChatMessage.Type.UNPIN_FOR_ALL)
		expect(unpin.message.messageContextInfo?.messageAddOnDurationInSecs).toBe(0)

		const keep = buildKeepInChatMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'KEEP1', fromMe: false, participant: '6282@s.whatsapp.net' },
			keep: true
		})
		expect(keep.message.keepInChatMessage?.key).toEqual({
			remoteJid: '120363999@g.us',
			id: 'KEEP1',
			fromMe: false,
			participant: '6282@s.whatsapp.net'
		})
	})

	it('emits HSCROLL_CARDS carouselCardType, header hasMediaAttachment, and mixed biz node', () => {
		const env = buildCarouselMessage({
			body: 'Carousel v4',
			cards: [
				{
					headerTitle: 'Card 1',
					imageMessage: { url: 'https://mmg.whatsapp.net/example' },
					body: 'Body 1',
					buttons: [{ type: 'reply', id: 'b1', displayText: 'OK' }]
				}
			]
		})
		const cm = env.message.interactiveMessage?.carouselMessage
		expect(cm?.carouselCardType).toBe(proto.Message.InteractiveMessage.CarouselMessage.CarouselCardType.HSCROLL_CARDS)
		expect(cm?.cards?.[0]?.header?.hasMediaAttachment).toBe(true)
		expect(JSON.stringify(env.additionalNodes)).toContain('"name":"mixed"')
	})

	it('validates sticker RIFF/WEBP magic bytes, viewOnce payloads, and sendMediaAlbum sequencing', async () => {
		expect(() => buildStickerPayload(Buffer.from('not-webp-data'))).toThrow(/RIFF\/WEBP/)
		const sticker = buildStickerPayload(VALID_1X1_WEBP, { isAnimated: false })
		expect(sticker.mimetype).toBe('image/webp')
		expect(sticker.isAnimated).toBe(false)

		const vo = buildViewOnceMediaPayload({
			kind: 'image',
			buffer: Buffer.from([1, 2, 3]),
			mimetype: 'image/png',
			caption: 'Secret'
		})
		expect(vo.viewOnce).toBe(true)
		expect(vo.mimetype).toBe('image/png')

		const calls: Array<Record<string, unknown>> = []
		let seq = 0
		const res = await sendMediaAlbum(
			{
				sendMessage: async (_jid, content) => {
					calls.push(content)
					seq += 1
					return { key: { remoteJid: '120@g.us', id: `ALB_${seq}`, fromMe: true } }
				}
			},
			'120@g.us',
			[
				{ kind: 'image', buffer: Buffer.from([1, 2]), mimetype: 'image/png', caption: 'Item 1' },
				{ kind: 'image', buffer: Buffer.from([3, 4]), mimetype: 'image/png', caption: 'Item 2' }
			]
		)
		expect(res.expectedImageCount).toBe(2)
		expect(res.childMessageIds).toEqual(['ALB_2', 'ALB_3'])
		expect(calls[0]).toEqual({ album: { expectedImageCount: 2, expectedVideoCount: 0 } })
		expect((calls[1] as { albumParentKey?: proto.IMessageKey }).albumParentKey?.id).toBe('ALB_1')
	})
})
