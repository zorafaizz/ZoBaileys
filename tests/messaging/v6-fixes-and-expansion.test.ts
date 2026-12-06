import { describe, expect, it } from '@jest/globals'
import { randomBytes } from 'node:crypto'
import {
	aggregatePollVotes,
	buildAIRichResponseMessage,
	buildAIBadgeMessage,
	buildAITableV2Message,
	buildCallLinkCardMessage,
	buildCallLogCardMessage,
	buildContactsArrayMessage,
	buildDisappearingModePayload,
	buildDocumentWithCaptionMessage,
	buildDynamicMentionMessage,
	buildEventMessage,
	buildForwardedTextMessage,
	buildGroupInviteCardMessage,
	buildGroupStatusV2Message,
	buildInvoiceMessage,
	buildKeepInChatMessage,
	buildLegacyListMessage,
	buildLiveLocationMessage,
	buildModernScheduledCallEventMessage,
	buildNativeFlowButtonsMessage,
	buildNewsletterAdminInviteMessage,
	buildNewsletterForwardedMessage,
	buildPaymentInviteMessage,
	buildPinInChatMessage,
	buildPollResultSnapshotMessage,
	buildPollVoteMessage,
	buildProductCardMessage,
	buildRequestPaymentMessage,
	buildScheduledCallCancelMessage,
	buildScheduledCallMessage,
	buildStickerPackMessage,
	buildVideoNotePayload,
	buildViewOnceEnvelope,
	formatVCard3,
	generateWAMessageContent,
	proto
} from '../../src/index'
import { decryptPollVote } from '../../src/Utils/process-message'

describe('ZoBaileys 0.0.0-dev.6 protocol fixes & Phase 2 expansion', () => {
	it('fixes MED-VIEWONCE-001 (viewOnceMessageV2 + inner viewOnce=true) and MSG-PIN-001 (messageSecret + STATIC expiry)', async () => {
		const voEnv = buildViewOnceEnvelope({
			imageMessage: { url: 'https://mmg.whatsapp.net/v/test.jpg', mimetype: 'image/jpeg' }
		})
		expect(voEnv.message.viewOnceMessageV2?.message?.imageMessage?.viewOnce).toBe(true)

		const audioVoEnv = buildViewOnceEnvelope({
			audioMessage: { url: 'https://mmg.whatsapp.net/v/test.ogg', mimetype: 'audio/ogg; codecs=opus', ptt: true }
		})
		expect(audioVoEnv.message.viewOnceMessageV2Extension?.message?.audioMessage?.viewOnce).toBe(true)

		const genVo = await generateWAMessageContent(
			{ image: Buffer.from([1, 2, 3, 4]), mimetype: 'image/png', caption: 'VO', viewOnce: true },
			{
				upload: async () => ({ mediaUrl: 'https://mmg.whatsapp.net/v/1', directPath: '/v/1' })
			}
		)
		expect(genVo.viewOnceMessageV2?.message?.imageMessage?.viewOnce).toBe(true)
		expect(genVo.viewOnceMessage).toBeFalsy()

		const pin = buildPinInChatMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'MSG_1', fromMe: false, participant: '10001@lid' },
			pin: true,
			durationSeconds: 86400
		})
		expect(pin.message.messageContextInfo?.messageAddOnExpiryType).toBe(
			proto.MessageContextInfo.MessageAddonExpiryType.STATIC
		)
		expect(pin.message.messageContextInfo?.messageSecret?.byteLength).toBe(32)
	})

	it('fixes RICH-LIST-001 (mixed biz node + messageParamsJson + header hasMediaAttachment)', () => {
		const listMsg = buildNativeFlowButtonsMessage({
			headerTitle: 'Menu',
			body: 'Select option',
			list: {
				buttonText: 'Open',
				sections: [{ title: 'Sec', rows: [{ id: 'r1', title: 'Opt 1' }] }]
			}
		})
		expect(listMsg.message.interactiveMessage?.nativeFlowMessage?.messageParamsJson).toBe('')
		expect(listMsg.message.interactiveMessage?.header?.hasMediaAttachment).toBe(false)
		expect(JSON.stringify(listMsg.additionalNodes)).toContain('"name":"mixed"')
	})

	it('builds PTV video note, live location, contacts array, scheduled call, group invite, legacy list, disappearing, and encrypted poll vote round-trip', () => {
		const mp4 = Buffer.concat([Buffer.from('\x00\x00\x00\x18ftypisom', 'binary'), Buffer.alloc(32, 0)])
		const ptv = buildVideoNotePayload(mp4, { seconds: 3 })
		expect(ptv.ptv).toBe(true)
		expect(ptv.seconds).toBe(3)
		expect(() => buildVideoNotePayload(Buffer.from('invalid-video-data'))).toThrow(/ftyp/)

		const loc = buildLiveLocationMessage({ latitude: -6.2, longitude: 106.8, caption: 'Moving' })
		expect(loc.message.liveLocationMessage?.degreesLatitude).toBe(-6.2)

		const v1 = formatVCard3({ fullName: 'Alice\r\nEvil', phone: '+6281110001', organization: 'KAGE' })
		expect(v1).not.toContain('Evil\nX')
		const v2 = formatVCard3({ fullName: 'Bob', phone: '6281110002' })
		const contacts = buildContactsArrayMessage({
			displayName: 'Lab Team',
			contacts: [
				{ displayName: 'Alice', vcard: v1 },
				{ displayName: 'Bob', vcard: v2 }
			]
		})
		expect(contacts.message.contactsArrayMessage?.contacts).toHaveLength(2)

		const call = buildScheduledCallMessage({ title: 'Lab Sync', scheduledTimestampMs: 1800000000000, callType: 'VIDEO' })
		expect(call.message.scheduledCallCreationMessage?.callType).toBe(
			proto.Message.ScheduledCallCreationMessage.CallType.VIDEO
		)
		const callCancel = buildScheduledCallCancelMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'CALL_1', fromMe: true }
		})
		expect(callCancel.message.scheduledCallEditMessage?.editType).toBe(
			proto.Message.ScheduledCallEditMessage.EditType.CANCEL
		)

		const inv = buildGroupInviteCardMessage({
			groupJid: '120363999@g.us',
			inviteCode: 'ABC123XYZ',
			groupName: 'KAGE Lab'
		})
		expect(inv.message.groupInviteMessage?.inviteCode).toBe('ABC123XYZ')

		expect(buildDisappearingModePayload(86400)).toEqual({ disappearingMessagesInChat: 86400 })
		expect(buildDisappearingModePayload(0)).toEqual({ disappearingMessagesInChat: false })

		const legList = buildLegacyListMessage({
			title: 'Legacy',
			description: 'Choose',
			buttonText: 'Menu',
			sections: [{ title: 'A', rows: [{ rowId: '1', title: 'One' }] }]
		})
		expect(legList.message.listMessage?.listType).toBe(proto.Message.ListMessage.ListType.SINGLE_SELECT)

		const pollEncKey = randomBytes(32)
		const voteEnv = buildPollVoteMessage({
			pollCreationMessageKey: { remoteJid: '120363999@g.us', id: 'POLL_99', fromMe: false },
			pollCreatorJid: '6281110001:4@s.whatsapp.net',
			voterJid: '6281110002:8@s.whatsapp.net',
			pollEncKey,
			selectedOptionNames: ['Option B']
		})
		const decryptedVote = decryptPollVote(voteEnv.message.pollUpdateMessage!.vote!, {
			pollMsgId: 'POLL_99',
			pollCreatorJid: '6281110001@s.whatsapp.net',
			pollEncKey,
			voterJid: '6281110002@s.whatsapp.net'
		})
		expect(decryptedVote.selectedOptions).toHaveLength(1)

		const tally = aggregatePollVotes(
			{ options: ['Option A', 'Option B'], selectableOptionsCount: 1 },
			[{ voterJid: '6281110002@s.whatsapp.net', selectedOptions: ['Option B'], timestampMs: 100 }]
		)
		expect(tally.optionCounts['Option B']).toBe(1)
	})

	it('builds ZoBaileys 0.0.0-dev.7 fixes: pin edit attr, event secret+meta node, media buttons, keep secret, liveLoc defaults, and call link cards', () => {
		const pin = buildPinInChatMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'PIN_DEV7', fromMe: true },
			pin: true,
			durationSeconds: 86400
		})
		expect(pin.additionalAttributes).toEqual({ edit: '2' })

		const ev = buildEventMessage({
			name: 'Dev7 Sync',
			startTimeSec: Math.floor(Date.now() / 1000) + 3600
		})
		expect(ev.message.messageContextInfo?.messageSecret?.byteLength).toBe(32)
		expect(ev.additionalNodes).toEqual([{ tag: 'meta', attrs: { event_type: 'creation' } }])

		const keep = buildKeepInChatMessage({
			messageKey: { remoteJid: '120363999@g.us', id: 'KEEP_DEV7', fromMe: true },
			keep: true
		})
		expect(keep.message.messageContextInfo?.messageSecret?.byteLength).toBe(32)

		const imgBtn = buildNativeFlowButtonsMessage({
			headerTitle: 'Promo Banner',
			headerImageMessage: { url: 'https://mmg.whatsapp.net/v/banner.png', mimetype: 'image/png' },
			body: 'Tap below',
			buttons: [{ type: 'reply', id: 'btn-1', displayText: 'Claim' }]
		})
		expect(imgBtn.message.interactiveMessage?.header?.hasMediaAttachment).toBe(true)
		expect(imgBtn.message.interactiveMessage?.header?.imageMessage?.mimetype).toBe('image/png')

		const docBtn = buildNativeFlowButtonsMessage({
			headerTitle: 'Invoice PDF',
			headerDocumentMessage: { url: 'https://mmg.whatsapp.net/v/doc.txt', mimetype: 'text/plain', fileName: 'inv.txt' },
			body: 'Review attachment',
			buttons: [{ type: 'copy', displayText: 'Copy Code', copyCode: 'INV-2026' }]
		})
		expect(docBtn.message.interactiveMessage?.header?.hasMediaAttachment).toBe(true)
		expect(docBtn.message.interactiveMessage?.header?.documentMessage?.fileName).toBe('inv.txt')

		const loc = buildLiveLocationMessage({ latitude: -6.2, longitude: 106.8 })
		expect(loc.message.liveLocationMessage?.accuracyInMeters).toBe(15)
		expect(loc.message.liveLocationMessage?.timeOffset).toBe(0)
		expect(loc.message.liveLocationMessage?.speedInMps).toBe(0)

		const callLink = buildCallLinkCardMessage({ callType: 'audio', token: 'TestToken123' })
		expect(callLink.message.extendedTextMessage?.matchedText).toBe('https://call.whatsapp.com/voice/TestToken123')

		const modCall = buildModernScheduledCallEventMessage({
			name: 'Music Call Sync',
			startTimeSec: Math.floor(Date.now() / 1000) + 1800,
			callType: 'audio',
			joinLink: 'https://call.whatsapp.com/voice/TestToken123'
		})
		expect(modCall.message.eventMessage?.isScheduleCall).toBe(true)
		expect(modCall.message.eventMessage?.joinLink).toBe('https://call.whatsapp.com/voice/TestToken123')
		expect(modCall.additionalNodes).toEqual([{ tag: 'meta', attrs: { event_type: 'creation' } }])
	})

	it('supports dev.8 builders (botForwarded AI rich, isLive location, AI badge, requestPayment, groupStatusV2, pollSnapshot, dynamicMention, newsletterFwd)', () => {
		const aiBot = buildAIRichResponseMessage({
			blocks: [{ type: 'text', text: 'AI block' }],
			wrapBotForwarded: true,
			includeUnifiedResponse: true
		})
		expect(aiBot.message.botForwardedMessage?.message?.richResponseMessage?.unifiedResponse?.data).toBeInstanceOf(Uint8Array)
		expect(aiBot.additionalNodes).toEqual([{ tag: 'bot', attrs: { biz_bot: '1' } }])

		const isLiveLoc = buildLiveLocationMessage({ latitude: -6.2, longitude: 106.8, useLocationIsLive: true, caption: 'Live' })
		expect(isLiveLoc.message.locationMessage?.isLive).toBe(true)

		const badge = buildAIBadgeMessage({ text: 'AI badge text' })
		expect(badge.additionalNodes).toEqual([{ tag: 'bot', attrs: { biz_bot: '1' } }])

		const reqPay = buildRequestPaymentMessage({
			amount1000: 50000,
			requestFrom: '628111111111@s.whatsapp.net',
			noteText: 'Invoice test'
		})
		expect(reqPay.message.requestPaymentMessage?.currencyCodeIso4217).toBe('IDR')

		const gStatus = buildGroupStatusV2Message({ text: 'Group status test' })
		expect(gStatus.message.groupStatusMessageV2?.message?.extendedTextMessage?.contextInfo?.isGroupStatus).toBe(true)

		const pollSnap = buildPollResultSnapshotMessage({
			name: 'Framework poll',
			votes: [
				{ optionName: 'ZoBaileys', optionVoteCount: 10 },
				{ optionName: 'Other', optionVoteCount: 2 }
			]
		})
		expect(pollSnap.message.pollResultSnapshotMessage?.pollVotes).toHaveLength(2)

		const dynAll = buildDynamicMentionMessage({ text: 'Hello @everyone', mode: 'everyone' })
		expect(dynAll.message.extendedTextMessage?.contextInfo?.nonJidMentions).toBe(1)

		const dynZero = buildDynamicMentionMessage({
			text: 'Hi @0',
			mode: 'viewer_zero',
			groupJid: '1203630001@g.us',
			groupSubject: 'KAGE Lab'
		})
		expect(dynZero.message.extendedTextMessage?.contextInfo?.mentionedJid).toEqual(['0@s.whatsapp.net'])

		const nlFwd = buildNewsletterForwardedMessage({ text: 'Newsletter card', newsletterName: 'Project KAGE' })
		expect(nlFwd.message.extendedTextMessage?.contextInfo?.forwardedNewsletterMessageInfo?.newsletterName).toBe('Project KAGE')
	})

	it('supports dev.9 fixes & expansion (group-safe AI rich/table/badge, requestPayment offset, group_mention, productCard, video header & empty send_location)', () => {
		const aiGrp = buildAIRichResponseMessage({
			blocks: [
				{ type: 'text', text: 'AI summary' },
				{ type: 'table', title: 'Matrix', rows: [{ heading: true, cells: ['A', 'B'] }, { cells: ['1', '2'] }] }
			],
			wrapBotForwarded: true,
			includeUnifiedResponse: true,
			isGroup: true
		})
		expect(aiGrp.additionalNodes).toBeUndefined()
		expect(aiGrp.message.messageContextInfo?.botMetadata?.messageDisclaimerText).toBe('Project KAGE AI Rich')

		const badgeGrp = buildAIBadgeMessage({ text: 'Group AI text', isGroup: true })
		expect(badgeGrp.additionalNodes).toBeUndefined()

		const reqPay50k = buildRequestPaymentMessage({
			amount1000: 50_000_000,
			requestFrom: '628111111111@s.whatsapp.net',
			noteText: 'IDR 50.000'
		})
		expect(reqPay50k.message.requestPaymentMessage?.amount?.offset).toBe(1000)
		expect(reqPay50k.message.requestPaymentMessage?.amount1000).toBe(50_000_000)

		const aiTable = buildAITableV2Message({
			title: 'Engine Parity',
			headers: ['Engine', 'Status'],
			rows: [['Candidate', 'PASS']],
			isGroup: true
		})
		expect(aiTable.additionalNodes).toBeUndefined()
		expect(aiTable.message.botForwardedMessage?.message?.richResponseMessage?.unifiedResponse?.data).toBeInstanceOf(Uint8Array)

		const prod = buildProductCardMessage({
			productId: 'SKU-1',
			title: 'KAGE Hoodie',
			priceAmount1000: 150_000_000,
			businessOwnerJid: '628111111111@s.whatsapp.net'
		})
		expect(prod.message.productMessage?.product?.priceAmount1000).toBe(150_000_000)

		const grpMention = buildDynamicMentionMessage({
			text: 'See @1203630001@g.us',
			mode: 'group_mention',
			groupJid: '1203630001@g.us',
			groupSubject: 'KAGE Lab'
		})
		expect(grpMention.message.extendedTextMessage?.contextInfo?.groupMentions?.[0]?.groupSubject).toBe('KAGE Lab')

		const locStandalone = buildNativeFlowButtonsMessage({
			body: 'Share location',
			buttons: [{ type: 'location', id: 'loc-1', displayText: '' }],
			bizFlowName: 'send_location'
		})
		expect(locStandalone.message.interactiveMessage?.nativeFlowMessage?.buttons?.[0]?.buttonParamsJson).toBe('{}')
	})

	it('supports dev.10 fixes (interactive AI rich/table, real @all/hidetag mentions, DM AI badge, address country, forwardedText)', () => {
		const aiInteractive = buildAIRichResponseMessage({
			blocks: [
				{ type: 'text', text: 'Summary text' },
				{ type: 'code', language: 'ts', code: 'const ok = true;' },
				{ type: 'table', title: 'Engine Parity', rows: [{ heading: true, cells: ['Engine', 'Status'] }, { cells: ['Candidate', 'PASS'] }] }
			],
			renderMode: 'interactive_card'
		})
		expect(aiInteractive.message.interactiveMessage?.nativeFlowMessage?.buttons?.[0]?.name).toBe('cta_copy')
		expect(aiInteractive.additionalNodes?.length).toBe(1)

		const aiTblInteractive = buildAITableV2Message({
			title: 'Engine Table',
			headers: ['A', 'B'],
			rows: [['1', '2']],
			renderMode: 'interactive_card'
		})
		expect(aiTblInteractive.message.interactiveMessage?.header?.title).toBe('Engine Table')
		expect(aiTblInteractive.message.interactiveMessage?.nativeFlowMessage?.buttons?.[0]?.name).toBe('cta_copy')

		const mentionAllReal = buildDynamicMentionMessage({
			text: 'Hello',
			mode: 'everyone',
			mentionedJids: ['111@s.whatsapp.net', '222@s.whatsapp.net'],
			hideTags: false
		})
		expect(mentionAllReal.message.extendedTextMessage?.text).toBe('Hello @111 @222')
		expect(mentionAllReal.message.extendedTextMessage?.contextInfo?.mentionedJid).toEqual([
			'111@s.whatsapp.net',
			'222@s.whatsapp.net'
		])
		expect(mentionAllReal.message.extendedTextMessage?.contextInfo?.nonJidMentions).toBe(1)

		const hidetag = buildDynamicMentionMessage({
			text: 'Silent ping',
			mode: 'everyone',
			mentionedJids: ['111@s.whatsapp.net'],
			hideTags: true
		})
		expect(hidetag.message.extendedTextMessage?.text).toBe('Silent ping')
		expect(hidetag.message.extendedTextMessage?.contextInfo?.mentionedJid).toEqual(['111@s.whatsapp.net'])

		const badgeDm = buildAIBadgeMessage({ text: 'DM AI', isGroup: false })
		expect(badgeDm.message.messageContextInfo?.botMetadata?.messageDisclaimerText).toBe('AI Assistant')
		expect(badgeDm.additionalNodes?.[0]?.tag).toBe('bot')

		const addrIn = buildNativeFlowButtonsMessage({
			body: 'Address',
			buttons: [{ type: 'address', displayText: 'Send Address', country: 'IN' }]
		})
		expect(addrIn.message.interactiveMessage?.nativeFlowMessage?.buttons?.[0]?.buttonParamsJson).toContain('"country":"IN"')

		const fwd = buildForwardedTextMessage({ text: 'Repeated forward', forwardingScore: 5 })
		expect(fwd.featureId).toBe('MSG-FORWARD-FREQ')
		expect(fwd.message.extendedTextMessage?.contextInfo?.forwardingScore).toBe(5)
		expect(fwd.message.extendedTextMessage?.contextInfo?.isForwarded).toBe(true)
	})

	it('supports dev.11 Phase 2 expansion builders (cta_reminder, open_webview, docWithCaption, newsletterAdminInvite, invoice, paymentInvite, stickerPack, callLog)', () => {
		const rem = buildNativeFlowButtonsMessage({
			body: 'Reminder CTA',
			buttons: [
				{ type: 'reminder', id: 'rem-1', displayText: 'Remind Me' },
				{ type: 'webview', displayText: 'Open Webview', url: 'https://example.com' }
			]
		})
		expect(rem.message.interactiveMessage?.nativeFlowMessage?.buttons?.map(b => b.name)).toEqual([
			'cta_reminder',
			'open_webview'
		])

		const docCap = buildDocumentWithCaptionMessage({
			documentMessage: { mimetype: 'text/plain', fileName: 'lab.txt', title: 'lab.txt' },
			caption: 'Document with caption'
		})
		expect(docCap.message.documentWithCaptionMessage?.message?.documentMessage?.caption).toBe('Document with caption')

		const nlInv = buildNewsletterAdminInviteMessage({
			newsletterName: 'Project KAGE Admin',
			caption: 'Admin invite preview'
		})
		expect(nlInv.message.newsletterAdminInviteMessage?.newsletterName).toBe('Project KAGE Admin')

		const inv = buildInvoiceMessage({ note: 'Invoice Test Note', token: 'INV-123' })
		expect(inv.message.invoiceMessage?.token).toBe('INV-123')

		const payInv = buildPaymentInviteMessage({ serviceType: 'UPI' })
		expect(payInv.message.paymentInviteMessage?.serviceType).toBe(proto.Message.PaymentInviteMessage.ServiceType.UPI)

		const pack = buildStickerPackMessage({
			stickerPackId: 'pack-1',
			name: 'KAGE Pack',
			publisher: 'Project KAGE',
			stickers: [{ fileName: 'sticker-1.webp', emojis: ['🧪'] }]
		})
		expect(pack.message.stickerPackMessage?.name).toBe('KAGE Pack')

		const callLog = buildCallLogCardMessage({ isVideo: true, durationSecs: 240, callOutcome: 'CONNECTED' })
		expect(callLog.message.callLogMesssage?.isVideo).toBe(true)
		expect(Number(callLog.message.callLogMesssage?.durationSecs)).toBe(240)
	})
})
