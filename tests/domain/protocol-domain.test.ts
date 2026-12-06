import {
	assertGroupRolePermission,
	buildExplicitNewsletterSubscriptionIq,
	buildExplicitRejectCallNode,
	buildTypedIq,
	canPerformGroupAction,
	checkCapabilitySupport,
	createDefaultFeatureRegistry,
	parseCallSignalingNode,
	parseChannelReference,
	parseIqResult,
	redactBinaryNodeForLog,
	validateStatusPublication,
	ZoBaileysError
} from '../../src/Extensions'

describe('Wave W5 protocol & legitimate domain extensions', () => {
	it('builds/parses typed IQ stanzas and redacts BinaryNode logs without network probes', () => {
		const iq = buildTypedIq({ id: 'iq-1', type: 'get', xmlns: 'w:profile:picture' })
		expect(iq.tag).toBe('iq')
		expect(parseIqResult({ tag: 'iq', attrs: { type: 'result' } }).ok).toBe(true)
		expect(
			parseIqResult({
				tag: 'iq',
				attrs: { type: 'error' },
				content: [{ tag: 'error', attrs: { code: '403', text: 'forbidden' } }]
			})
		).toEqual({ ok: false, code: 403, text: 'forbidden' })

		const redacted = redactBinaryNodeForLog({
			tag: 'message',
			attrs: { from: '6281234567890@s.whatsapp.net' },
			content: Buffer.from('secret-bytes')
		})
		expect(JSON.stringify(redacted)).not.toContain('6281234567890')
		expect(JSON.stringify(redacted)).toContain('[Binary length=12]')

		const reg = createDefaultFeatureRegistry()
		expect(checkCapabilitySupport(reg, 'TRN-LIFECYCLE-FSM').enabled).toBe(true)
		expect(checkCapabilitySupport(reg, 'UNKNOWN-ID').known).toBe(false)
	})

	it('enforces group role permissions accurately', () => {
		const meta = {
			id: '120363000001@g.us',
			owner: '6281111111111@s.whatsapp.net',
			restrict: true,
			isCommunity: false,
			participants: [
				{ id: '6281111111111@s.whatsapp.net', admin: 'superadmin' as const },
				{ id: '6282222222222@s.whatsapp.net', admin: 'admin' as const },
				{ id: '6283333333333@s.whatsapp.net', admin: null }
			]
		}
		expect(canPerformGroupAction(meta, '6281111111111@s.whatsapp.net', 'participants-promote')).toBe(true)
		expect(canPerformGroupAction(meta, '6282222222222@s.whatsapp.net', 'participants-add')).toBe(true)
		expect(canPerformGroupAction(meta, '6282222222222@s.whatsapp.net', 'link-community-subgroup')).toBe(false)
		expect(canPerformGroupAction(meta, '6283333333333@s.whatsapp.net', 'update-subject')).toBe(false)
		expect(() => assertGroupRolePermission(meta, '6283333333333@s.whatsapp.net', 'participants-remove')).toThrow(
			ZoBaileysError
		)
	})

	it('requires explicit opt-in for channel follow/unfollow and validates status & call signaling', () => {
		expect(parseChannelReference('https://whatsapp.com/channel/0029VaTestInvite')).toEqual({
			kind: 'invite',
			inviteCode: '0029VaTestInvite'
		})
		expect(parseChannelReference('120363000000000001@newsletter')).toEqual({
			kind: 'jid',
			jid: '120363000000000001@newsletter'
		})

		const reg = createDefaultFeatureRegistry()
		expect(() =>
			buildExplicitNewsletterSubscriptionIq('iq-2', '120363000000000001@newsletter', 'follow', reg)
		).toThrow(ZoBaileysError)
		reg.enableExperimental('CH-NEWSLETTER-EXPLICIT')
		const followIq = buildExplicitNewsletterSubscriptionIq('iq-2', '120363000000000001@newsletter', 'follow', reg)
		expect(followIq.attrs.xmlns).toBe('w:mex')

		reg.enableExperimental('CH-STATUS-SCOPED-PUBLICATION')
		const statusSpec = validateStatusPublication(
			{ destinationJid: 'status@broadcast', recipients: ['6281111111111:2@s.whatsapp.net', '999888777@lid'] },
			reg
		)
		expect(statusSpec.normalizedRecipients).toEqual(['6281111111111@s.whatsapp.net', '999888777@lid'])

		const parsedCall = parseCallSignalingNode({
			tag: 'call',
			attrs: { id: 'c1', from: '6281111111111@s.whatsapp.net' },
			content: [{ tag: 'offer', attrs: { 'call-id': 'CALL-42', 'call-creator': '6281111111111:1@s.whatsapp.net' }, content: [{ tag: 'video', attrs: {} }] }]
		})
		expect(parsedCall).toEqual({
			callId: 'CALL-42',
			from: '6281111111111@s.whatsapp.net',
			status: 'offer',
			isVideo: true
		})

		reg.enableExperimental('CALL-SIGNALING-SAFE')
		const rejectNode = buildExplicitRejectCallNode('st-1', 'CALL-42', '6281111111111@s.whatsapp.net', reg)
		expect(rejectNode.tag).toBe('call')
	})
})
