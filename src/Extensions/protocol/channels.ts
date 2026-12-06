import { type BinaryNode, isJidNewsletter, S_WHATSAPP_NET } from '../../WABinary'
import { ZoBaileysError } from '../diagnostics'
import type { FeatureRegistry } from '../registry'

export type ChannelReference = { kind: 'jid'; jid: string } | { kind: 'invite'; inviteCode: string }

/**
 * Parse a newsletter JID or explicit WhatsApp channel invite URL (`https://whatsapp.com/channel/<code>`).
 * Pure parser: never performs network calls or automatic follows.
 */
export function parseChannelReference(input: string): ChannelReference {
	const trimmed = input.trim()
	if (!trimmed) {
		throw new ZoBaileysError('Channel reference must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (isJidNewsletter(trimmed)) {
		return { kind: 'jid', jid: trimmed }
	}

	const match = /^https?:\/\/(?:www\.)?(?:whatsapp\.com|wa\.me)\/channel\/([A-Za-z0-9_-]{6,64})\/?$/i.exec(trimmed)
	if (match?.[1]) {
		return { kind: 'invite', inviteCode: match[1] }
	}

	throw new ZoBaileysError('Invalid newsletter JID or channel invite URL', {
		reasonCode: 'ERR_VALIDATION',
		statusCode: 400
	})
}

/**
 * Build an explicit caller-initiated newsletter follow/unfollow MEX IQ stanza.
 * Requires explicit opt-in via FeatureRegistry when registry is provided.
 */
export function buildExplicitNewsletterSubscriptionIq(
	stanzaId: string,
	newsletterJid: string,
	action: 'follow' | 'unfollow',
	registry?: FeatureRegistry
): BinaryNode {
	registry?.assertEnabled('CH-NEWSLETTER-EXPLICIT')
	if (!isJidNewsletter(newsletterJid)) {
		throw new ZoBaileysError(`Invalid newsletter JID: ${newsletterJid}`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const queryId = action === 'follow' ? '7871414976211147' : '7238632346214362'
	const payload = JSON.stringify({ variables: { newsletter_id: newsletterJid } })
	return {
		tag: 'iq',
		attrs: {
			id: stanzaId,
			type: 'get',
			xmlns: 'w:mex',
			to: S_WHATSAPP_NET
		},
		content: [
			{
				tag: 'query',
				attrs: { query_id: queryId },
				content: new TextEncoder().encode(payload)
			}
		]
	}
}
