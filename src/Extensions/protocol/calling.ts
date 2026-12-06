import { type BinaryNode, jidNormalizedUser } from '../../WABinary'
import { ZoBaileysError } from '../diagnostics'
import type { FeatureRegistry } from '../registry'

export type CallSignalingStatus = 'offer' | 'accept' | 'reject' | 'timeout' | 'terminate' | 'unknown'

export interface ParsedCallSignal {
	callId: string
	from: string
	status: CallSignalingStatus
	isVideo: boolean
}

/**
 * Parse incoming `<call>` signaling stanzas safely (signaling metadata only; no VoIP WASM).
 */
export function parseCallSignalingNode(node: BinaryNode): ParsedCallSignal {
	if (node.tag !== 'call') {
		throw new ZoBaileysError(`Expected <call> node, got <${node.tag}>`, {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 400
		})
	}

	const children = Array.isArray(node.content) ? node.content : []
	const primary = children[0]
	const tag = primary?.tag
	let status: CallSignalingStatus = 'unknown'
	if (tag === 'offer' || tag === 'accept' || tag === 'reject' || tag === 'timeout' || tag === 'terminate') {
		status = tag
	}

	const callId = primary?.attrs['call-id'] ?? node.attrs.id ?? ''
	const fromRaw = primary?.attrs['call-creator'] ?? node.attrs.from ?? ''
	if (!callId || !fromRaw) {
		throw new ZoBaileysError('Call signaling node missing call-id or sender', {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 400
		})
	}

	const isVideo = Array.isArray(primary?.content) && primary.content.some(c => c.tag === 'video')
	return {
		callId,
		from: jidNormalizedUser(fromRaw) || fromRaw,
		status,
		isVideo
	}
}

/**
 * Build an explicit caller-initiated `<call><reject .../></call>` stanza.
 */
export function buildExplicitRejectCallNode(
	stanzaId: string,
	callId: string,
	callFrom: string,
	registry?: FeatureRegistry
): BinaryNode {
	registry?.assertEnabled('CALL-SIGNALING-SAFE')
	if (!stanzaId || !callId || !callFrom) {
		throw new ZoBaileysError('Reject call requires stanzaId, callId, and callFrom', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	return {
		tag: 'call',
		attrs: {
			id: stanzaId,
			to: callFrom
		},
		content: [
			{
				tag: 'reject',
				attrs: {
					'call-id': callId,
					'call-creator': callFrom,
					count: '0'
				}
			}
		]
	}
}
