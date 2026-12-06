import { type BinaryNode, getBinaryNodeChild, S_WHATSAPP_NET } from '../../WABinary'
import { redactSensitiveData, ZoBaileysError } from '../diagnostics'
import type { FeatureDescriptor, FeatureRegistry } from '../registry'

export interface TypedIqSpec {
	id: string
	type: 'get' | 'set'
	xmlns: string
	to?: string
	content?: BinaryNode[]
}

export function buildTypedIq(spec: TypedIqSpec): BinaryNode {
	if (!spec.id || !spec.xmlns) {
		throw new ZoBaileysError('IQ stanza requires non-empty id and xmlns', {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 400
		})
	}

	return {
		tag: 'iq',
		attrs: {
			id: spec.id,
			type: spec.type,
			xmlns: spec.xmlns,
			to: spec.to ?? S_WHATSAPP_NET
		},
		content: spec.content
	}
}

export function parseIqResult(
	node: BinaryNode
): { ok: true; node: BinaryNode } | { ok: false; code: number; text: string } {
	if (node.tag !== 'iq') {
		throw new ZoBaileysError(`Expected <iq> stanza, received <${node.tag}>`, {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 400
		})
	}

	if (node.attrs.type === 'error') {
		const errNode = getBinaryNodeChild(node, 'error')
		const code = Number(errNode?.attrs.code ?? 500)
		const text = errNode?.attrs.text ?? 'iq error'
		return { ok: false, code: Number.isFinite(code) ? code : 500, text }
	}

	return { ok: true, node }
}

/**
 * Redact BinaryNode binary contents and JIDs for safe diagnostic inspection.
 */
export function redactBinaryNodeForLog(node: BinaryNode, depth = 0): Record<string, unknown> {
	if (depth > 6) {
		return { tag: node.tag, truncated: true }
	}

	const attrs = redactSensitiveData(node.attrs)
	let content: unknown
	if (Array.isArray(node.content)) {
		content = node.content.map(c => redactBinaryNodeForLog(c, depth + 1))
	} else if (node.content instanceof Uint8Array) {
		content = `[Binary length=${node.content.byteLength}]`
	} else if (typeof node.content === 'string') {
		content = redactSensitiveData(node.content)
	}

	return {
		tag: node.tag,
		attrs,
		...(content !== undefined ? { content } : {})
	}
}

/**
 * Inspect capability support strictly from the local FeatureRegistry without querying protected endpoints.
 */
export function checkCapabilitySupport(
	registry: FeatureRegistry,
	featureId: string
): { known: boolean; enabled: boolean; descriptor?: FeatureDescriptor } {
	const descriptor = registry.get(featureId)
	if (!descriptor) {
		return { known: false, enabled: false }
	}

	return {
		known: true,
		enabled: registry.isEnabled(featureId),
		descriptor
	}
}
