import { randomBytes } from 'crypto'
import { proto } from '../../../WAProto/index.js'
import type { BinaryNode } from '../../WABinary'
import { ZoBaileysError } from '../diagnostics'
import type { FeatureRegistry } from '../registry'

export const BUILDER_LIMITS = {
	maxTitleChars: 200,
	maxBodyChars: 4096,
	maxFooterChars: 120,
	maxButtons: 10,
	maxListSections: 10,
	maxListRowsPerSection: 20,
	maxCarouselCards: 10,
	maxPollOptions: 12,
	maxStickersPerPack: 30,
	maxRichSubmessages: 24,
	maxJsonParamsBytes: 8192
} as const

export type FallbackMode = 'none' | 'text'

export interface BuilderPolicyOptions {
	registry?: FeatureRegistry
	fallback?: FallbackMode
}

export interface BuiltMessageEnvelope {
	featureId: string
	message: proto.IMessage
	usedFallback: boolean
	fallbackReason?: string
	additionalNodes?: BinaryNode[]
	additionalAttributes?: Record<string, string>
	encodedByteLength: number
}

export type NativeFlowButtonSpec =
	| { type: 'reply'; id: string; displayText: string }
	| { type: 'url'; displayText: string; url: string; merchantUrl?: string }
	| { type: 'copy'; displayText: string; copyCode: string }
	| { type: 'call'; displayText: string; phoneNumber: string }
	| { type: 'location'; displayText: string }
	| { type: 'address'; displayText: string; country?: 'IN' | 'SG' }
	| { type: 'reminder'; displayText: string; id?: string }
	| { type: 'webview'; displayText: string; url: string }
	| {
			type: 'flow'
			displayText: string
			flowId: string
			flowToken?: string
			screen?: string
			actionData?: Record<string, unknown>
	  }

export interface NativeFlowSectionRow {
	id: string
	title: string
	description?: string
	header?: string
}

export interface NativeFlowSection {
	title?: string
	rows: readonly NativeFlowSectionRow[]
}

export interface NativeFlowMessageInput {
	headerTitle?: string
	headerSubtitle?: string
	headerImageMessage?: proto.Message.IImageMessage
	headerVideoMessage?: proto.Message.IVideoMessage
	headerDocumentMessage?: proto.Message.IDocumentMessage
	hasMediaAttachment?: boolean
	body: string
	footer?: string
	buttons?: readonly NativeFlowButtonSpec[]
	list?: {
		buttonText: string
		sections: readonly NativeFlowSection[]
	}
	viewOnce?: boolean
	bizFlowName?: 'mixed' | 'single_select' | 'send_location' | 'address_message'
}

export interface CarouselCardInput {
	headerTitle?: string
	headerSubtitle?: string
	imageMessage?: proto.Message.IImageMessage
	hasMediaAttachment?: boolean
	body: string
	footer?: string
	buttons: readonly NativeFlowButtonSpec[]
}

export interface CarouselMessageInput {
	headerTitle?: string
	body: string
	footer?: string
	cards: readonly CarouselCardInput[]
}

export interface AlbumMessageInput {
	expectedImageCount: number
	expectedVideoCount?: number
}

export type AIRichBlock =
	| { type: 'text'; text: string }
	| { type: 'code'; language: string; code: string }
	| { type: 'table'; title?: string; rows: ReadonlyArray<{ heading?: boolean; cells: readonly string[] }> }
	| { type: 'latex'; text: string; expressions: readonly string[] }
	| { type: 'map'; latitude: number; longitude: number; annotations: readonly string[] }
	| { type: 'image'; text?: string; url: string; previewUrl?: string }
	| { type: 'grid'; urls: readonly string[] }

export interface AIRichResponseInput {
	blocks: readonly AIRichBlock[]
	wrapBotForwarded?: boolean
	includeUnifiedResponse?: boolean
	isGroup?: boolean
	botDisclaimerText?: string
	renderMode?: 'interactive_card' | 'proto_bot_forwarded'
}

export interface PollCreationInput {
	name: string
	options: readonly string[]
	selectableOptionsCount?: number
	encKey?: Uint8Array
}

export interface EventMessageInput {
	name: string
	description?: string
	startTimeSec: number
	endTimeSec?: number
	joinLink?: string
	isCanceled?: boolean
	isScheduleCall?: boolean
	extraGuestsAllowed?: boolean
	messageSecret?: Uint8Array
}

export interface KeepInChatInput {
	messageKey: proto.IMessageKey
	keep: boolean
	timestampMs?: number
}

export interface StickerPackInput {
	stickerPackId: string
	name: string
	publisher: string
	caption?: string
	stickers: ReadonlyArray<{
		fileName: string
		isAnimated?: boolean
		emojis?: readonly string[]
		mimetype?: string
	}>
}

export interface OrderDisplayInput {
	orderId: string
	itemCount: number
	orderTitle?: string
	message?: string
	sellerJid?: string
	totalAmount1000?: number
	totalCurrencyCode?: string
}

function assertBoundedString(value: string, field: string, maxLen: number, allowEmpty = false): string {
	if (typeof value !== 'string') {
		throw new ZoBaileysError(`${field} must be a string`, { reasonCode: 'ERR_VALIDATION', statusCode: 400 })
	}

	const trimmed = value.trim()
	if (!allowEmpty && trimmed.length === 0) {
		throw new ZoBaileysError(`${field} must not be empty`, { reasonCode: 'ERR_VALIDATION', statusCode: 400 })
	}

	if (value.length > maxLen) {
		throw new ZoBaileysError(`${field} exceeds max length (${maxLen})`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	return value
}

function assertSafeHttpUrl(raw: string, field: string): string {
	let u: URL
	try {
		u = new URL(raw)
	} catch {
		throw new ZoBaileysError(`${field} must be a valid URL`, { reasonCode: 'ERR_VALIDATION', statusCode: 400 })
	}

	if (u.protocol !== 'https:' && u.protocol !== 'http:') {
		throw new ZoBaileysError(`${field} must use http or https protocol`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	return u.toString()
}

const MAX_PROTO_MESSAGE_BYTES = 256 * 1024

/**
 * Validate encode/decode round-trip and key-preservation invariants against pinned WAProto.Message.
 */
export function verifyProtoMessageRoundTrip(message: proto.IMessage): number {
	const encoded = proto.Message.encode(message).finish()
	if (encoded.byteLength === 0 || encoded.byteLength > MAX_PROTO_MESSAGE_BYTES) {
		throw new ZoBaileysError(`Encoded WAProto.Message byte length out of bounds (${encoded.byteLength})`, {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 400
		})
	}

	const decoded = proto.Message.decode(encoded)
	if (!decoded || typeof decoded !== 'object') {
		throw new ZoBaileysError('Failed to decode WAProto.Message round-trip', {
			reasonCode: 'ERR_PROTOCOL_INVALID',
			statusCode: 500
		})
	}

	const decodedObj = proto.Message.toObject(decoded, { defaults: false }) as Record<string, unknown>
	for (const [k, v] of Object.entries(message as Record<string, unknown>)) {
		if (v === undefined || v === null) continue
		if (decodedObj[k] === undefined || decodedObj[k] === null) {
			throw new ZoBaileysError(`WAProto.Message round-trip dropped expected field: ${k}`, {
				reasonCode: 'ERR_PROTOCOL_INVALID',
				statusCode: 400
			})
		}
	}

	return encoded.byteLength
}

function toNativeFlowButton(
	btn: NativeFlowButtonSpec
): proto.Message.InteractiveMessage.NativeFlowMessage.INativeFlowButton {
	switch (btn.type) {
		case 'reply':
			return {
				name: 'quick_reply',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					id: assertBoundedString(btn.id, 'button.id', 128)
				})
			}
		case 'url':
			return {
				name: 'cta_url',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					url: assertSafeHttpUrl(btn.url, 'button.url'),
					...(btn.merchantUrl ? { merchant_url: assertSafeHttpUrl(btn.merchantUrl, 'button.merchantUrl') } : {})
				})
			}
		case 'copy':
			return {
				name: 'cta_copy',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					copy_code: assertBoundedString(btn.copyCode, 'button.copyCode', 256)
				})
			}
		case 'call':
			return {
				name: 'cta_call',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					phone_number: assertBoundedString(btn.phoneNumber, 'button.phoneNumber', 32)
				})
			}
		case 'location':
			return {
				name: 'send_location',
				buttonParamsJson: btn.displayText?.trim()
					? JSON.stringify({
							display_text: assertBoundedString(btn.displayText, 'button.displayText', 64)
						})
					: '{}'
			}
		/**
		 * Note: `address_message` is a Meta WABA regional commerce flow restricted to approved IN/SG accounts;
		 * standard +62 personal/regular clients will not render this button.
		 */
		case 'address':
			return {
				name: 'address_message',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					...(btn.country ? { country: btn.country } : {})
				})
			}
		case 'reminder':
			return {
				name: 'cta_reminder',
				buttonParamsJson: JSON.stringify({
					display_text: assertBoundedString(btn.displayText, 'button.displayText', 64),
					...(btn.id ? { id: assertBoundedString(btn.id, 'button.id', 128) } : {})
				})
			}
		case 'webview':
			return {
				name: 'open_webview',
				buttonParamsJson: JSON.stringify({
					title: assertBoundedString(btn.displayText, 'button.displayText', 64),
					link: { url: assertSafeHttpUrl(btn.url, 'button.url') }
				})
			}
		case 'flow': {
			const params = JSON.stringify({
				flow_message_version: '3',
				flow_id: assertBoundedString(btn.flowId, 'button.flowId', 128),
				flow_cta: assertBoundedString(btn.displayText, 'button.displayText', 64),
				...(btn.flowToken ? { flow_token: assertBoundedString(btn.flowToken, 'button.flowToken', 256) } : {}),
				...(btn.screen ? { flow_action_payload: { screen: btn.screen, data: btn.actionData ?? {} } } : {})
			})
			if (Buffer.byteLength(params, 'utf8') > BUILDER_LIMITS.maxJsonParamsBytes) {
				throw new ZoBaileysError('Flow button params exceed maxJsonParamsBytes', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			return { name: 'galaxy_message', buttonParamsJson: params }
		}
	}
}

/**
 * Optional `<biz><interactive type="native_flow" v="1"><native_flow v="9" name="..."/></interactive></biz>`
 * stanza node per F04 MIT reference.
 */
export function buildNativeFlowBizNode(flowName = 'mixed'): BinaryNode {
	return {
		tag: 'biz',
		attrs: {},
		content: [
			{
				tag: 'interactive',
				attrs: { type: 'native_flow', v: '1' },
				content: [{ tag: 'native_flow', attrs: { v: '9', name: flowName } }]
			}
		]
	}
}

function wrapWithFallbackPolicy(
	featureId: string,
	buildFn: () => { message: proto.IMessage; additionalNodes?: BinaryNode[] },
	renderTextFallback: () => string,
	policy: BuilderPolicyOptions
): BuiltMessageEnvelope {
	if (policy.registry && !policy.registry.isEnabled(featureId)) {
		if (policy.fallback === 'text') {
			const fallbackMsg: proto.IMessage = { conversation: renderTextFallback() }
			const encodedByteLength = verifyProtoMessageRoundTrip(fallbackMsg)
			return {
				featureId,
				message: fallbackMsg,
				usedFallback: true,
				fallbackReason: `Feature ${featureId} is not enabled; applied pre-send semantic text fallback`,
				encodedByteLength
			}
		}

		policy.registry.assertEnabled(featureId)
	}

	try {
		const { message, additionalNodes } = buildFn()
		const encodedByteLength = verifyProtoMessageRoundTrip(message)
		return {
			featureId,
			message,
			usedFallback: false,
			additionalNodes,
			encodedByteLength
		}
	} catch (err) {
		const code = err instanceof ZoBaileysError ? err.reasonCode : ''
		if (
			policy.fallback === 'text' &&
			(code === 'ERR_FEATURE_DISABLED' || code === 'ERR_EXPERIMENTAL_OPT_IN_REQUIRED')
		) {
			const fallbackMsg: proto.IMessage = { conversation: renderTextFallback() }
			const encodedByteLength = verifyProtoMessageRoundTrip(fallbackMsg)
			return {
				featureId,
				message: fallbackMsg,
				usedFallback: true,
				fallbackReason: err instanceof Error ? err.message : String(err),
				encodedByteLength
			}
		}

		throw err
	}
}

/**
 * Build a deterministic, schema-validated Native Flow interactive message (buttons and/or single-select list).
 */
export function buildNativeFlowButtonsMessage(
	input: NativeFlowMessageInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const fallbackText = () => {
		const lines = [input.headerTitle, input.body, input.footer].filter(Boolean) as string[]
		for (const btn of input.buttons ?? []) {
			lines.push(`- ${btn.displayText}${btn.type === 'url' || btn.type === 'webview' ? `: ${btn.url}` : ''}`)
		}

		if (input.list) {
			for (const sec of input.list.sections) {
				if (sec.title) lines.push(`[${sec.title}]`)
				for (const r of sec.rows) {
					lines.push(`- ${r.title}${r.description ? ` — ${r.description}` : ''}`)
				}
			}
		}

		return lines.join('\n').slice(0, BUILDER_LIMITS.maxBodyChars) || 'Interactive message'
	}

	return wrapWithFallbackPolicy(
		'RICH-NATIVE-FLOW-BUTTONS',
		() => {
			const body = assertBoundedString(input.body, 'body', BUILDER_LIMITS.maxBodyChars)
			const buttons: proto.Message.InteractiveMessage.NativeFlowMessage.INativeFlowButton[] = []
			const rawButtons = input.buttons ?? []
			if (rawButtons.length > BUILDER_LIMITS.maxButtons) {
				throw new ZoBaileysError(`Button count exceeds max (${BUILDER_LIMITS.maxButtons})`, {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			for (const b of rawButtons) {
				buttons.push(toNativeFlowButton(b))
			}

			if (input.list) {
				if (input.list.sections.length === 0 || input.list.sections.length > BUILDER_LIMITS.maxListSections) {
					throw new ZoBaileysError(`List sections must be 1..${BUILDER_LIMITS.maxListSections}`, {
						reasonCode: 'ERR_VALIDATION',
						statusCode: 400
					})
				}

				const sections = input.list.sections.map(sec => {
					if (sec.rows.length === 0 || sec.rows.length > BUILDER_LIMITS.maxListRowsPerSection) {
						throw new ZoBaileysError(`Section rows must be 1..${BUILDER_LIMITS.maxListRowsPerSection}`, {
							reasonCode: 'ERR_VALIDATION',
							statusCode: 400
						})
					}

					return {
						...(sec.title
							? { title: assertBoundedString(sec.title, 'section.title', BUILDER_LIMITS.maxTitleChars) }
							: {}),
						rows: sec.rows.map(r => ({
							id: assertBoundedString(r.id, 'row.id', 128),
							title: assertBoundedString(r.title, 'row.title', BUILDER_LIMITS.maxTitleChars),
							...(r.description ? { description: assertBoundedString(r.description, 'row.description', 512) } : {}),
							...(r.header ? { header: assertBoundedString(r.header, 'row.header', 128) } : {})
						}))
					}
				})

				buttons.push({
					name: 'single_select',
					buttonParamsJson: JSON.stringify({
						title: assertBoundedString(input.list.buttonText, 'list.buttonText', 64),
						sections
					})
				})
			}

			if (buttons.length === 0) {
				throw new ZoBaileysError('Interactive message requires at least one button or list', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const interactive: proto.Message.IInteractiveMessage = {
				body: { text: body },
				nativeFlowMessage: {
					buttons,
					messageParamsJson: '',
					messageVersion: 1
				}
			}

			if (
				input.headerTitle ||
				input.headerSubtitle ||
				input.headerImageMessage ||
				input.headerVideoMessage ||
				input.headerDocumentMessage
			) {
				const hasMedia = Boolean(
					input.headerImageMessage ||
					input.headerVideoMessage ||
					input.headerDocumentMessage ||
					input.hasMediaAttachment
				)
				interactive.header = {
					...(input.headerTitle
						? { title: assertBoundedString(input.headerTitle, 'headerTitle', BUILDER_LIMITS.maxTitleChars) }
						: {}),
					...(input.headerSubtitle
						? { subtitle: assertBoundedString(input.headerSubtitle, 'headerSubtitle', BUILDER_LIMITS.maxTitleChars) }
						: {}),
					...(input.headerImageMessage ? { imageMessage: input.headerImageMessage } : {}),
					...(input.headerVideoMessage ? { videoMessage: input.headerVideoMessage } : {}),
					...(input.headerDocumentMessage ? { documentMessage: input.headerDocumentMessage } : {}),
					hasMediaAttachment: hasMedia
				}
			}

			if (input.footer) {
				interactive.footer = {
					text: assertBoundedString(input.footer, 'footer', BUILDER_LIMITS.maxFooterChars)
				}
			}

			const inner: proto.IMessage = { interactiveMessage: interactive }
			// Preserve view-once semantics strictly without bypass
			const message: proto.IMessage = input.viewOnce ? { viewOnceMessage: { message: inner } } : inner
			const flowName = input.bizFlowName ?? 'mixed'
			return { message, additionalNodes: [buildNativeFlowBizNode(flowName)] }
		},
		fallbackText,
		policy
	)
}

/**
 * Build a deterministic, bounded Interactive Carousel message (1..10 cards).
 */
export function buildCarouselMessage(
	input: CarouselMessageInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const fallbackText = () => {
		const parts = [input.headerTitle, input.body]
		input.cards.forEach((c, idx) => {
			parts.push(`[Card ${idx + 1}] ${c.headerTitle ? `${c.headerTitle}: ` : ''}${c.body}`)
		})
		if (input.footer) parts.push(input.footer)
		return parts.filter(Boolean).join('\n').slice(0, BUILDER_LIMITS.maxBodyChars)
	}

	return wrapWithFallbackPolicy(
		'RICH-CAROUSEL',
		() => {
			if (input.cards.length === 0 || input.cards.length > BUILDER_LIMITS.maxCarouselCards) {
				throw new ZoBaileysError(`Carousel cards must be 1..${BUILDER_LIMITS.maxCarouselCards}`, {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const body = assertBoundedString(input.body, 'body', BUILDER_LIMITS.maxBodyChars)
			const cards: proto.Message.IInteractiveMessage[] = input.cards.map((card, i) => {
				if (card.buttons.length === 0 || card.buttons.length > BUILDER_LIMITS.maxButtons) {
					throw new ZoBaileysError(`Card ${i} buttons must be 1..${BUILDER_LIMITS.maxButtons}`, {
						reasonCode: 'ERR_VALIDATION',
						statusCode: 400
					})
				}

				return {
					...(card.headerTitle || card.headerSubtitle || card.imageMessage || card.hasMediaAttachment !== undefined
						? {
								header: {
									...(card.headerTitle
										? { title: assertBoundedString(card.headerTitle, 'card.headerTitle', BUILDER_LIMITS.maxTitleChars) }
										: {}),
									...(card.headerSubtitle
										? {
												subtitle: assertBoundedString(
													card.headerSubtitle,
													'card.headerSubtitle',
													BUILDER_LIMITS.maxTitleChars
												)
											}
										: {}),
									...(card.imageMessage ? { imageMessage: card.imageMessage } : {}),
									hasMediaAttachment: Boolean(card.imageMessage || card.hasMediaAttachment)
								}
							}
						: {}),
					body: { text: assertBoundedString(card.body, 'card.body', BUILDER_LIMITS.maxBodyChars) },
					...(card.footer
						? { footer: { text: assertBoundedString(card.footer, 'card.footer', BUILDER_LIMITS.maxFooterChars) } }
						: {}),
					nativeFlowMessage: {
						buttons: card.buttons.map(toNativeFlowButton),
						messageVersion: 1
					}
				}
			})

			const message: proto.IMessage = {
				interactiveMessage: {
					...(input.headerTitle
						? { header: { title: assertBoundedString(input.headerTitle, 'headerTitle', BUILDER_LIMITS.maxTitleChars) } }
						: {}),
					body: { text: body },
					...(input.footer
						? { footer: { text: assertBoundedString(input.footer, 'footer', BUILDER_LIMITS.maxFooterChars) } }
						: {}),
					carouselMessage: {
						cards,
						messageVersion: 1,
						carouselCardType: proto.Message.InteractiveMessage.CarouselMessage.CarouselCardType.HSCROLL_CARDS
					}
				}
			}
			return { message, additionalNodes: [buildNativeFlowBizNode('mixed')] }
		},
		fallbackText,
		policy
	)
}

/**
 * Build a schema-validated AlbumMessage container.
 */
export function buildAlbumMessage(input: AlbumMessageInput, policy: BuilderPolicyOptions = {}): BuiltMessageEnvelope {
	const fallbackText = () => `Album (${input.expectedImageCount} images, ${input.expectedVideoCount ?? 0} videos)`

	return wrapWithFallbackPolicy(
		'RICH-ALBUM-CONTAINER',
		() => {
			const imgCount = input.expectedImageCount
			const vidCount = input.expectedVideoCount ?? 0
			if (
				!Number.isInteger(imgCount) ||
				imgCount < 0 ||
				!Number.isInteger(vidCount) ||
				vidCount < 0 ||
				imgCount + vidCount < 2
			) {
				throw new ZoBaileysError('Album requires non-negative integer counts totaling >= 2 items', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			return {
				message: {
					albumMessage: {
						expectedImageCount: imgCount,
						expectedVideoCount: vidCount
					}
				}
			}
		},
		fallbackText,
		policy
	)
}

/**
 * Build a clean WAProto.AIRichResponseMessage without spoofing bot verification metadata.
 */
export function buildAIRichResponseMessage(
	input: AIRichResponseInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const fallbackText = () =>
		input.blocks
			.map(b => {
				if (b.type === 'text') return b.text
				if (b.type === 'code') return `\`\`\`${b.language}\n${b.code}\n\`\`\``
				if (b.type === 'latex') return b.text
				if (b.type === 'table') return [b.title, ...b.rows.map(r => r.cells.join(' | '))].filter(Boolean).join('\n')
				if (b.type === 'map') return `Map (${b.latitude}, ${b.longitude})`
				if (b.type === 'image') return b.text ?? b.url
				return b.urls.join('\n')
			})
			.join('\n\n')
			.slice(0, BUILDER_LIMITS.maxBodyChars)

	return wrapWithFallbackPolicy(
		'RICH-AI-RICH-RESPONSE',
		() => {
			if (input.blocks.length === 0 || input.blocks.length > BUILDER_LIMITS.maxRichSubmessages) {
				throw new ZoBaileysError(`Rich response blocks must be 1..${BUILDER_LIMITS.maxRichSubmessages}`, {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			if (input.renderMode === 'interactive_card') {
				const mdParts: string[] = []
				let primaryCopyPayload = ''
				for (const block of input.blocks) {
					if (block.type === 'text') {
						mdParts.push(assertBoundedString(block.text, 'text', BUILDER_LIMITS.maxBodyChars))
					} else if (block.type === 'code') {
						const lang = assertBoundedString(block.language, 'code.language', 40)
						const code = assertBoundedString(block.code, 'code.code', BUILDER_LIMITS.maxBodyChars)
						if (!primaryCopyPayload) primaryCopyPayload = code
						mdParts.push(`\`\`\`${lang}\n${code}\n\`\`\``)
					} else if (block.type === 'table') {
						const widths = block.rows.reduce<number[]>((acc, row) => {
							row.cells.forEach((cell, idx) => {
								acc[idx] = Math.max(acc[idx] ?? 0, String(cell).length)
							})
							return acc
						}, [])
						const formattedRows = block.rows.map((row, rIdx) => {
							const line = row.cells.map((c, idx) => String(c).padEnd(widths[idx] ?? String(c).length)).join(' | ')
							if (rIdx === 0 && row.heading) {
								const sep = widths.map(w => '-'.repeat(Math.max(w, 3))).join('-+-')
								return `${line}\n${sep}`
							}

							return line
						})
						const titleLine = block.title
							? `*${assertBoundedString(block.title, 'table.title', BUILDER_LIMITS.maxTitleChars)}*\n`
							: ''
						mdParts.push(`${titleLine}\`\`\`\n${formattedRows.join('\n')}\n\`\`\``)
					} else if (block.type === 'latex') {
						mdParts.push(assertBoundedString(block.text, 'latex.text', BUILDER_LIMITS.maxBodyChars))
					} else if (block.type === 'map') {
						mdParts.push(
							`Map: ${block.latitude}, ${block.longitude}${block.annotations.length ? ` (${block.annotations.join(', ')})` : ''}`
						)
					} else if (block.type === 'image') {
						mdParts.push(block.text ? `${block.text}: ${block.url}` : block.url)
					} else {
						mdParts.push(block.urls.join('\n'))
					}
				}

				const bodyText = (mdParts.join('\n\n').trim() || fallbackText()).slice(0, BUILDER_LIMITS.maxBodyChars)
				const copyCode = (primaryCopyPayload || bodyText).slice(0, 256)
				const firstTitle =
					input.blocks.find((b): b is Extract<AIRichBlock, { type: 'table' }> => b.type === 'table' && Boolean(b.title))
						?.title ?? 'AI Rich Response'
				const interactiveMessage: proto.IMessage = {
					interactiveMessage: {
						header: {
							title: assertBoundedString(firstTitle, 'headerTitle', BUILDER_LIMITS.maxTitleChars),
							hasMediaAttachment: false
						},
						body: { text: bodyText },
						footer: { text: 'KAGE AI Rich Response' },
						nativeFlowMessage: {
							buttons: [
								toNativeFlowButton({ type: 'copy', displayText: 'Copy Output', copyCode }),
								toNativeFlowButton({ type: 'reply', id: 'kage_ai_more', displayText: 'Regenerate / Ask More' })
							],
							messageParamsJson: '',
							messageVersion: 1
						}
					}
				}
				return { message: interactiveMessage, additionalNodes: [buildNativeFlowBizNode('mixed')] }
			}

			const Sub = proto.AIRichResponseSubMessageType
			const submessages: proto.IAIRichResponseSubMessage[] = input.blocks.map(block => {
				switch (block.type) {
					case 'text':
						return {
							messageType: Sub.AI_RICH_RESPONSE_TEXT,
							messageText: assertBoundedString(block.text, 'text', BUILDER_LIMITS.maxBodyChars)
						}
					case 'code':
						return {
							messageType: Sub.AI_RICH_RESPONSE_CODE,
							codeMetadata: {
								codeLanguage: assertBoundedString(block.language, 'code.language', 40),
								codeBlocks: [
									{
										highlightType:
											proto.AIRichResponseCodeMetadata.AIRichResponseCodeHighlightType
												.AI_RICH_RESPONSE_CODE_HIGHLIGHT_DEFAULT,
										codeContent: assertBoundedString(block.code, 'code.code', BUILDER_LIMITS.maxBodyChars)
									}
								]
							}
						}
					case 'table':
						return {
							messageType: Sub.AI_RICH_RESPONSE_TABLE,
							tableMetadata: {
								...(block.title
									? { title: assertBoundedString(block.title, 'table.title', BUILDER_LIMITS.maxTitleChars) }
									: {}),
								rows: block.rows.map(r => ({ isHeading: Boolean(r.heading), items: [...r.cells] }))
							}
						}
					case 'latex':
						return {
							messageType: Sub.AI_RICH_RESPONSE_LATEX,
							latexMetadata: {
								text: assertBoundedString(block.text, 'latex.text', BUILDER_LIMITS.maxBodyChars),
								expressions: block.expressions.map(expr => ({ latexExpression: expr }))
							}
						}
					case 'map':
						return {
							messageType: Sub.AI_RICH_RESPONSE_MAP,
							mapMetadata: {
								centerLatitude: block.latitude,
								centerLongitude: block.longitude,
								annotations: block.annotations.map((ann, idx) => ({
									annotationNumber: idx + 1,
									title: ann,
									body: ann
								}))
							}
						}
					case 'image':
						return {
							messageType: Sub.AI_RICH_RESPONSE_INLINE_IMAGE,
							imageMetadata: {
								...(block.text ? { imageText: block.text } : {}),
								imageUrl: {
									imageHighResUrl: assertSafeHttpUrl(block.url, 'image.url'),
									...(block.previewUrl
										? { imagePreviewUrl: assertSafeHttpUrl(block.previewUrl, 'image.previewUrl') }
										: {})
								}
							}
						}
					case 'grid':
						return {
							messageType: Sub.AI_RICH_RESPONSE_GRID_IMAGE,
							gridImageMetadata: {
								imageUrls: block.urls.map(u => ({ imageHighResUrl: assertSafeHttpUrl(u, 'grid.urls[]') }))
							}
						}
				}
			})

			const sections: Array<Record<string, unknown>> = []
			const mdLines: string[] = []
			for (const b of input.blocks) {
				if (b.type === 'text') mdLines.push(b.text)
				else if (b.type === 'code') mdLines.push(`\`\`\`${b.language}\n${b.code}\n\`\`\``)
				else if (b.type === 'table') {
					if (mdLines.length > 0) {
						sections.push({
							__typename: 'GenAIUnifiedResponseSection',
							view_model: {
								__typename: 'GenAISingleLayoutViewModel',
								primitive: { __typename: 'GenAIMarkdownTextUXPrimitive', text: mdLines.splice(0).join('\n\n') }
							}
						})
					}

					if (b.title) mdLines.push(`**${b.title}**`)
					sections.push({
						__typename: 'GenAIUnifiedResponseSection',
						view_model: {
							__typename: 'GenAISingleLayoutViewModel',
							primitive: {
								__typename: 'GenATableUXPrimitive',
								rows: b.rows.map(r => ({ cells: r.cells.map(c => ({ text: c })) }))
							}
						}
					})
				} else {
					mdLines.push(fallbackText())
				}
			}

			if (mdLines.length > 0 || sections.length === 0) {
				sections.unshift({
					__typename: 'GenAIUnifiedResponseSection',
					view_model: {
						__typename: 'GenAISingleLayoutViewModel',
						primitive: {
							__typename: 'GenAIMarkdownTextUXPrimitive',
							text: mdLines.length > 0 ? mdLines.join('\n\n') : fallbackText()
						}
					}
				})
			}

			const responseId = `kage-${Date.now()}`
			const richBody: proto.IAIRichResponseMessage = {
				messageType: proto.AIRichResponseMessageType.AI_RICH_RESPONSE_TYPE_STANDARD,
				submessages,
				...(input.wrapBotForwarded && input.includeUnifiedResponse
					? {
							unifiedResponse: {
								data: Buffer.from(
									JSON.stringify({
										__typename: 'GenAIUnifiedResponse',
										response_id: responseId,
										sections
									}),
									'utf8'
								)
							}
						}
					: {})
			}

			if (input.wrapBotForwarded) {
				return {
					message: {
						messageContextInfo: {
							deviceListMetadata: {},
							deviceListMetadataVersion: 2,
							botMetadata: {
								botResponseId: responseId,
								messageDisclaimerText: input.botDisclaimerText ?? 'Project KAGE AI Rich'
							}
						},
						botForwardedMessage: {
							message: {
								richResponseMessage: richBody
							}
						}
					},
					...(input.isGroup ? {} : { additionalNodes: [{ tag: 'bot', attrs: { biz_bot: '1' } }] })
				}
			}

			return {
				message: {
					richResponseMessage: richBody
				}
			}
		},
		fallbackText,
		policy
	)
}

export function buildPollCreationMessage(
	input: PollCreationInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const fallbackText = () => `Poll: ${input.name}\n${input.options.map((o, i) => `${i + 1}. ${o}`).join('\n')}`

	return wrapWithFallbackPolicy(
		'MSG-POLL-VOTE-HELPER',
		() => {
			const name = assertBoundedString(input.name, 'poll.name', BUILDER_LIMITS.maxTitleChars)
			if (input.options.length < 2 || input.options.length > BUILDER_LIMITS.maxPollOptions) {
				throw new ZoBaileysError(`Poll options must be 2..${BUILDER_LIMITS.maxPollOptions}`, {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const selectable = input.selectableOptionsCount ?? 1
			if (!Number.isInteger(selectable) || selectable < 1 || selectable > input.options.length) {
				throw new ZoBaileysError('selectableOptionsCount must be between 1 and options.length', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const encKey = input.encKey ?? randomBytes(32)
			if (encKey.byteLength !== 32) {
				throw new ZoBaileysError('Poll encKey must be 32 bytes', { reasonCode: 'ERR_VALIDATION', statusCode: 400 })
			}

			return {
				message: {
					pollCreationMessage: {
						name,
						options: input.options.map(o => ({ optionName: assertBoundedString(o, 'poll.option', 120) })),
						selectableOptionsCount: selectable,
						encKey
					}
				}
			}
		},
		fallbackText,
		policy
	)
}

export function buildEventMessage(input: EventMessageInput, policy: BuilderPolicyOptions = {}): BuiltMessageEnvelope {
	return wrapWithFallbackPolicy(
		'MSG-CORE-SEND-RECV',
		() => {
			const name = assertBoundedString(input.name, 'event.name', BUILDER_LIMITS.maxTitleChars)
			if (!Number.isFinite(input.startTimeSec) || input.startTimeSec <= 0) {
				throw new ZoBaileysError('event.startTimeSec must be a positive epoch timestamp', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const secret =
				input.messageSecret instanceof Uint8Array && input.messageSecret.byteLength === 32
					? input.messageSecret
					: randomBytes(32)

			return {
				message: {
					eventMessage: {
						name,
						...(input.description
							? { description: assertBoundedString(input.description, 'event.description', 2048) }
							: {}),
						startTime: Math.floor(input.startTimeSec),
						...(input.endTimeSec ? { endTime: Math.floor(input.endTimeSec) } : {}),
						...(input.joinLink ? { joinLink: assertSafeHttpUrl(input.joinLink, 'event.joinLink') } : {}),
						isCanceled: Boolean(input.isCanceled),
						...(input.isScheduleCall !== undefined ? { isScheduleCall: Boolean(input.isScheduleCall) } : {}),
						extraGuestsAllowed: input.extraGuestsAllowed ?? true
					},
					messageContextInfo: {
						messageSecret: secret
					}
				},
				additionalNodes: [
					{
						tag: 'meta',
						attrs: { event_type: 'creation' }
					}
				]
			}
		},
		() => `${input.name}${input.description ? `\n${input.description}` : ''}`,
		policy
	)
}

export function buildKeepInChatMessage(
	input: KeepInChatInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	return wrapWithFallbackPolicy(
		'MSG-KEEP-IN-CHAT',
		() => {
			if (!input.messageKey?.id || !input.messageKey?.remoteJid) {
				throw new ZoBaileysError('KeepInChat requires valid messageKey with id and remoteJid', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			const cleanKey: proto.IMessageKey = {
				remoteJid: input.messageKey.remoteJid,
				id: input.messageKey.id,
				fromMe: Boolean(input.messageKey.fromMe),
				...(input.messageKey.participant ? { participant: input.messageKey.participant } : {})
			}
			return {
				message: {
					keepInChatMessage: {
						key: cleanKey,
						keepType: input.keep ? proto.KeepType.KEEP_FOR_ALL : proto.KeepType.UNDO_KEEP_FOR_ALL,
						timestampMs: input.timestampMs ?? Date.now()
					},
					messageContextInfo: {
						messageSecret: randomBytes(32)
					}
				}
			}
		},
		() => (input.keep ? 'Kept message in chat' : 'Unkept message in chat'),
		policy
	)
}

export function buildStickerPackMessage(
	input: StickerPackInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	return wrapWithFallbackPolicy(
		'MED-STICKER-PACK',
		() => {
			if (input.stickers.length === 0 || input.stickers.length > BUILDER_LIMITS.maxStickersPerPack) {
				throw new ZoBaileysError(`Sticker pack must contain 1..${BUILDER_LIMITS.maxStickersPerPack} stickers`, {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			return {
				message: {
					stickerPackMessage: {
						stickerPackId: assertBoundedString(input.stickerPackId, 'stickerPackId', 128),
						name: assertBoundedString(input.name, 'stickerPack.name', 128),
						publisher: assertBoundedString(input.publisher, 'stickerPack.publisher', 128),
						...(input.caption ? { caption: assertBoundedString(input.caption, 'stickerPack.caption', 512) } : {}),
						stickers: input.stickers.map(s => ({
							fileName: assertBoundedString(s.fileName, 'sticker.fileName', 128),
							isAnimated: Boolean(s.isAnimated),
							emojis: s.emojis ? [...s.emojis] : [],
							mimetype: s.mimetype ?? 'image/webp'
						}))
					}
				}
			}
		},
		() => `Sticker Pack: ${input.name} (${input.publisher})`,
		policy
	)
}

export function buildOrderDisplayMessage(
	input: OrderDisplayInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	return wrapWithFallbackPolicy(
		'BIZ-PAYMENT-ORDER-DISPLAY',
		() => {
			if (!Number.isInteger(input.itemCount) || input.itemCount < 1) {
				throw new ZoBaileysError('Order itemCount must be >= 1', {
					reasonCode: 'ERR_VALIDATION',
					statusCode: 400
				})
			}

			return {
				message: {
					orderMessage: {
						orderId: assertBoundedString(input.orderId, 'orderId', 128),
						itemCount: input.itemCount,
						status: proto.Message.OrderMessage.OrderStatus.INQUIRY,
						surface: proto.Message.OrderMessage.OrderSurface.CATALOG,
						...(input.orderTitle ? { orderTitle: assertBoundedString(input.orderTitle, 'orderTitle', 128) } : {}),
						...(input.message ? { message: assertBoundedString(input.message, 'message', 1024) } : {}),
						...(input.sellerJid ? { sellerJid: input.sellerJid } : {}),
						...(input.totalAmount1000 !== undefined ? { totalAmount1000: input.totalAmount1000 } : {}),
						...(input.totalCurrencyCode ? { totalCurrencyCode: input.totalCurrencyCode } : {})
					}
				}
			}
		},
		() => `Order #${input.orderId} (${input.itemCount} items)${input.orderTitle ? `: ${input.orderTitle}` : ''}`,
		policy
	)
}

/**
 * After a transport timeout or uncertain remote acceptance, never auto-fallback-resend.
 * Classify the ambiguous outcome explicitly while preserving the original messageId.
 */
export function classifyAmbiguousSendOutcome(messageId: string, cause?: unknown): ZoBaileysError {
	return new ZoBaileysError(
		`Ambiguous send outcome for message ${messageId}; do not automatically re-send in fallback format`,
		{
			reasonCode: 'ERR_AMBIGUOUS_OUTCOME',
			statusCode: 504,
			retryable: false,
			cause,
			details: { messageId, allowAutoFallback: false }
		}
	)
}
