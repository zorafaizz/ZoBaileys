import { createHash, randomBytes } from 'crypto'
import { proto } from '../../../WAProto/index.js'
import { aesEncryptGCM, hmacSign } from '../../Utils/crypto'
import { ZoBaileysError } from '../diagnostics'
import { normalizeIdentityJid } from '../identity'
import {
	type BuilderPolicyOptions,
	buildEventMessage,
	buildNativeFlowButtonsMessage,
	type BuiltMessageEnvelope,
	type EventMessageInput,
	verifyProtoMessageRoundTrip
} from './builders'
import { type ParsedInteractiveResponse } from './ergonomics'

export interface PollVoteRecordInput {
	voterJid: string
	selectedOptions: readonly string[]
	timestampMs: number
}

export interface AggregatedPollResult {
	totalVoters: number
	optionCounts: Record<string, number>
	votesByVoter: Record<string, string[]>
}

/**
 * Deterministically aggregate poll votes per normalized voter JID (last-write-wins by timestampMs,
 * clamped to selectableOptionsCount and known poll options).
 */
export function aggregatePollVotes(
	poll: { options: readonly string[]; selectableOptionsCount?: number },
	votes: readonly PollVoteRecordInput[]
): AggregatedPollResult {
	const validOptions = new Set(poll.options)
	const maxSelect = Math.max(1, poll.selectableOptionsCount ?? 1)
	const latestByVoter = new Map<string, { timestampMs: number; options: string[] }>()

	for (const vote of votes) {
		if (!vote.voterJid || !Number.isFinite(vote.timestampMs)) continue
		const voter = normalizeIdentityJid(vote.voterJid).normalized
		const prev = latestByVoter.get(voter)
		if (prev && vote.timestampMs < prev.timestampMs) continue

		const dedupedValid: string[] = []
		for (const opt of vote.selectedOptions) {
			if (validOptions.has(opt) && !dedupedValid.includes(opt)) {
				dedupedValid.push(opt)
				if (dedupedValid.length >= maxSelect) break
			}
		}

		latestByVoter.set(voter, { timestampMs: vote.timestampMs, options: dedupedValid })
	}

	const optionCounts: Record<string, number> = {}
	for (const opt of poll.options) optionCounts[opt] = 0

	const votesByVoter: Record<string, string[]> = {}
	for (const [voter, entry] of latestByVoter.entries()) {
		votesByVoter[voter] = entry.options
		for (const opt of entry.options) {
			optionCounts[opt] = (optionCounts[opt] ?? 0) + 1
		}
	}

	return {
		totalVoters: latestByVoter.size,
		optionCounts,
		votesByVoter
	}
}

export interface EventResponseInput {
	eventCreationKey: proto.IMessageKey
	eventEncKey: Uint8Array
	eventCreatorJid: string
	responderJid: string
	response: 'GOING' | 'NOT_GOING' | 'MAYBE'
	extraGuestCount?: number
	timestampMs?: number
}

/**
 * Build an encrypted, WAProto-verified Event RSVP envelope (`encEventResponseMessage`)
 * compatible with Baileys `decryptEventResponse`.
 */
export function buildEventResponseMessage(
	input: EventResponseInput,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const featureId = 'MSG-CORE-SEND-RECV'
	if (policy.registry && !policy.registry.isEnabled(featureId)) {
		policy.registry.assertEnabled(featureId)
	}

	if (!input.eventCreationKey?.id || !input.eventCreationKey?.remoteJid) {
		throw new ZoBaileysError('eventCreationKey requires valid id and remoteJid', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (!(input.eventEncKey instanceof Uint8Array) || input.eventEncKey.byteLength !== 32) {
		throw new ZoBaileysError('eventEncKey must be a 32-byte Uint8Array', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const creatorJid = normalizeIdentityJid(input.eventCreatorJid).normalized
	const responderJid = normalizeIdentityJid(input.responderJid).normalized
	const enumVal =
		input.response === 'GOING'
			? proto.Message.EventResponseMessage.EventResponseType.GOING
			: input.response === 'NOT_GOING'
				? proto.Message.EventResponseMessage.EventResponseType.NOT_GOING
				: proto.Message.EventResponseMessage.EventResponseType.MAYBE

	const innerBytes = proto.Message.EventResponseMessage.encode({
		response: enumVal,
		timestampMs: input.timestampMs ?? Date.now(),
		...(input.extraGuestCount !== undefined ? { extraGuestCount: Math.max(0, Math.floor(input.extraGuestCount)) } : {})
	}).finish()

	const sign = Buffer.concat([
		Buffer.from(input.eventCreationKey.id),
		Buffer.from(creatorJid),
		Buffer.from(responderJid),
		Buffer.from('Event Response'),
		new Uint8Array([1])
	])
	const key0 = hmacSign(input.eventEncKey, new Uint8Array(32), 'sha256')
	const encKey = hmacSign(sign, key0, 'sha256')
	const iv = new Uint8Array(12)
	const aad = Buffer.from(`${input.eventCreationKey.id}\u0000${responderJid}`)
	const encPayload = aesEncryptGCM(innerBytes, encKey, iv, aad)

	const message: proto.IMessage = {
		encEventResponseMessage: {
			eventCreationMessageKey: {
				remoteJid: input.eventCreationKey.remoteJid,
				id: input.eventCreationKey.id,
				fromMe: Boolean(input.eventCreationKey.fromMe),
				...(input.eventCreationKey.participant ? { participant: input.eventCreationKey.participant } : {})
			},
			encPayload,
			encIv: iv
		}
	}

	return {
		featureId,
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Convenience helper to emit a schema-validated canceled `eventMessage`.
 */
export function buildEventCancelMessage(
	input: Omit<EventMessageInput, 'isCanceled'>,
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	return buildEventMessage({ ...input, isCanceled: true }, policy)
}

export interface ExpectedInteractiveContext {
	messageId?: string
	expectedChatJid?: string
	actualChatJid?: string
	allowedSelectedIds?: readonly string[]
	expiresAtMs?: number
	nowMs?: number
}

export interface CorrelatedInteractiveOutcome {
	accepted: boolean
	reason:
		| 'OK'
		| 'UNPARSED'
		| 'ACTION_FALLBACK_NOT_AUTHORIZED'
		| 'DUPLICATE_SELECTION'
		| 'EXPIRED_INTERACTION'
		| 'CHAT_MISMATCH'
		| 'SELECTION_NOT_ALLOWED'
	selectedId?: string
}

/**
 * Strictly validate an inbound interactive response against allowed selections, chat context,
 * expiry, and replay deduplication (`MSG-ACTION-001`).
 */
export function correlateInteractiveResponse(
	parsed: ParsedInteractiveResponse | null,
	expected: ExpectedInteractiveContext,
	seenSelections?: Set<string>
): CorrelatedInteractiveOutcome {
	if (!parsed) {
		return { accepted: false, reason: 'UNPARSED' }
	}

	if (parsed.isActionFallback || parsed.kind === 'native_flow_action') {
		return { accepted: false, reason: 'ACTION_FALLBACK_NOT_AUTHORIZED' }
	}

	const nowMs = expected.nowMs ?? Date.now()
	if (expected.expiresAtMs !== undefined && nowMs > expected.expiresAtMs) {
		return { accepted: false, reason: 'EXPIRED_INTERACTION' }
	}

	if (expected.expectedChatJid && expected.actualChatJid) {
		if (
			normalizeIdentityJid(expected.expectedChatJid).normalized !==
			normalizeIdentityJid(expected.actualChatJid).normalized
		) {
			return { accepted: false, reason: 'CHAT_MISMATCH' }
		}
	}

	if (expected.allowedSelectedIds && !expected.allowedSelectedIds.includes(parsed.selectedId)) {
		return { accepted: false, reason: 'SELECTION_NOT_ALLOWED' }
	}

	const dedupeKey = `${expected.messageId ?? 'unknown'}:${parsed.selectedId}`
	if (seenSelections?.has(dedupeKey)) {
		return { accepted: false, reason: 'DUPLICATE_SELECTION' }
	}

	seenSelections?.add(dedupeKey)
	return { accepted: true, reason: 'OK', selectedId: parsed.selectedId }
}

const MAX_VIDEO_NOTE_BYTES = 16 * 1024 * 1024
const ALLOWED_DISAPPEARING_DURATIONS = new Set<number>([0, 86400, 604800, 7776000])

export interface VideoNotePayload {
	video: Buffer
	mimetype: string
	ptv: true
	seconds?: number
	gifPlayback?: boolean
}

/**
 * Build a validated WhatsApp PTV round video-note payload (`video` + `ptv: true`).
 */
export function buildVideoNotePayload(
	buffer: Buffer,
	options: { seconds?: number; gifPlayback?: boolean; mimetype?: string } = {}
): VideoNotePayload {
	if (!Buffer.isBuffer(buffer) || buffer.byteLength < 12) {
		throw new ZoBaileysError('video note buffer must be a valid MP4 Buffer (>= 12 bytes)', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (buffer.byteLength > MAX_VIDEO_NOTE_BYTES) {
		throw new ZoBaileysError(`video note buffer exceeds ${MAX_VIDEO_NOTE_BYTES} bytes limit`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (buffer.subarray(4, 8).toString('ascii') !== 'ftyp') {
		throw new ZoBaileysError('video note buffer must contain MP4 ftyp header box', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const mimetype = options.mimetype?.trim() || 'video/mp4'
	if (!mimetype.toLowerCase().startsWith('video/')) {
		throw new ZoBaileysError(`Unsupported video note mimetype: ${mimetype}`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	return {
		video: Buffer.from(buffer),
		mimetype,
		ptv: true,
		...(options.seconds !== undefined ? { seconds: Math.max(1, Math.min(60, Math.round(options.seconds))) } : {}),
		...(options.gifPlayback !== undefined ? { gifPlayback: Boolean(options.gifPlayback) } : {})
	}
}

export interface LiveLocationInput {
	latitude: number
	longitude: number
	accuracyInMeters?: number
	speedInMps?: number
	degreesClockwiseFromMagneticNorth?: number
	caption?: string
	sequenceNumber?: number
	timeOffset?: number
	jpegThumbnail?: Uint8Array
	useLocationIsLive?: boolean
}

/**
 * Build a schema-validated `liveLocationMessage` or `locationMessage` (`isLive: true`) envelope.
 */
export function buildLiveLocationMessage(input: LiveLocationInput): BuiltMessageEnvelope {
	if (!Number.isFinite(input.latitude) || input.latitude < -90 || input.latitude > 90) {
		throw new ZoBaileysError('liveLocation latitude must be in [-90, 90]', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (!Number.isFinite(input.longitude) || input.longitude < -180 || input.longitude > 180) {
		throw new ZoBaileysError('liveLocation longitude must be in [-180, 180]', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const accuracy = Math.max(0, Math.round(input.accuracyInMeters ?? 15))
	const speed = Math.max(0, input.speedInMps ?? 0)
	const heading = Math.max(0, Math.min(359, Math.round(input.degreesClockwiseFromMagneticNorth ?? 0)))

	const message: proto.IMessage = input.useLocationIsLive
		? {
				locationMessage: {
					degreesLatitude: input.latitude,
					degreesLongitude: input.longitude,
					name: 'Live Location',
					...(input.caption ? { comment: input.caption.slice(0, 1024) } : {}),
					isLive: true,
					accuracyInMeters: accuracy,
					speedInMps: speed,
					degreesClockwiseFromMagneticNorth: heading,
					...(input.jpegThumbnail instanceof Uint8Array ? { jpegThumbnail: input.jpegThumbnail } : {})
				}
			}
		: {
				liveLocationMessage: {
					degreesLatitude: input.latitude,
					degreesLongitude: input.longitude,
					accuracyInMeters: accuracy,
					speedInMps: speed,
					degreesClockwiseFromMagneticNorth: heading,
					...(input.caption ? { caption: input.caption.slice(0, 1024) } : {}),
					sequenceNumber: input.sequenceNumber ?? Date.now(),
					timeOffset: Math.max(0, Math.round(input.timeOffset ?? 0)),
					...(input.jpegThumbnail instanceof Uint8Array ? { jpegThumbnail: input.jpegThumbnail } : {})
				}
			}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

function sanitizeVCardField(value: string, maxLen: number): string {
	return value
		.replace(/[\r\n;]/g, ' ')
		.trim()
		.slice(0, maxLen)
}

/**
 * Safely format an RFC 2426 vCard 3.0 string while preventing CR/LF header injection.
 */
export function formatVCard3(contact: {
	fullName: string
	phone: string
	organization?: string
	email?: string
}): string {
	const fullName = sanitizeVCardField(contact.fullName, 128)
	if (!fullName) {
		throw new ZoBaileysError('vCard fullName must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const phoneDigits = contact.phone.replace(/[^\d+]/g, '').slice(0, 24)
	const waid = phoneDigits.replace(/\D/g, '')
	if (!waid) {
		throw new ZoBaileysError('vCard phone must contain digits', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const lines = ['BEGIN:VCARD', 'VERSION:3.0', `FN:${fullName}`]
	if (contact.organization) {
		const org = sanitizeVCardField(contact.organization, 128)
		if (org) lines.push(`ORG:${org};`)
	}

	lines.push(`TEL;type=CELL;type=VOICE;waid=${waid}:${phoneDigits.startsWith('+') ? phoneDigits : `+${waid}`}`)
	if (contact.email) {
		const email = sanitizeVCardField(contact.email, 128)
		if (email) lines.push(`EMAIL:${email}`)
	}

	lines.push('END:VCARD')
	return lines.join('\n')
}

/**
 * Build a multi-contact `contactsArrayMessage` envelope (2..20 contacts).
 */
export function buildContactsArrayMessage(input: {
	displayName: string
	contacts: ReadonlyArray<{ displayName: string; vcard: string }>
}): BuiltMessageEnvelope {
	const title = input.displayName.trim().slice(0, 128)
	if (!title) {
		throw new ZoBaileysError('contactsArray displayName must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (input.contacts.length < 2 || input.contacts.length > 20) {
		throw new ZoBaileysError('contactsArrayMessage requires 2..20 contacts', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		contactsArrayMessage: {
			displayName: title,
			contacts: input.contacts.map(c => ({
				displayName: sanitizeVCardField(c.displayName, 128),
				vcard: c.vcard
			}))
		}
	}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a scheduled WhatsApp call announcement (`scheduledCallCreationMessage`).
 */
export function buildScheduledCallMessage(input: {
	title: string
	scheduledTimestampMs: number
	callType?: 'VOICE' | 'VIDEO'
}): BuiltMessageEnvelope {
	const title = input.title.trim().slice(0, 128)
	if (!title) {
		throw new ZoBaileysError('scheduledCall title must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (!Number.isFinite(input.scheduledTimestampMs) || input.scheduledTimestampMs <= 0) {
		throw new ZoBaileysError('scheduledTimestampMs must be a positive epoch ms timestamp', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const callTypeEnum =
		input.callType === 'VIDEO'
			? proto.Message.ScheduledCallCreationMessage.CallType.VIDEO
			: proto.Message.ScheduledCallCreationMessage.CallType.VOICE

	const message: proto.IMessage = {
		scheduledCallCreationMessage: {
			title,
			scheduledTimestampMs: Math.floor(input.scheduledTimestampMs),
			callType: callTypeEnum
		}
	}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a cancellation notice for an existing scheduled call (`scheduledCallEditMessage`).
 */
export function buildScheduledCallCancelMessage(input: { messageKey: proto.IMessageKey }): BuiltMessageEnvelope {
	if (!input.messageKey?.id || !input.messageKey?.remoteJid) {
		throw new ZoBaileysError('scheduledCallCancel requires valid messageKey id and remoteJid', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		scheduledCallEditMessage: {
			key: {
				remoteJid: input.messageKey.remoteJid,
				id: input.messageKey.id,
				fromMe: Boolean(input.messageKey.fromMe),
				...(input.messageKey.participant ? { participant: input.messageKey.participant } : {})
			},
			editType: proto.Message.ScheduledCallEditMessage.EditType.CANCEL
		}
	}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `groupInviteMessage` preview card.
 */
export function buildGroupInviteCardMessage(input: {
	groupJid: string
	inviteCode: string
	groupName: string
	inviteExpirationSec?: number
	caption?: string
}): BuiltMessageEnvelope {
	if (!input.groupJid.trim().endsWith('@g.us')) {
		throw new ZoBaileysError('groupInvite groupJid must end with @g.us', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (!input.inviteCode.trim() || !input.groupName.trim()) {
		throw new ZoBaileysError('groupInvite requires non-empty inviteCode and groupName', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		groupInviteMessage: {
			groupJid: input.groupJid.trim(),
			inviteCode: input.inviteCode.trim().slice(0, 128),
			groupName: input.groupName.trim().slice(0, 128),
			inviteExpiration: input.inviteExpirationSec ?? Math.floor(Date.now() / 1000) + 86400,
			...(input.caption ? { caption: input.caption.slice(0, 512) } : {})
		}
	}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a WhatsApp Call Link preview card (`https://call.whatsapp.com/voice/...` or `/video/...`).
 */
export function buildCallLinkCardMessage(input: {
	callType: 'audio' | 'video'
	token: string
	caption?: string
}): BuiltMessageEnvelope {
	const cleanToken = input.token.trim()
	if (!cleanToken) {
		throw new ZoBaileysError('Call link token must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const prefix = input.callType === 'video' ? 'https://call.whatsapp.com/video/' : 'https://call.whatsapp.com/voice/'
	const url = `${prefix}${cleanToken}`
	const label = input.callType === 'video' ? 'WhatsApp Video Call Link' : 'WhatsApp Voice Call Link'
	const text = input.caption?.trim() ? `${input.caption.trim()}\n${url}` : `${label}\n${url}`

	const message: proto.IMessage = {
		extendedTextMessage: {
			text,
			matchedText: url,
			title: label,
			description: 'Tap to join the official WhatsApp call session'
		}
	}

	return {
		featureId: 'CALL-LINK-CREATE',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a modern Event-backed Scheduled Call card (`eventMessage` with `isScheduleCall: true`)
 * supported on modern Official WhatsApp Android/iOS/Desktop clients.
 */
export function buildModernScheduledCallEventMessage(
	input: {
		name: string
		startTimeSec: number
		callType: 'audio' | 'video'
		joinLink?: string
		description?: string
		messageSecret?: Uint8Array
	},
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	return buildEventMessage(
		{
			name: input.name,
			description: input.description,
			startTimeSec: input.startTimeSec,
			joinLink: input.joinLink,
			isScheduleCall: true,
			messageSecret: input.messageSecret
		},
		policy
	)
}

/**
 * Encrypt and build a `pollUpdateMessage` compatible with upstream `decryptPollVote`.
 */
export function buildPollVoteMessage(
	input: {
		pollCreationMessageKey: proto.IMessageKey
		pollCreatorJid: string
		voterJid: string
		pollEncKey: Uint8Array
		selectedOptionNames: readonly string[]
		encIv?: Uint8Array
		senderTimestampMs?: number
	},
	policy: BuilderPolicyOptions = {}
): BuiltMessageEnvelope {
	const featureId = 'MSG-POLL-VOTE-HELPER'
	if (policy.registry && !policy.registry.isEnabled(featureId)) {
		policy.registry.assertEnabled(featureId)
	}

	if (!input.pollCreationMessageKey?.id || !input.pollCreationMessageKey?.remoteJid) {
		throw new ZoBaileysError('pollCreationMessageKey requires id and remoteJid', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (!(input.pollEncKey instanceof Uint8Array) || input.pollEncKey.byteLength !== 32) {
		throw new ZoBaileysError('pollEncKey must be a 32-byte Uint8Array', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const pollMsgId = input.pollCreationMessageKey.id
	const creatorJid = normalizeIdentityJid(input.pollCreatorJid).normalized
	const voterJid = normalizeIdentityJid(input.voterJid).normalized
	const optionHashes = input.selectedOptionNames.map(opt =>
		createHash('sha256').update(Buffer.from(opt, 'utf8')).digest()
	)
	const voteBytes = proto.Message.PollVoteMessage.encode({ selectedOptions: optionHashes }).finish()

	const sign = Buffer.concat([
		Buffer.from(pollMsgId),
		Buffer.from(creatorJid),
		Buffer.from(voterJid),
		Buffer.from('Poll Vote'),
		new Uint8Array([1])
	])
	const key0 = hmacSign(input.pollEncKey, new Uint8Array(32), 'sha256')
	const encKey = hmacSign(sign, key0, 'sha256')
	const iv = input.encIv?.byteLength === 12 ? input.encIv : randomBytes(12)
	const aad = Buffer.from(`${pollMsgId}\u0000${voterJid}`)
	const encPayload = aesEncryptGCM(voteBytes, encKey, iv, aad)

	const message: proto.IMessage = {
		pollUpdateMessage: {
			pollCreationMessageKey: {
				remoteJid: input.pollCreationMessageKey.remoteJid,
				id: pollMsgId,
				fromMe: Boolean(input.pollCreationMessageKey.fromMe),
				...(input.pollCreationMessageKey.participant ? { participant: input.pollCreationMessageKey.participant } : {})
			},
			vote: {
				encPayload,
				encIv: iv
			},
			senderTimestampMs: input.senderTimestampMs ?? Date.now()
		}
	}

	return {
		featureId,
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated disappearing-mode toggle payload for `sock.sendMessage(jid, payload)`.
 */
export function buildDisappearingModePayload(durationSeconds: 0 | 86400 | 604800 | 7776000): {
	disappearingMessagesInChat: boolean | number
} {
	if (!ALLOWED_DISAPPEARING_DURATIONS.has(durationSeconds)) {
		throw new ZoBaileysError('Disappearing duration must be 0, 86400 (24h), 604800 (7d), or 7776000 (90d)', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	return {
		disappearingMessagesInChat: durationSeconds === 0 ? false : durationSeconds
	}
}

/**
 * Build a classic `listMessage` (`SINGLE_SELECT`) envelope for comparative testing alongside NativeFlow lists.
 */
export function buildLegacyListMessage(input: {
	title?: string
	description: string
	buttonText: string
	footerText?: string
	sections: ReadonlyArray<{
		title: string
		rows: ReadonlyArray<{ rowId: string; title: string; description?: string }>
	}>
}): BuiltMessageEnvelope {
	if (!input.description.trim() || !input.buttonText.trim() || input.sections.length === 0) {
		throw new ZoBaileysError('listMessage requires description, buttonText, and >= 1 section', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		listMessage: {
			...(input.title ? { title: input.title.slice(0, 128) } : {}),
			description: input.description.slice(0, 1024),
			buttonText: input.buttonText.slice(0, 64),
			listType: proto.Message.ListMessage.ListType.SINGLE_SELECT,
			sections: input.sections.map(s => ({
				title: s.title.slice(0, 128),
				rows: s.rows.map(r => ({
					rowId: r.rowId.slice(0, 128),
					title: r.title.slice(0, 128),
					...(r.description ? { description: r.description.slice(0, 512) } : {})
				}))
			})),
			...(input.footerText ? { footerText: input.footerText.slice(0, 128) } : {})
		}
	}

	return {
		featureId: 'MSG-CORE-SEND-RECV',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build an AI-badged text message carrying `messageContextInfo.botMetadata` (both DM & group)
 * and `<bot biz_bot="1"/>` stanza metadata in 1:1 DMs (omitted in groups so servers do not drop the group stanza).
 */
export function buildAIBadgeMessage(input: {
	text: string
	mentions?: readonly string[]
	isGroup?: boolean
}): BuiltMessageEnvelope {
	const text = input.text.trim().slice(0, 4096)
	if (!text) {
		throw new ZoBaileysError('AIBadge text must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		messageContextInfo: {
			deviceListMetadata: {},
			deviceListMetadataVersion: 2,
			botMetadata: {
				botResponseId: `kage-ai-${Date.now()}`,
				messageDisclaimerText: 'AI Assistant'
			}
		},
		extendedTextMessage: {
			text,
			...(input.mentions?.length ? { contextInfo: { mentionedJid: [...input.mentions] } } : {})
		}
	}
	return {
		featureId: 'RICH-AI-BADGE',
		message,
		usedFallback: false,
		...(input.isGroup ? {} : { additionalNodes: [{ tag: 'bot', attrs: { biz_bot: '1' } }] }),
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `requestPaymentMessage` invoice/payment request card.
 */
export function buildRequestPaymentMessage(input: {
	currencyCode?: string
	amount1000: number
	requestFrom: string
	noteText: string
	expiryTimestampSec?: number
}): BuiltMessageEnvelope {
	const requestFrom = normalizeIdentityJid(input.requestFrom).normalized
	const noteText = input.noteText.trim().slice(0, 1024)
	if (!noteText || !Number.isFinite(input.amount1000) || input.amount1000 <= 0) {
		throw new ZoBaileysError('requestPayment requires positive amount1000 and non-empty noteText', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const currency = (input.currencyCode?.trim().toUpperCase() || 'IDR').slice(0, 8)
	const roundedAmount1000 = Math.round(input.amount1000)
	const message: proto.IMessage = {
		requestPaymentMessage: {
			currencyCodeIso4217: currency,
			amount1000: roundedAmount1000,
			amount: {
				value: roundedAmount1000,
				offset: 1000,
				currencyCode: currency
			},
			requestFrom,
			expiryTimestamp: input.expiryTimestampSec ?? Math.floor(Date.now() / 1000) + 86400,
			noteMessage: {
				extendedTextMessage: {
					text: noteText
				}
			}
		}
	}
	return {
		featureId: 'BIZ-REQUEST-PAYMENT',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `groupStatusMessageV2` group status card.
 */
export function buildGroupStatusV2Message(input: {
	text: string
	backgroundArgb?: number
	font?: number
}): BuiltMessageEnvelope {
	const text = input.text.trim().slice(0, 700)
	if (!text) {
		throw new ZoBaileysError('groupStatusV2 text must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		groupStatusMessageV2: {
			message: {
				extendedTextMessage: {
					text,
					font: input.font ?? 1,
					backgroundArgb: input.backgroundArgb ?? 0xff1e3a8a,
					contextInfo: {
						forwardingScore: 0,
						isGroupStatus: true
					}
				}
			}
		}
	}
	return {
		featureId: 'GRP-STATUS-V2',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `pollResultSnapshotMessage` summary card.
 */
export function buildPollResultSnapshotMessage(input: {
	name: string
	votes: ReadonlyArray<{ optionName: string; optionVoteCount: number }>
}): BuiltMessageEnvelope {
	const name = input.name.trim().slice(0, 256)
	if (!name || input.votes.length === 0) {
		throw new ZoBaileysError('pollResultSnapshot requires non-empty name and votes', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		pollResultSnapshotMessage: {
			name,
			pollVotes: input.votes.map(v => ({
				optionName: v.optionName.slice(0, 128),
				optionVoteCount: Math.max(0, Math.round(v.optionVoteCount))
			}))
		}
	}
	return {
		featureId: 'MSG-POLL-RESULT-SNAPSHOT',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a dynamic mention envelope (`nonJidMentions: 1` for @everyone with real `mentionedJid` tags or hidetag,
 * `groupMentions`, or `0@s.whatsapp.net` viewer tag).
 */
export function buildDynamicMentionMessage(input: {
	text: string
	mode: 'everyone' | 'viewer_zero' | 'group_mention'
	groupJid?: string
	groupSubject?: string
	mentionedJids?: readonly string[]
	hideTags?: boolean
}): BuiltMessageEnvelope {
	let text = input.text.trim().slice(0, 4096)
	if (!text) {
		throw new ZoBaileysError('dynamicMention text must not be empty', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (input.mode === 'group_mention' && !input.groupJid) {
		throw new ZoBaileysError('dynamicMention group_mention mode requires groupJid', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const dedupedMentions = Array.from(
		new Set(
			(input.mentionedJids ?? [])
				.map(j => {
					try {
						return normalizeIdentityJid(j).normalized
					} catch {
						return j.trim()
					}
				})
				.filter(Boolean)
		)
	)
	if (input.mode === 'everyone' && !input.hideTags && dedupedMentions.length > 0) {
		const tagsToAdd = dedupedMentions
			.map(j => `@${j.split('@')[0]?.split(':')[0] ?? ''}`)
			.filter(tag => tag.length > 1 && !text.includes(tag))
		if (tagsToAdd.length > 0) {
			text = `${text} ${tagsToAdd.join(' ')}`.slice(0, 4096)
		}
	}

	const contextInfo: proto.IContextInfo =
		input.mode === 'everyone'
			? {
					...(dedupedMentions.length > 0 ? { mentionedJid: dedupedMentions } : {}),
					nonJidMentions: 1
				}
			: input.mode === 'group_mention'
				? {
						groupMentions: [
							{
								groupJid: normalizeIdentityJid(input.groupJid!).normalized,
								groupSubject: (input.groupSubject ?? 'Lab Group').slice(0, 128)
							}
						]
					}
				: {
						mentionedJid: ['0@s.whatsapp.net'],
						...(input.groupJid
							? {
									groupMentions: [
										{
											groupJid: normalizeIdentityJid(input.groupJid).normalized,
											groupSubject: (input.groupSubject ?? 'Lab Group').slice(0, 128)
										}
									]
								}
							: {})
					}
	const message: proto.IMessage = {
		extendedTextMessage: {
			text,
			contextInfo
		}
	}
	return {
		featureId: 'MSG-DYNAMIC-MENTION',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a forwarded-newsletter preview card using `forwardedNewsletterMessageInfo` (without auto-following).
 */
export function buildNewsletterForwardedMessage(input: {
	text: string
	newsletterJid?: string
	newsletterName: string
	serverMessageId?: number
}): BuiltMessageEnvelope {
	const text = input.text.trim().slice(0, 4096)
	const newsletterName = input.newsletterName.trim().slice(0, 128)
	if (!text || !newsletterName) {
		throw new ZoBaileysError('newsletterForwarded requires non-empty text and newsletterName', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		extendedTextMessage: {
			text,
			contextInfo: {
				isForwarded: true,
				forwardingScore: 1,
				forwardedNewsletterMessageInfo: {
					newsletterJid: input.newsletterJid ?? '120363000000000000@newsletter',
					newsletterName,
					serverMessageId: input.serverMessageId ?? 100,
					contentType: proto.ContextInfo.ForwardedNewsletterMessageInfo.ContentType.UPDATE
				}
			}
		}
	}
	return {
		featureId: 'RICH-NEWSLETTER-FWD',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build an Ourin-style `GenATableUXPrimitive` table or universally-rendered `interactive_card` Markdown table.
 */
export function buildAITableV2Message(input: {
	title: string
	headers: readonly string[]
	rows: ReadonlyArray<readonly string[]>
	isGroup?: boolean
	renderMode?: 'interactive_card' | 'proto_bot_forwarded'
}): BuiltMessageEnvelope {
	const title = input.title.trim().slice(0, 128)
	if (!title || input.headers.length === 0 || input.rows.length === 0) {
		throw new ZoBaileysError('AITableV2 requires title, headers, and rows', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	if (input.renderMode === 'interactive_card') {
		const allStrRows = [input.headers, ...input.rows].map(r => r.map(c => String(c)))
		const widths = allStrRows.reduce<number[]>((acc, row) => {
			row.forEach((cell, idx) => {
				acc[idx] = Math.max(acc[idx] ?? 0, cell.length)
			})
			return acc
		}, [])
		const headerLine = input.headers.map((h, i) => String(h).padEnd(widths[i] ?? String(h).length)).join(' | ')
		const sepLine = widths.map(w => '-'.repeat(Math.max(w, 3))).join('-+-')
		const bodyLines = input.rows.map(r => r.map((c, i) => String(c).padEnd(widths[i] ?? String(c).length)).join(' | '))
		const tableBlock = `\`\`\`\n${headerLine}\n${sepLine}\n${bodyLines.join('\n')}\n\`\`\``
		const csvSummary = allStrRows
			.map(r => r.join(', '))
			.join('\n')
			.slice(0, 256)
		const card = buildNativeFlowButtonsMessage({
			headerTitle: title,
			body: tableBlock,
			footer: 'KAGE AI Table V2',
			buttons: [
				{ type: 'copy', displayText: 'Copy Table', copyCode: csvSummary },
				{ type: 'reply', id: 'kage_table_refresh', displayText: 'Refresh Table' }
			],
			bizFlowName: 'mixed'
		})
		return {
			...card,
			featureId: 'RICH-AI-TABLE-V2'
		}
	}

	const responseId = `kage-tbl-${Date.now()}`
	const allRows = [input.headers, ...input.rows].map(r => ({
		cells: r.map(c => ({ text: String(c).slice(0, 128) }))
	}))
	const unifiedPayload = {
		__typename: 'GenAIUnifiedResponse',
		response_id: responseId,
		sections: [
			{
				__typename: 'GenAIUnifiedResponseSection',
				view_model: {
					__typename: 'GenAISingleLayoutViewModel',
					primitive: {
						__typename: 'GenAIMarkdownTextUXPrimitive',
						text: `**${title}**`
					}
				}
			},
			{
				__typename: 'GenAIUnifiedResponseSection',
				view_model: {
					__typename: 'GenAISingleLayoutViewModel',
					primitive: {
						__typename: 'GenATableUXPrimitive',
						rows: allRows
					}
				}
			}
		]
	}
	const message: proto.IMessage = {
		messageContextInfo: {
			deviceListMetadata: {},
			deviceListMetadataVersion: 2,
			botMetadata: {
				botResponseId: responseId,
				messageDisclaimerText: 'Project KAGE AI Table V2'
			}
		},
		botForwardedMessage: {
			message: {
				richResponseMessage: {
					messageType: proto.AIRichResponseMessageType.AI_RICH_RESPONSE_TYPE_STANDARD,
					submessages: [
						{
							messageType: proto.AIRichResponseSubMessageType.AI_RICH_RESPONSE_TABLE,
							tableMetadata: {
								title,
								rows: [
									{ isHeading: true, items: [...input.headers] },
									...input.rows.map(r => ({ isHeading: false, items: [...r] }))
								]
							}
						}
					],
					unifiedResponse: {
						data: Buffer.from(JSON.stringify(unifiedPayload), 'utf8')
					}
				}
			}
		}
	}
	return {
		featureId: 'RICH-AI-TABLE-V2',
		message,
		usedFallback: false,
		...(input.isGroup ? {} : { additionalNodes: [{ tag: 'bot', attrs: { biz_bot: '1' } }] }),
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a schema-validated `productMessage` business catalog card.
 */
export function buildProductCardMessage(input: {
	productId: string
	title: string
	description?: string
	currencyCode?: string
	priceAmount1000: number
	businessOwnerJid: string
	productImage?: proto.Message.IImageMessage
	body?: string
	footer?: string
}): BuiltMessageEnvelope {
	const productId = input.productId.trim().slice(0, 64)
	const title = input.title.trim().slice(0, 128)
	const businessOwnerJid = normalizeIdentityJid(input.businessOwnerJid).normalized
	if (!productId || !title || !Number.isFinite(input.priceAmount1000) || input.priceAmount1000 <= 0) {
		throw new ZoBaileysError('productCard requires productId, title, and positive priceAmount1000', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const currency = (input.currencyCode?.trim().toUpperCase() || 'IDR').slice(0, 8)
	const message: proto.IMessage = {
		productMessage: {
			businessOwnerJid,
			...(input.body ? { body: input.body.slice(0, 1024) } : {}),
			...(input.footer ? { footer: input.footer.slice(0, 128) } : {}),
			product: {
				productId,
				title,
				...(input.description ? { description: input.description.slice(0, 512) } : {}),
				currencyCode: currency,
				priceAmount1000: Math.round(input.priceAmount1000),
				productImageCount: input.productImage ? 1 : 0,
				...(input.productImage ? { productImage: input.productImage } : {})
			}
		}
	}
	return {
		featureId: 'BIZ-CATALOG-PRODUCT',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `extendedTextMessage` carrying explicit `forwardingScore` and `isForwarded` flags
 * (e.g. `forwardingScore >= 5` for the Frequently Forwarded badge).
 */
export function buildForwardedTextMessage(input: {
	text: string
	forwardingScore?: number
	isForwarded?: boolean
}): BuiltMessageEnvelope {
	const text = input.text.trim().slice(0, 4096)
	if (!text) {
		throw new ZoBaileysError('forwardedText requires non-empty text', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const rawScore = input.forwardingScore ?? 5
	const forwardingScore = Math.max(1, Math.min(127, Math.round(rawScore)))
	const message: proto.IMessage = {
		extendedTextMessage: {
			text,
			contextInfo: {
				isForwarded: input.isForwarded ?? true,
				forwardingScore
			}
		}
	}
	return {
		featureId: 'MSG-FORWARD-FREQ',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `documentWithCaptionMessage` envelope wrapping an uploaded document with caption.
 */
export function buildDocumentWithCaptionMessage(input: {
	documentMessage: proto.Message.IDocumentMessage
	caption?: string
}): BuiltMessageEnvelope {
	if (!input.documentMessage || typeof input.documentMessage !== 'object') {
		throw new ZoBaileysError('documentWithCaption requires documentMessage object', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const caption = input.caption?.trim().slice(0, 1024)
	const message: proto.IMessage = {
		documentWithCaptionMessage: {
			message: {
				documentMessage: {
					...input.documentMessage,
					...(caption ? { caption } : {})
				}
			}
		}
	}
	return {
		featureId: 'MED-DOC-CAPTION',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `newsletterAdminInviteMessage` card.
 */
export function buildNewsletterAdminInviteMessage(input: {
	newsletterJid?: string
	newsletterName: string
	caption?: string
	inviteExpirationSec?: number
}): BuiltMessageEnvelope {
	const newsletterName = input.newsletterName.trim().slice(0, 128)
	if (!newsletterName) {
		throw new ZoBaileysError('newsletterAdminInvite requires newsletterName', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		newsletterAdminInviteMessage: {
			newsletterJid: input.newsletterJid ?? '120363000000000000@newsletter',
			newsletterName,
			...(input.caption ? { caption: input.caption.slice(0, 512) } : {}),
			inviteExpiration: input.inviteExpirationSec ?? Math.floor(Date.now() / 1000) + 7 * 86400
		}
	}
	return {
		featureId: 'RICH-NEWSLETTER-INVITE',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `invoiceMessage` business billing note card.
 */
export function buildInvoiceMessage(input: { note: string; token?: string }): BuiltMessageEnvelope {
	const note = input.note.trim().slice(0, 512)
	if (!note) {
		throw new ZoBaileysError('invoiceMessage requires non-empty note', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const message: proto.IMessage = {
		invoiceMessage: {
			note,
			token: (input.token?.trim() || `KAGE-INV-${Date.now()}`).slice(0, 128)
		}
	}
	return {
		featureId: 'BIZ-INVOICE-CARD',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `paymentInviteMessage` onboarding prompt card.
 */
export function buildPaymentInviteMessage(input: {
	serviceType?: 'FBPAY' | 'NOVI' | 'UPI'
	expiryTimestampSec?: number
}): BuiltMessageEnvelope {
	const Svc = proto.Message.PaymentInviteMessage.ServiceType
	const mappedSvc = input.serviceType === 'NOVI' ? Svc.NOVI : input.serviceType === 'UPI' ? Svc.UPI : Svc.FBPAY
	const message: proto.IMessage = {
		paymentInviteMessage: {
			serviceType: mappedSvc,
			expiryTimestamp: input.expiryTimestampSec ?? Math.floor(Date.now() / 1000) + 86400
		}
	}
	return {
		featureId: 'BIZ-PAYMENT-INVITE',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}

/**
 * Build a validated `callLogMesssage` (note exact WAProto 3-s field name) summary card.
 */
export function buildCallLogCardMessage(input: {
	isVideo?: boolean
	durationSecs?: number
	callOutcome?: 'CONNECTED' | 'MISSED' | 'REJECTED'
	callType?: 'REGULAR' | 'SCHEDULED_CALL' | 'VOICE_CHAT'
}): BuiltMessageEnvelope {
	const Outcome = proto.Message.CallLogMessage.CallOutcome
	const CType = proto.Message.CallLogMessage.CallType
	const mappedOutcome =
		input.callOutcome === 'MISSED'
			? Outcome.MISSED
			: input.callOutcome === 'REJECTED'
				? Outcome.REJECTED
				: Outcome.CONNECTED
	const mappedType =
		input.callType === 'SCHEDULED_CALL'
			? CType.SCHEDULED_CALL
			: input.callType === 'VOICE_CHAT'
				? CType.VOICE_CHAT
				: CType.REGULAR
	const message: proto.IMessage = {
		callLogMesssage: {
			isVideo: Boolean(input.isVideo),
			callOutcome: mappedOutcome,
			durationSecs: Math.max(0, Math.round(input.durationSecs ?? 185)),
			callType: mappedType,
			participants: []
		}
	}
	return {
		featureId: 'CALL-LOG-CARD',
		message,
		usedFallback: false,
		encodedByteLength: verifyProtoMessageRoundTrip(message)
	}
}
