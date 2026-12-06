import {
	areJidsSameUser,
	isJidBroadcast,
	isJidGroup,
	isJidNewsletter,
	isJidStatusBroadcast,
	isLidUser,
	isPnUser,
	jidDecode,
	jidNormalizedUser
} from '../../WABinary'
import { redactJidForLog, ZoBaileysError } from '../diagnostics'

export type NormalizedAddressKind = 'pn-user' | 'lid-user' | 'group' | 'broadcast' | 'status' | 'newsletter' | 'unknown'

export interface NormalizedIdentity {
	raw: string
	normalized: string
	user: string
	server: string
	device?: number
	kind: NormalizedAddressKind
}

export interface IdentityResolverOptions {
	ttlMs: number
	maxEntries: number
	nowFn?: () => number
}

interface CacheEntry {
	value: string
	expiresAt: number
}

/**
 * Classify and normalize a WhatsApp JID strictly through WABinary primitives.
 */
export function normalizeIdentityJid(rawJid: string): NormalizedIdentity {
	const decoded = jidDecode(rawJid)
	if (!decoded?.user || !decoded.server) {
		throw new ZoBaileysError(`Invalid WhatsApp JID: ${redactJidForLog(rawJid)}`, {
			reasonCode: 'ERR_IDENTITY_INVALID_JID',
			statusCode: 400
		})
	}

	const normalized = jidNormalizedUser(rawJid)
	let kind: NormalizedAddressKind = 'unknown'
	if (isJidStatusBroadcast(normalized)) kind = 'status'
	else if (isJidNewsletter(normalized)) kind = 'newsletter'
	else if (isJidGroup(normalized)) kind = 'group'
	else if (isJidBroadcast(normalized)) kind = 'broadcast'
	else if (isLidUser(normalized)) kind = 'lid-user'
	else if (isPnUser(normalized)) kind = 'pn-user'

	return {
		raw: rawJid,
		normalized,
		user: decoded.user,
		server: decoded.server,
		device: decoded.device,
		kind
	}
}

/**
 * Per-session isolated PN <-> LID resolver with bounded LRU/TTL caches.
 * Never guesses PN/LID equivalence and never shares mappings across sessions.
 */
export class IdentityResolver {
	public readonly sessionId: string
	private readonly ttlMs: number
	private readonly maxEntries: number
	private readonly nowFn: () => number
	private readonly pnToLid = new Map<string, CacheEntry>()
	private readonly lidToPn = new Map<string, CacheEntry>()

	constructor(sessionId: string, options: Partial<IdentityResolverOptions> = {}) {
		this.sessionId = sessionId
		this.ttlMs = Math.max(1, options.ttlMs ?? 30 * 60_000)
		this.maxEntries = Math.max(1, options.maxEntries ?? 5_000)
		this.nowFn = options.nowFn ?? Date.now
	}

	registerMapping(pnJid: string, lidJid: string): void {
		const pn = normalizeIdentityJid(pnJid)
		const lid = normalizeIdentityJid(lidJid)
		if (pn.kind !== 'pn-user' || lid.kind !== 'lid-user') {
			throw new ZoBaileysError('Identity mapping requires valid pn-user and lid-user JIDs', {
				reasonCode: 'ERR_IDENTITY_INVALID_JID',
				statusCode: 400
			})
		}

		const expiresAt = this.nowFn() + this.ttlMs
		this.setBounded(this.pnToLid, pn.normalized, { value: lid.normalized, expiresAt })
		this.setBounded(this.lidToPn, lid.normalized, { value: pn.normalized, expiresAt })
	}

	resolveLidForPn(pnJid: string): string | undefined {
		const pn = normalizeIdentityJid(pnJid)
		return this.getValid(this.pnToLid, pn.normalized)
	}

	resolvePnForLid(lidJid: string): string | undefined {
		const lid = normalizeIdentityJid(lidJid)
		return this.getValid(this.lidToPn, lid.normalized)
	}

	/**
	 * Explicit resolution returning `{ status: 'known', jid }` or `{ status: 'unknown' }` without guessing.
	 */
	resolveCounterpart(
		jid: string
	): { status: 'known'; jid: string; kind: 'lid-user' | 'pn-user' } | { status: 'unknown' } {
		const parsed = normalizeIdentityJid(jid)
		if (parsed.kind === 'pn-user') {
			const lid = this.getValid(this.pnToLid, parsed.normalized)
			return lid ? { status: 'known', jid: lid, kind: 'lid-user' } : { status: 'unknown' }
		}

		if (parsed.kind === 'lid-user') {
			const pn = this.getValid(this.lidToPn, parsed.normalized)
			return pn ? { status: 'known', jid: pn, kind: 'pn-user' } : { status: 'unknown' }
		}

		return { status: 'unknown' }
	}

	invalidate(jid: string): void {
		const parsed = normalizeIdentityJid(jid)
		if (parsed.kind === 'pn-user') {
			const lid = this.pnToLid.get(parsed.normalized)?.value
			this.pnToLid.delete(parsed.normalized)
			if (lid) this.lidToPn.delete(lid)
		} else if (parsed.kind === 'lid-user') {
			const pn = this.lidToPn.get(parsed.normalized)?.value
			this.lidToPn.delete(parsed.normalized)
			if (pn) this.pnToLid.delete(pn)
		}
	}

	areSameIdentity(a: string, b: string): boolean {
		if (areJidsSameUser(a, b)) {
			return true
		}

		try {
			const normA = normalizeIdentityJid(a)
			const normB = normalizeIdentityJid(b)
			if (normA.kind === 'pn-user' && normB.kind === 'lid-user') {
				return this.resolveLidForPn(normA.normalized) === normB.normalized
			}

			if (normA.kind === 'lid-user' && normB.kind === 'pn-user') {
				return this.resolvePnForLid(normA.normalized) === normB.normalized
			}
		} catch {
			return false
		}

		return false
	}

	redact(jid: string): string {
		return redactJidForLog(jid)
	}

	clear(): void {
		this.pnToLid.clear()
		this.lidToPn.clear()
	}

	private setBounded(map: Map<string, CacheEntry>, key: string, entry: CacheEntry): void {
		if (map.has(key)) {
			map.delete(key)
		} else if (map.size >= this.maxEntries) {
			const oldest = map.keys().next().value
			if (oldest !== undefined) {
				map.delete(oldest)
			}
		}

		map.set(key, entry)
	}

	private getValid(map: Map<string, CacheEntry>, key: string): string | undefined {
		const entry = map.get(key)
		if (!entry) {
			return undefined
		}

		if (entry.expiresAt <= this.nowFn()) {
			map.delete(key)
			return undefined
		}

		// Refresh LRU position
		map.delete(key)
		map.set(key, entry)
		return entry.value
	}
}
