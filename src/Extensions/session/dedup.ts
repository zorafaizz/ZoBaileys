export interface EventDeduplicatorOptions {
	ttlMs: number
	maxEntries: number
	nowFn?: () => number
}

/**
 * Per-session bounded TTL deduplicator.
 * Keys must incorporate distinct event/message identity so distinct legitimate events are not dropped.
 */
export class EventDeduplicator {
	public readonly sessionId: string
	private readonly ttlMs: number
	private readonly maxEntries: number
	private readonly nowFn: () => number
	private readonly entries = new Map<string, number>()

	constructor(sessionId: string, options: Partial<EventDeduplicatorOptions> = {}) {
		this.sessionId = sessionId
		this.ttlMs = Math.max(1, options.ttlMs ?? 5 * 60_000)
		this.maxEntries = Math.max(1, options.maxEntries ?? 10_000)
		this.nowFn = options.nowFn ?? Date.now
	}

	private scopedKey(eventType: string, identityKey: string): string {
		return `${this.sessionId}\u0000${eventType}\u0000${identityKey}`
	}

	private pruneExpired(now: number): void {
		for (const [k, expiresAt] of this.entries.entries()) {
			if (expiresAt <= now) {
				this.entries.delete(k)
			} else {
				// Map maintains insertion order and ttlMs is uniform
				break
			}
		}
	}

	/**
	 * Record an event if unseen within TTL. Returns true if it is a duplicate (caller should skip).
	 */
	seenOrRecord(eventType: string, identityKey: string): boolean {
		const now = this.nowFn()
		this.pruneExpired(now)

		const key = this.scopedKey(eventType, identityKey)
		const existing = this.entries.get(key)
		if (existing !== undefined && existing > now) {
			return true
		}

		if (this.entries.size >= this.maxEntries) {
			const oldest = this.entries.keys().next().value
			if (oldest !== undefined) {
				this.entries.delete(oldest)
			}
		}

		this.entries.set(key, now + this.ttlMs)
		return false
	}

	has(eventType: string, identityKey: string): boolean {
		const now = this.nowFn()
		const key = this.scopedKey(eventType, identityKey)
		const existing = this.entries.get(key)
		if (existing === undefined || existing <= now) {
			this.entries.delete(key)
			return false
		}

		return true
	}

	size(): number {
		this.pruneExpired(this.nowFn())
		return this.entries.size
	}

	clear(): void {
		this.entries.clear()
	}
}
