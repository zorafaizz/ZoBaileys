import { ZoBaileysError } from '../diagnostics'

export type LifecycleState =
	'initial' | 'connecting' | 'authenticating' | 'open' | 'backoff' | 'closing' | 'closed' | 'fatal'

export type FailureKind = 'retryable-network' | 'intentional-shutdown' | 'fatal-auth' | 'invalid-creds' | 'unsupported'

export interface BackoffConfig {
	baseDelayMs: number
	maxDelayMs: number
	multiplier: number
	jitterRatio: number
	maxAttempts: number
}

export const DEFAULT_BACKOFF_CONFIG: BackoffConfig = {
	baseDelayMs: 500,
	maxDelayMs: 30_000,
	multiplier: 2,
	jitterRatio: 0.2,
	maxAttempts: 8
}

export interface LifecycleSnapshot {
	sessionId: string
	state: LifecycleState
	attempt: number
	lastFailureKind?: FailureKind
	lastTransitionAt: number
}

const VALID_TRANSITIONS: Record<LifecycleState, ReadonlySet<LifecycleState>> = {
	initial: new Set(['connecting', 'closing', 'closed', 'fatal']),
	connecting: new Set(['authenticating', 'open', 'backoff', 'closing', 'closed', 'fatal']),
	authenticating: new Set(['open', 'backoff', 'closing', 'closed', 'fatal']),
	open: new Set(['backoff', 'closing', 'closed', 'fatal']),
	backoff: new Set(['connecting', 'closing', 'closed', 'fatal']),
	closing: new Set(['closed', 'fatal']),
	closed: new Set(['connecting']),
	fatal: new Set([])
}

/**
 * Deterministic per-session connection lifecycle state machine.
 * Enforces serialized transitions, single active reconnect timer, bounded jittered backoff,
 * and cancellation via AbortController without resurrecting closed/fatal sessions.
 */
export class LifecycleStateMachine {
	public readonly sessionId: string
	private state: LifecycleState = 'initial'
	private attempt = 0
	private lastFailureKind?: FailureKind
	private lastTransitionAt = Date.now()
	private readonly backoff: BackoffConfig
	private readonly randomFn: () => number
	private reconnectTimer: ReturnType<typeof setTimeout> | null = null
	private reconnectInFlight: Promise<void> | null = null
	private resolveReconnectInFlight: (() => void) | null = null
	private abortController = new AbortController()
	private readonly listeners = new Set<(snap: LifecycleSnapshot) => void>()

	constructor(sessionId: string, backoff: Partial<BackoffConfig> = {}, randomFn: () => number = Math.random) {
		this.sessionId = sessionId
		this.backoff = { ...DEFAULT_BACKOFF_CONFIG, ...backoff }
		this.randomFn = randomFn
	}

	getState(): LifecycleState {
		return this.state
	}

	getAttempt(): number {
		return this.attempt
	}

	getAbortSignal(): AbortSignal {
		return this.abortController.signal
	}

	snapshot(): LifecycleSnapshot {
		return {
			sessionId: this.sessionId,
			state: this.state,
			attempt: this.attempt,
			lastFailureKind: this.lastFailureKind,
			lastTransitionAt: this.lastTransitionAt
		}
	}

	onChange(listener: (snap: LifecycleSnapshot) => void): () => void {
		this.listeners.add(listener)
		return () => {
			this.listeners.delete(listener)
		}
	}

	private transition(next: LifecycleState): void {
		if (this.state === next) {
			return
		}

		if (!VALID_TRANSITIONS[this.state].has(next)) {
			throw new ZoBaileysError(`Invalid lifecycle transition from ${this.state} to ${next}`, {
				reasonCode: 'ERR_LIFECYCLE_STATE',
				statusCode: 409,
				details: { sessionId: this.sessionId, from: this.state, to: next }
			})
		}

		this.state = next
		this.lastTransitionAt = Date.now()
		const snap = this.snapshot()
		for (const listener of this.listeners) {
			listener(snap)
		}
	}

	beginConnect(): AbortSignal {
		if (this.state === 'closing' || this.state === 'fatal') {
			throw new ZoBaileysError(`Cannot start connect while in ${this.state} state`, {
				reasonCode: 'ERR_LIFECYCLE_STATE',
				statusCode: 409
			})
		}

		if (this.state === 'closed' || this.state === 'initial') {
			this.abortController = new AbortController()
		}

		this.clearReconnectTimer()
		this.transition('connecting')
		return this.abortController.signal
	}

	markAuthenticating(): void {
		this.transition('authenticating')
	}

	/**
	 * Reset retry counter only upon verified healthy open state.
	 */
	markOpen(): void {
		this.clearReconnectTimer()
		this.attempt = 0
		this.lastFailureKind = undefined
		this.transition('open')
	}

	computeBackoffDelayMs(attemptNumber: number): number {
		const exp = Math.min(
			this.backoff.maxDelayMs,
			this.backoff.baseDelayMs * Math.pow(this.backoff.multiplier, Math.max(0, attemptNumber - 1))
		)
		const spread = exp * this.backoff.jitterRatio
		const jitter = (this.randomFn() * 2 - 1) * spread
		return Math.max(0, Math.round(exp + jitter))
	}

	/**
	 * Classify disconnect failure and schedule at most ONE reconnect attempt if retryable.
	 * Returns true if a reconnect was scheduled, false if fatal/closed/exhausted.
	 */
	async scheduleReconnect(kind: FailureKind, connectFn: (signal: AbortSignal) => Promise<void>): Promise<boolean> {
		this.lastFailureKind = kind

		if (this.state === 'closing' || this.state === 'closed' || this.state === 'fatal') {
			return false
		}

		if (kind === 'intentional-shutdown') {
			await this.shutdown()
			return false
		}

		if (kind === 'fatal-auth' || kind === 'invalid-creds') {
			this.clearReconnectTimer()
			this.abortController.abort(new Error(`Fatal lifecycle error: ${kind}`))
			this.transition('fatal')
			return false
		}

		if (this.reconnectTimer || this.reconnectInFlight || this.state === 'backoff') {
			// Single active reconnect loop invariant: collapse concurrent reconnect triggers.
			return true
		}

		if (this.attempt >= this.backoff.maxAttempts) {
			this.clearReconnectTimer()
			this.transition('fatal')
			throw new ZoBaileysError(`Reconnect attempts exhausted (${this.backoff.maxAttempts})`, {
				reasonCode: 'ERR_RECONNECT_EXHAUSTED',
				statusCode: 503,
				retryable: false,
				details: { sessionId: this.sessionId, attempts: this.attempt }
			})
		}

		this.attempt++
		const delayMs = this.computeBackoffDelayMs(this.attempt)
		this.transition('backoff')

		this.reconnectInFlight = new Promise<void>(resolve => {
			this.resolveReconnectInFlight = resolve
			this.reconnectTimer = setTimeout(async () => {
				this.reconnectTimer = null
				if (this.state !== 'backoff' || this.abortController.signal.aborted) {
					this.reconnectInFlight = null
					this.resolveReconnectInFlight = null
					resolve()
					return
				}

				try {
					const sig = this.beginConnect()
					await connectFn(sig)
				} catch {
					// Caller handles connect rejection through next failure report
				} finally {
					this.reconnectInFlight = null
					this.resolveReconnectInFlight = null
					resolve()
				}
			}, delayMs)
		})

		return true
	}

	async shutdown(): Promise<void> {
		if (this.state === 'closed' || this.state === 'fatal') {
			this.clearReconnectTimer()
			return
		}

		if (this.state !== 'closing') {
			this.transition('closing')
		}

		this.clearReconnectTimer()
		this.abortController.abort(new Error('Lifecycle shutdown'))
		if (this.reconnectInFlight) {
			await this.reconnectInFlight
		}

		if (this.state === 'closing') {
			this.transition('closed')
		}
	}

	private clearReconnectTimer(): void {
		if (this.reconnectTimer) {
			clearTimeout(this.reconnectTimer)
			this.reconnectTimer = null
			// Resolve any pending scheduleReconnect waiter so shutdown never hangs when timer is cancelled
			this.reconnectInFlight = null
			const resolve = this.resolveReconnectInFlight
			this.resolveReconnectInFlight = null
			resolve?.()
		}
	}
}
