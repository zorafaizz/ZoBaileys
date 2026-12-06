import { Boom } from '@hapi/boom'
import type { ILogger } from '../../Utils/logger'

export type ZoBaileysReasonCode =
	| 'ERR_FEATURE_DISABLED'
	| 'ERR_EXPERIMENTAL_OPT_IN_REQUIRED'
	| 'ERR_VALIDATION'
	| 'ERR_SSRF_BLOCKED'
	| 'ERR_MEDIA_LIMIT'
	| 'ERR_MEDIA_TIMEOUT'
	| 'ERR_AMBIGUOUS_OUTCOME'
	| 'ERR_LIFECYCLE_STATE'
	| 'ERR_RECONNECT_EXHAUSTED'
	| 'ERR_STORAGE_TX'
	| 'ERR_STORAGE_PATH'
	| 'ERR_STORAGE_CRYPTO'
	| 'ERR_IDENTITY_INVALID_JID'
	| 'ERR_PROTOCOL_INVALID'
	| 'ERR_PERMISSION_DENIED'

export interface ZoBaileysErrorOptions {
	reasonCode: ZoBaileysReasonCode
	statusCode?: number
	featureId?: string
	retryable?: boolean
	cause?: unknown
	details?: Record<string, unknown>
}

/**
 * Structured error carrying a machine-readable ZoBaileys reason code and Boom HTTP-style statusCode.
 */
export class ZoBaileysError extends Boom {
	public readonly reasonCode: ZoBaileysReasonCode
	public readonly featureId?: string
	public readonly retryable: boolean
	public readonly details?: Record<string, unknown>

	constructor(message: string, options: ZoBaileysErrorOptions) {
		super(message, { statusCode: options.statusCode ?? 400, data: options.details })
		Object.setPrototypeOf(this, new.target.prototype)
		this.name = 'ZoBaileysError'
		this.reasonCode = options.reasonCode
		this.featureId = options.featureId
		this.retryable = options.retryable ?? false
		this.details = options.details
		if (options.cause !== undefined) {
			;(this as Error & { cause?: unknown }).cause = options.cause
		}
	}
}

const SENSITIVE_FIELD_NAMES = new Set([
	'auth',
	'creds',
	'noisekey',
	'signedidentitykey',
	'signedprekey',
	'advsecretkey',
	'mediakey',
	'enckey',
	'mackey',
	'private',
	'privkey',
	'secret',
	'password',
	'token',
	'tctoken',
	'encryptionkey',
	'sessionkey',
	'senderkey',
	'conversation',
	'caption',
	'text'
])

const PHONE_JID_REGEX = /(\d{4,15})(?::\d+)?@(s\.whatsapp\.net|lid|c\.us)/gi

/**
 * Redact phone-number JIDs for safe diagnostic logging.
 */
export function redactJidForLog(jid: string): string {
	const at = jid.indexOf('@')
	if (at <= 0) {
		return jid
	}

	const left = jid.slice(0, at)
	const domain = jid.slice(at + 1)
	if (left.length <= 4) {
		return `***@${domain}`
	}

	return `${left.slice(0, 2)}***${left.slice(-2)}@${domain}`
}

/**
 * Deeply clone and redact sensitive cryptographic keys, tokens, phone JIDs, and raw message text.
 */
export function redactSensitiveData(value: unknown, depth = 0): unknown {
	if (depth > 8) {
		return '[MAX_DEPTH_REDACTED]'
	}

	if (value === null || value === undefined) {
		return value
	}

	if (typeof value === 'string') {
		return value.replace(PHONE_JID_REGEX, match => redactJidForLog(match))
	}

	if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
		return `[Binary length=${value.byteLength}]`
	}

	if (value instanceof Error) {
		return {
			name: value.name,
			message: redactSensitiveData(value.message, depth + 1),
			reasonCode: value instanceof ZoBaileysError ? value.reasonCode : undefined
		}
	}

	if (Array.isArray(value)) {
		return value.map(item => redactSensitiveData(item, depth + 1))
	}

	if (typeof value === 'object') {
		const out: Record<string, unknown> = {}
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			if (SENSITIVE_FIELD_NAMES.has(k.toLowerCase())) {
				out[k] = '[REDACTED]'
			} else {
				out[k] = redactSensitiveData(v, depth + 1)
			}
		}

		return out
	}

	return value
}

/**
 * Wrap an ILogger so every structured log payload is namespaced by sessionId and secret-redacted.
 */
export function createRedactedLogger(base: ILogger, sessionId: string): ILogger {
	const wrapObj = (obj: unknown): Record<string, unknown> => {
		const safe = redactSensitiveData(obj)
		if (safe && typeof safe === 'object' && !Array.isArray(safe)) {
			return { sessionId, ...(safe as Record<string, unknown>) }
		}

		return { sessionId, data: safe }
	}

	return {
		level: base.level,
		child(obj: Record<string, unknown>) {
			return createRedactedLogger(base.child(wrapObj(obj)), sessionId)
		},
		trace(obj: unknown, msg?: string) {
			base.trace(wrapObj(obj), msg ? String(redactSensitiveData(msg)) : undefined)
		},
		debug(obj: unknown, msg?: string) {
			base.debug(wrapObj(obj), msg ? String(redactSensitiveData(msg)) : undefined)
		},
		info(obj: unknown, msg?: string) {
			base.info(wrapObj(obj), msg ? String(redactSensitiveData(msg)) : undefined)
		},
		warn(obj: unknown, msg?: string) {
			base.warn(wrapObj(obj), msg ? String(redactSensitiveData(msg)) : undefined)
		},
		error(obj: unknown, msg?: string) {
			base.error(wrapObj(obj), msg ? String(redactSensitiveData(msg)) : undefined)
		}
	}
}

export interface MetricsSnapshot {
	sessionId: string
	queueDepth: number
	reconnectAttempts: number
	retriesTotal: number
	errorsTotal: number
	errorsByCode: Record<string, number>
	eventsDeduplicated: number
	fallbacksApplied: number
}

/**
 * Instance-scoped local metrics collector (no global mutable state, no external telemetry).
 */
export class LocalMetricsCollector {
	public readonly sessionId: string
	private queueDepth = 0
	private reconnectAttempts = 0
	private retriesTotal = 0
	private errorsTotal = 0
	private eventsDeduplicated = 0
	private fallbacksApplied = 0
	private readonly errorsByCode = new Map<string, number>()

	constructor(sessionId: string) {
		this.sessionId = sessionId
	}

	setQueueDepth(depth: number): void {
		this.queueDepth = Math.max(0, Math.floor(depth))
	}

	incrementReconnects(): void {
		this.reconnectAttempts++
	}

	resetReconnects(): void {
		this.reconnectAttempts = 0
	}

	incrementRetries(): void {
		this.retriesTotal++
	}

	incrementError(code: string): void {
		this.errorsTotal++
		this.errorsByCode.set(code, (this.errorsByCode.get(code) ?? 0) + 1)
	}

	incrementDeduplicated(): void {
		this.eventsDeduplicated++
	}

	incrementFallbacks(): void {
		this.fallbacksApplied++
	}

	snapshot(): MetricsSnapshot {
		return {
			sessionId: this.sessionId,
			queueDepth: this.queueDepth,
			reconnectAttempts: this.reconnectAttempts,
			retriesTotal: this.retriesTotal,
			errorsTotal: this.errorsTotal,
			errorsByCode: Object.fromEntries(this.errorsByCode.entries()),
			eventsDeduplicated: this.eventsDeduplicated,
			fallbacksApplied: this.fallbacksApplied
		}
	}
}
